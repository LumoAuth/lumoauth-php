<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthAuthenticationError;
use LumoAuth\Error\LumoAuthError;
use LumoAuth\Error\LumoAuthNetworkError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Jose\Jws;
use LumoAuth\LumoAuth;
use LumoAuth\LumoAuthAgent;
use LumoAuth\OAuth\WorkloadGrant;
use LumoAuth\Resource\Auth;
use LumoAuth\Tests\Support\ContractFiles;
use LumoAuth\Tests\Support\FakeTransportException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\RequestInterface;

/**
 * Workload Authorization Grant (draft-carleton-workload-authz-grant-02). Two calls: an
 * agent asks LumoAuth for a grant that names it at another authorization server
 * (requestWorkloadGrant), and a grant is presented at a token endpoint for an access
 * token (redeemWorkloadGrant).
 *
 * The vector tests run sdk-contract/vectors/workload-grant.json through the SDK. They
 * skip when the contract is not checked out next to sdk-php (LUMO_SDK_CONTRACT
 * overrides). The behaviour tests below them need no contract.
 */
final class WorkloadGrantTest extends TestCase
{
    private const FILE = 'vectors/workload-grant.json';
    private const TOKEN_URL = 'https://auth.acme.test/orgs/acme-corp/api/v1/oauth/token';
    private const ELSEWHERE = 'https://auth.tickets.example/oauth/token';
    private const AUDIENCE = 'https://auth.tickets.example';
    private const RESOURCE = 'https://tickets.example/mcp';
    private const WAG = 'urn:ietf:params:oauth:token-type:wag';
    private const GRANT = 'GRANT.JWT.VALUE';
    private const GRANT_ANSWER = [
        'access_token' => self::GRANT,
        'issued_token_type' => self::WAG,
        'token_type' => 'N_A',
        'expires_in' => 300,
        'scope' => 'tickets:read tickets:write',
    ];
    private const TOKEN_ANSWER = ['access_token' => 'at-resource', 'token_type' => 'Bearer', 'expires_in' => 900, 'scope' => 'tickets:read'];
    /** What the client is configured with. Neither call may send any of them. */
    private const API_KEY = 'lk_test';
    private const CLIENT_ID = 'client_app';
    private const CLIENT_SECRET = 's3cr3t-of-the-app';
    private const BEARER = 'user-access-token';

    private float $now = 1_800_000_000.0;
    /** @var array<string, mixed>|null */
    private ?array $vector = null;

    /** @return array<string, mixed> */
    private function vector(): array
    {
        $dir = ContractFiles::dir();
        if ($dir === null || !is_file($dir . '/' . self::FILE)) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }

        return $this->vector ??= ContractFiles::load(self::FILE);
    }

    /** A client with an API key, application credentials and a bearer token. */
    private function lumo(): LumoAuth
    {
        return $this->client(tokenProvider: static fn (): string => self::BEARER, clientId: self::CLIENT_ID, clientSecret: self::CLIENT_SECRET);
    }

    /** @param array<string, mixed> $options */
    private function agent(array $options = []): LumoAuthAgent
    {
        $factory = new Psr17Factory();

        return new LumoAuthAgent(...$options + [
            'clientId' => 'agt_client',
            'clientSecret' => 'agt_secret',
            'baseUrl' => 'https://auth.acme.test',
            'orgId' => 'acme-corp',
            'httpClient' => $this->fake,
            'requestFactory' => $factory,
            'streamFactory' => $factory,
            'clock' => fn (): float => $this->now,
        ]);
    }

    /** @return array<string, string> */
    private static function form(RequestInterface $request): array
    {
        parse_str((string) $request->getBody(), $form);

        /** @var array<string, string> $form */
        return $form;
    }

    /** @return array<string, mixed> the claims of the request's DPoP proof */
    private static function proof(RequestInterface $request): array
    {
        return Jws::split($request->getHeaderLine('DPoP'))['payload'];
    }

    /**
     * @param array<string, string> $expected
     */
    private static function assertForm(array $expected, RequestInterface $request, string $message = ''): void
    {
        $form = self::form($request);
        ksort($expected);
        ksort($form);
        self::assertSame($expected, $form, $message);
        self::assertSame('application/x-www-form-urlencoded', $request->getHeaderLine('Content-Type'), $message);
    }

    /** The subject token or the grant is the only credential: nothing of the client is sent. */
    private static function assertNoCredentials(RequestInterface $request, string $message = ''): void
    {
        self::assertFalse($request->hasHeader('Authorization'), "$message: no Authorization header");
        self::assertFalse($request->hasHeader('X-API-Key'), "$message: no API key");
        $names = array_map('strtolower', array_keys($request->getHeaders()));
        self::assertSame([], array_values(array_diff($names, ['host', 'accept', 'content-type', 'dpop', 'traceparent'])), "$message: no other header");
        $form = self::form($request);
        foreach (['client_id', 'client_secret', 'client_assertion', 'client_assertion_type'] as $field) {
            self::assertArrayNotHasKey($field, $form, $message);
        }
        $wire = (string) $request->getBody() . "\n" . implode("\n", array_merge(...array_values($request->getHeaders())));
        foreach ([self::API_KEY, self::CLIENT_ID, self::CLIENT_SECRET, self::BEARER, 'agt_client', 'agt_secret'] as $secret) {
            self::assertStringNotContainsString($secret, $wire, $message);
        }
    }

    // ── The contract ──────────────────────────────────────────────────────

    public function testTheConstantsMatchTheContract(): void
    {
        $constants = $this->vector()['constants'];
        self::assertSame(['token_type', 'assertion_type', 'grant_type', 'grant_profile'], array_keys($constants));
        foreach ($constants as $key => $spec) {
            // "Auth::WORKLOAD_GRANT_TOKEN_TYPE" is a constant of LumoAuth\Resource\Auth.
            [$class, $name] = explode('::', $spec['names']['php']);
            self::assertSame('Auth', $class, $key);
            self::assertSame($spec['value'], constant(Auth::class . '::' . $name), "$key: {$spec['names']['php']}");
        }
    }

    public function testTheMethodsOfTheContractExist(): void
    {
        foreach ($this->vector()['methods'] as $call => $spec) {
            // "auth->requestWorkloadGrant" is a method of the `auth` namespace of a client.
            [$namespace, $method] = explode('->', $spec['auth']['php']);
            self::assertInstanceOf(Auth::class, $this->client()->{$namespace}, $call);
            self::assertTrue(method_exists(Auth::class, $method), "$call: {$spec['auth']['php']}");
            [$class, $method] = explode('::', $spec['agent']['php']);
            self::assertSame('LumoAuthAgent', $class, $call);
            self::assertTrue((new \ReflectionMethod(LumoAuthAgent::class, $method))->isPublic(), "$call: {$spec['agent']['php']}");
        }
    }

    public function testTheCapabilityIsClaimed(): void
    {
        $this->vector();
        self::assertContains('workload_authorization_grant', ContractFiles::load('features.json')['sdks']['php']['capabilities']);
    }

    public function testRequestSendsTheFormOfTheContract(): void
    {
        foreach (['request', 'request_with_scopes'] as $case) {
            $spec = $this->vector()['cases'][$case];
            $this->fake->queue(200, $spec['answer']);

            $grant = $this->lumo()->auth->requestWorkloadGrant($spec['input']['subject_token'], $spec['input']['audience'], scopes: $spec['input']['scopes'] ?? null);

            $request = $this->fake->last();
            self::assertSame('POST', $request->getMethod(), $case);
            self::assertSame(self::TOKEN_URL, (string) $request->getUri(), $case);
            self::assertForm($spec['form'], $request, $case);
            self::assertNoCredentials($request, $case);
            self::assertSame(
                $spec['result'],
                ['grant' => $grant->grant, 'expires_in' => $grant->expiresIn, 'scope' => $grant->scope, 'audience' => $grant->audience],
                $case,
            );
        }
        self::assertCount(2, $this->fake->requests);
    }

    public function testAnAnswerThatIsNotAGrantIsNeverReturnedAsOne(): void
    {
        $refused = $this->vector()['refused_answers_of_request'];
        self::assertNotEmpty($refused);
        foreach ($refused as $entry) {
            $this->fake->queue(200, $entry['answer']);
            try {
                $this->lumo()->auth->requestWorkloadGrant('AGENT_ACCESS_TOKEN', self::AUDIENCE);
                self::fail($entry['why'] . ': not a grant');
            } catch (LumoAuthValidationError $e) {
                self::assertStringNotContainsString('X.Y.Z', $e->getMessage(), $entry['why'] . ': the answer is not in the message');
            }
        }
        self::assertCount(count($refused), $this->fake->requests, 'no second request');
    }

    public function testRedeemSendsTheFormOfTheContract(): void
    {
        $spec = $this->vector()['cases']['redeem'];
        $this->fake->queue(200, $spec['answer']);

        $answer = $this->lumo()->auth->redeemWorkloadGrant($spec['input']['assertion'], $spec['input']['resource']);

        $request = $this->fake->last();
        self::assertSame('POST', $request->getMethod());
        self::assertSame(self::TOKEN_URL, (string) $request->getUri());
        self::assertForm($spec['form'], $request);
        self::assertNoCredentials($request);
        self::assertSame($spec['answer'], $answer);
        self::assertCount(1, $this->fake->requests);
    }

    public function testRedeemAtAnotherAuthorizationServer(): void
    {
        $spec = $this->vector()['cases']['redeem_elsewhere'];
        $this->fake->queue(200, $spec['answer']);

        $answer = $this->lumo()->auth->redeemWorkloadGrant(
            $spec['input']['assertion'],
            $spec['input']['resource'],
            scopes: $spec['input']['scopes'],
            tokenEndpoint: $spec['input']['token_endpoint'],
        );

        $request = $this->fake->last();
        self::assertSame('POST', $request->getMethod());
        self::assertSame($spec['url'], (string) $request->getUri());
        self::assertForm($spec['form'], $request);
        self::assertNoCredentials($request);
        self::assertSame($spec['answer'], $answer);
        self::assertCount(1, $this->fake->requests, 'that URL and nowhere else');
    }

    public function testTokenEndpointsOfTheContract(): void
    {
        $endpoints = $this->vector()['token_endpoints'];
        self::assertNotEmpty($endpoints['accepted']);
        self::assertNotEmpty($endpoints['refused']);
        foreach ($endpoints['accepted'] as $url) {
            $this->fake->queue(200, self::TOKEN_ANSWER);
            $this->lumo()->auth->redeemWorkloadGrant(self::GRANT, self::RESOURCE, tokenEndpoint: $url);
            self::assertSame($url, (string) $this->fake->last()->getUri());
        }
        $sent = count($this->fake->requests);
        self::assertSame(count($endpoints['accepted']), $sent);
        foreach ($endpoints['refused'] as $url) {
            try {
                $this->lumo()->auth->redeemWorkloadGrant(self::GRANT, self::RESOURCE, tokenEndpoint: $url);
                self::fail("\"$url\" must be refused");
            } catch (LumoAuthValidationError) {
            }
        }
        self::assertCount($sent, $this->fake->requests, 'a refused URL is never requested');
    }

    // ── Request ───────────────────────────────────────────────────────────

    public function testRequestReturnsTheGrant(): void
    {
        $this->fake->queue(200, self::GRANT_ANSWER);

        $grant = $this->lumo()->auth->requestWorkloadGrant('agent-token', self::AUDIENCE);

        self::assertEquals(new WorkloadGrant(self::GRANT, 300, 'tickets:read tickets:write', self::AUDIENCE), $grant);
        self::assertForm([
            'grant_type' => 'urn:ietf:params:oauth:grant-type:token-exchange',
            'requested_token_type' => self::WAG,
            'audience' => self::AUDIENCE,
            'subject_token' => 'agent-token',
            'subject_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
        ], $this->fake->last());
        // A grant is a credential: not in a debug dump.
        ob_start();
        var_dump($grant);
        $dump = (string) ob_get_clean() . print_r($grant, true);
        self::assertStringNotContainsString(self::GRANT, $dump);
        self::assertStringContainsString(self::AUDIENCE, $dump);
    }

    public function testRequestTakesScopesAsAListOrAString(): void
    {
        $this->fake->queue(200, self::GRANT_ANSWER)->queue(200, self::GRANT_ANSWER)->queue(200, self::GRANT_ANSWER)->queue(200, self::GRANT_ANSWER);
        $auth = $this->lumo()->auth;

        $auth->requestWorkloadGrant('agent-token', self::AUDIENCE, scopes: ['b', 'a']);
        self::assertSame('b a', self::form($this->fake->last())['scope'], "the caller's order");
        $auth->requestWorkloadGrant('agent-token', self::AUDIENCE, scopes: 'a b');
        self::assertSame('a b', self::form($this->fake->last())['scope']);
        $auth->requestWorkloadGrant('agent-token', self::AUDIENCE, scopes: []);
        self::assertArrayNotHasKey('scope', self::form($this->fake->last()));
        $auth->requestWorkloadGrant('agent-token', self::AUDIENCE, scopes: '');
        self::assertArrayNotHasKey('scope', self::form($this->fake->last()));
    }

    public function testTheAudienceIsSentAsGiven(): void
    {
        $this->fake->queue(200, self::GRANT_ANSWER);

        $grant = $this->lumo()->auth->requestWorkloadGrant('agent-token', 'https://Auth.Tickets.example/');

        self::assertSame('https://Auth.Tickets.example/', self::form($this->fake->last())['audience']);
        self::assertSame('https://Auth.Tickets.example/', $grant->audience);
    }

    public function testRequestNeedsATokenAndAnAudience(): void
    {
        foreach ([['', self::AUDIENCE], ['agent-token', '']] as [$token, $audience]) {
            try {
                $this->lumo()->auth->requestWorkloadGrant($token, $audience);
                self::fail('an empty token or audience is refused');
            } catch (LumoAuthValidationError) {
            }
        }
        self::assertSame([], $this->fake->requests);
    }

    public function testTheLifetimeAndTheScopeOfTheAnswerAreOptional(): void
    {
        $this->fake
            ->queue(200, ['access_token' => self::GRANT, 'issued_token_type' => self::WAG, 'token_type' => 'N_A'])
            ->queue(200, ['access_token' => self::GRANT, 'issued_token_type' => self::WAG, 'expires_in' => '300', 'scope' => ['a']])
            ->queue(200, '{"access_token":"GRANT.JWT.VALUE","issued_token_type":"urn:ietf:params:oauth:token-type:wag","expires_in":120.0}');
        $auth = $this->lumo()->auth;

        $bare = $auth->requestWorkloadGrant('agent-token', self::AUDIENCE);
        self::assertSame([self::GRANT, null, null, self::AUDIENCE], [$bare->grant, $bare->expiresIn, $bare->scope, $bare->audience]);
        $odd = $auth->requestWorkloadGrant('agent-token', self::AUDIENCE);
        self::assertSame([null, null], [$odd->expiresIn, $odd->scope], 'an integer or nothing, the string or nothing');
        self::assertSame(120, $auth->requestWorkloadGrant('agent-token', self::AUDIENCE)->expiresIn);
    }

    public function testARefusalReachesTheCallerUnchanged(): void
    {
        $this->fake->queue(400, ['error' => 'invalid_target', 'error_description' => 'This agent gets no Workload Authorization Grant for this authorization server.']);

        try {
            $this->lumo()->auth->requestWorkloadGrant('agent-token', self::AUDIENCE);
            self::fail('invalid_target is thrown');
        } catch (LumoAuthApiError $e) {
            self::assertSame('invalid_target', $e->errorCode);
            self::assertSame(400, $e->statusCode);
            self::assertStringContainsString('this authorization server', $e->getMessage());
        }
        self::assertCount(1, $this->fake->requests);
    }

    public function testRequestWithDpopSendsAProofWithoutAthAndRetriesOnANonce(): void
    {
        $signer = DpopProofSigner::generate();
        $this->fake
            ->queue(400, ['error' => 'use_dpop_nonce'], ['DPoP-Nonce' => 'n-1'])
            ->queue(200, self::GRANT_ANSWER);

        $grant = $this->lumo()->auth->requestWorkloadGrant('agent-token', self::AUDIENCE, dpop: $signer);

        self::assertSame(self::GRANT, $grant->grant);
        self::assertCount(2, $this->fake->requests, 'one retry with the nonce');
        [$first, $second] = array_map(self::proof(...), $this->fake->requests);
        self::assertSame([self::TOKEN_URL, 'POST'], [$first['htu'], $first['htm']]);
        self::assertArrayNotHasKey('ath', $first);
        self::assertArrayNotHasKey('nonce', $first);
        self::assertSame('n-1', $second['nonce']);
        self::assertNoCredentials($this->fake->requests[1]);
    }

    // ── Redeem ────────────────────────────────────────────────────────────

    public function testRedeemTakesTheGrantObject(): void
    {
        $this->fake->queue(200, self::TOKEN_ANSWER);

        $answer = $this->lumo()->auth->redeemWorkloadGrant(new WorkloadGrant(self::GRANT, 300, null, self::AUDIENCE), self::RESOURCE);

        self::assertSame('at-resource', $answer['access_token']);
        self::assertForm([
            'grant_type' => 'urn:ietf:params:oauth:grant-type:jwt-bearer',
            'assertion' => self::GRANT,
            'resource' => self::RESOURCE,
        ], $this->fake->last());
    }

    public function testRedeemNeedsAGrantAndOneResource(): void
    {
        foreach ([['', self::RESOURCE], [self::GRANT, ''], [new WorkloadGrant(''), self::RESOURCE]] as [$assertion, $resource]) {
            try {
                $this->lumo()->auth->redeemWorkloadGrant($assertion, $resource, tokenEndpoint: self::ELSEWHERE);
                self::fail('an empty grant or resource is refused');
            } catch (LumoAuthValidationError $e) {
                self::assertStringNotContainsString(self::GRANT, $e->getMessage());
            }
        }
        self::assertSame([], $this->fake->requests);
    }

    public function testRedeemIsNotRetriedAfterARefusal(): void
    {
        $this->fake->queue(400, ['error' => 'invalid_grant', 'error_description' => 'The assertion was already used.']);

        try {
            $this->lumo()->auth->redeemWorkloadGrant(self::GRANT, self::RESOURCE);
            self::fail('invalid_grant is thrown');
        } catch (LumoAuthApiError $e) {
            self::assertSame('invalid_grant', $e->errorCode);
            self::assertSame('The assertion was already used.', $e->getMessage());
        }
        self::assertCount(1, $this->fake->requests);
    }

    public function testRedeemWithDpopSignsForTheEndpointItPostsTo(): void
    {
        $signer = DpopProofSigner::generate();
        $this->fake
            ->queue(400, ['error' => 'use_dpop_nonce'], ['DPoP-Nonce' => 'n-1'])
            ->queue(200, ['token_type' => 'DPoP'] + self::TOKEN_ANSWER);

        $answer = $this->lumo()->auth->redeemWorkloadGrant(self::GRANT, self::RESOURCE, dpop: $signer, tokenEndpoint: self::ELSEWHERE);

        self::assertSame('DPoP', $answer['token_type']);
        self::assertCount(2, $this->fake->requests, 'one retry with the nonce');
        [$first, $second] = array_map(self::proof(...), $this->fake->requests);
        self::assertSame(self::ELSEWHERE, $first['htu']);
        self::assertArrayNotHasKey('ath', $first);
        self::assertSame('n-1', $second['nonce']);
        foreach ($this->fake->requests as $request) {
            self::assertSame(self::ELSEWHERE, (string) $request->getUri());
            // The same grant on the retry: the server does not spend it on a nonce challenge.
            self::assertSame(self::GRANT, self::form($request)['assertion']);
            self::assertNoCredentials($request);
        }
    }

    public function testASecondNonceChallengeIsNotRetried(): void
    {
        $this->fake
            ->queue(400, ['error' => 'use_dpop_nonce'], ['DPoP-Nonce' => 'n-1'])
            ->queue(400, ['error' => 'use_dpop_nonce'], ['DPoP-Nonce' => 'n-2']);

        try {
            $this->lumo()->auth->redeemWorkloadGrant(self::GRANT, self::RESOURCE, dpop: DpopProofSigner::generate(), tokenEndpoint: self::ELSEWHERE);
            self::fail('the second use_dpop_nonce is thrown');
        } catch (LumoAuthApiError $e) {
            self::assertSame('use_dpop_nonce', $e->errorCode);
        }
        self::assertCount(2, $this->fake->requests);
    }

    public function testARedirectOfTheNamedTokenEndpointIsNotFollowed(): void
    {
        foreach ([301, 302, 303, 307, 308] as $status) {
            $this->fake->requests = [];
            // Any further request would get the fake's default answer, a 200.
            $this->fake->queue($status, null, ['Location' => 'https://elsewhere.example/oauth/token']);
            try {
                $this->lumo()->auth->redeemWorkloadGrant(self::GRANT, self::RESOURCE, dpop: DpopProofSigner::generate(), tokenEndpoint: self::ELSEWHERE);
                self::fail("a $status answer is an error, not a token");
            } catch (LumoAuthApiError $e) {
                self::assertSame($status, $e->statusCode);
            }
            self::assertCount(1, $this->fake->requests, "$status: the grant is never sent on to another address");
            self::assertSame(self::ELSEWHERE, (string) $this->fake->last()->getUri());
        }
    }

    public function testATokenEndpointWithWhiteSpaceOrAnotherHostOnHttpIsRefused(): void
    {
        $refused = [
            ' ' . self::ELSEWHERE,
            self::ELSEWHERE . "\n",
            'https://auth.tickets.example/oauth token',
            "https://auth.tickets.example/oauth/token\r\nX-Injected: 1",
            'http://localhost.tickets.example/oauth/token',
            'http://127.0.0.1.tickets.example/oauth/token',
            '//auth.tickets.example/oauth/token',
        ];
        foreach ($refused as $url) {
            try {
                $this->lumo()->auth->redeemWorkloadGrant(self::GRANT, self::RESOURCE, tokenEndpoint: $url);
                self::fail(json_encode($url) . ' must be refused');
            } catch (LumoAuthValidationError) {
            }
        }
        self::assertSame([], $this->fake->requests, 'a refused URL is never requested, and never joined to the base URL');
    }

    public function testRedeemOnACustomDomainUsesItsTokenEndpoint(): void
    {
        $this->fake->queue(200, self::TOKEN_ANSWER);

        $this->client(orgId: null, customDomain: 'auth.acme.com')->auth->redeemWorkloadGrant(self::GRANT, self::RESOURCE);

        self::assertSame('https://auth.acme.com/api/v1/oauth/token', (string) $this->fake->last()->getUri());
    }

    public function testAClientWithOnlyAnApiKeySendsItWithNeitherCall(): void
    {
        $this->fake->queue(200, self::GRANT_ANSWER)->queue(200, self::TOKEN_ANSWER)->queue(200, self::TOKEN_ANSWER);
        $auth = $this->client()->auth;

        $grant = $auth->requestWorkloadGrant('agent-token', self::AUDIENCE);
        $auth->redeemWorkloadGrant($grant, self::RESOURCE);
        $auth->redeemWorkloadGrant($grant, self::RESOURCE, tokenEndpoint: self::ELSEWHERE);

        self::assertCount(3, $this->fake->requests);
        foreach ($this->fake->requests as $request) {
            self::assertNoCredentials($request);
        }
    }

    public function testAGrantIsNotInAnErrorMessage(): void
    {
        $this->fake
            ->fail(new FakeTransportException('connection refused'))
            ->queue(500, 'upstream error')
            ->queue(400, ['error' => 'invalid_grant']);
        foreach ([LumoAuthNetworkError::class, LumoAuthApiError::class, LumoAuthApiError::class] as $class) {
            try {
                $this->lumo()->auth->redeemWorkloadGrant(self::GRANT, self::RESOURCE, tokenEndpoint: self::ELSEWHERE);
                self::fail("$class is thrown");
            } catch (LumoAuthError $e) {
                self::assertInstanceOf($class, $e);
                self::assertStringNotContainsString(self::GRANT, $e->getMessage());
            }
        }
        self::assertCount(3, $this->fake->requests, 'no retry after a failure');
    }

    public function testTheCredentialsAreNotInAStackTrace(): void
    {
        if (\PHP_VERSION_ID < 80200) {
            self::markTestSkipped('#[SensitiveParameter] needs PHP 8.2.');
        }
        // A production php.ini turns argument capture off, which would make this test pass vacuously:
        // turn it on for the test, so the trace really carries the arguments.
        $ignoreArgs = ini_get('zend.exception_ignore_args');
        ini_set('zend.exception_ignore_args', '0');
        try {
            $this->assertNoCredentialInATrace();
        } finally {
            ini_set('zend.exception_ignore_args', (string) $ignoreArgs);
        }
    }

    private function assertNoCredentialInATrace(): void
    {
        $calls = [
            fn () => $this->lumo()->auth->redeemWorkloadGrant(self::GRANT, ''),
            fn () => $this->agent()->redeemWorkloadGrant(self::GRANT, ''),
            // The subject token of a request is a credential as well.
            fn () => $this->lumo()->auth->requestWorkloadGrant(self::GRANT, ''),
        ];
        foreach ($calls as $i => $call) {
            try {
                $call();
                self::fail('a validation error is thrown');
            } catch (LumoAuthValidationError $e) {
                $strings = [$e->getTraceAsString()];
                $arguments = array_column($e->getTrace(), 'args');
                self::assertNotEmpty($arguments, 'the trace has arguments');
                array_walk_recursive($arguments, static function (mixed $value) use (&$strings): void {
                    $strings[] = match (true) {
                        is_string($value) => $value,
                        $value instanceof WorkloadGrant => $value->grant,
                        default => '',
                    };
                });
                self::assertStringNotContainsString(self::GRANT, implode("\n", $strings), "call $i");
            }
        }
        self::assertSame([], $this->fake->requests);
    }

    // ── The agent client ──────────────────────────────────────────────────

    public function testTheAgentSignsInAndRequestsAGrantWithItsOwnToken(): void
    {
        $this->fake
            ->queue(200, ['access_token' => 'at-1', 'token_type' => 'Bearer', 'expires_in' => 3600])
            ->queue(200, self::GRANT_ANSWER);

        $grant = $this->agent()->requestWorkloadGrant(self::AUDIENCE, scopes: ['tickets:read']);

        self::assertSame([self::GRANT, self::AUDIENCE], [$grant->grant, $grant->audience]);
        self::assertCount(2, $this->fake->requests);
        $request = $this->fake->last();
        self::assertSame('POST', $request->getMethod());
        self::assertSame(self::TOKEN_URL, (string) $request->getUri());
        self::assertForm([
            'grant_type' => 'urn:ietf:params:oauth:grant-type:token-exchange',
            'requested_token_type' => self::WAG,
            'audience' => self::AUDIENCE,
            'subject_token' => 'at-1',
            'subject_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
            'scope' => 'tickets:read',
        ], $request);
        self::assertNoCredentials($request);
        self::assertFalse($request->hasHeader('DPoP'));
    }

    public function testTheAgentReusesTheTokenItHolds(): void
    {
        $this->fake
            ->queue(200, ['access_token' => 'at-1', 'token_type' => 'Bearer', 'expires_in' => 3600])
            ->queue(200, self::GRANT_ANSWER)
            ->queue(200, ['access_token' => 'GRANT.TWO', 'issued_token_type' => self::WAG, 'token_type' => 'N_A', 'expires_in' => 300]);
        $agent = $this->agent();

        $first = $agent->requestWorkloadGrant(self::AUDIENCE);
        $second = $agent->requestWorkloadGrant(self::AUDIENCE);

        self::assertCount(3, $this->fake->requests, 'one sign-in, then one request per grant (a grant is never cached)');
        self::assertSame([self::GRANT, 'GRANT.TWO'], [$first->grant, $second->grant]);
    }

    public function testTheAgentCannotRequestAGrantWhenItCannotSignIn(): void
    {
        $this->fake->queue(401, ['error' => 'invalid_client']);

        try {
            $this->agent()->requestWorkloadGrant(self::AUDIENCE);
            self::fail('the refusal of the sign-in is thrown');
        } catch (LumoAuthAuthenticationError $e) {
            self::assertSame('invalid_client', $e->errorCode);
        }
        self::assertCount(1, $this->fake->requests, 'no grant request without a token');
    }

    public function testTheAgentNeedsAnAudience(): void
    {
        try {
            $this->agent()->requestWorkloadGrant('');
            self::fail('an empty audience is refused');
        } catch (LumoAuthValidationError) {
        }
        self::assertSame([], $this->fake->requests, 'not even a sign-in');
    }

    public function testADpopAgentProvesItsKeyOnBothCalls(): void
    {
        $agent = $this->agent(['dpop' => true]);
        $this->fake
            ->queue(200, ['access_token' => 'at-1', 'token_type' => 'DPoP', 'expires_in' => 3600])
            ->queue(200, self::GRANT_ANSWER)
            ->queue(200, ['token_type' => 'DPoP'] + self::TOKEN_ANSWER);

        $grant = $agent->requestWorkloadGrant(self::AUDIENCE);
        $token = $agent->redeemWorkloadGrant($grant, self::RESOURCE, tokenEndpoint: self::ELSEWHERE);

        self::assertCount(3, $this->fake->requests);
        [, $request, $redeem] = $this->fake->requests;
        $requestProof = Jws::split($request->getHeaderLine('DPoP'));
        $redeemProof = Jws::split($redeem->getHeaderLine('DPoP'));
        self::assertSame(self::TOKEN_URL, $requestProof['payload']['htu']);
        self::assertArrayNotHasKey('ath', $requestProof['payload']);
        self::assertSame(self::ELSEWHERE, $redeemProof['payload']['htu']);
        self::assertArrayNotHasKey('ath', $redeemProof['payload']);
        self::assertNotNull($agent->dpop);
        self::assertSame($agent->dpop->key->jwkMembers(), $requestProof['header']['jwk']);
        self::assertSame($agent->dpop->key->jwkMembers(), $redeemProof['header']['jwk']);
        self::assertNoCredentials($request);
        self::assertNoCredentials($redeem);
        self::assertSame('at-1', self::form($request)['subject_token']);
        self::assertSame(self::ELSEWHERE, (string) $redeem->getUri());
        self::assertSame(self::GRANT, self::form($redeem)['assertion']);
        self::assertStringNotContainsString('at-1', (string) $redeem->getBody(), "the agent's own token is not sent with the grant");
        self::assertSame('DPoP', $token['token_type']);
    }

    public function testAnAgentWithABearerTokenSendsNoProofWithTheRequest(): void
    {
        // The agent has a key, but the server answered Bearer: the token is not bound.
        $agent = $this->agent(['dpop' => true]);
        $this->fake
            ->queue(200, ['access_token' => 'at-1', 'token_type' => 'Bearer', 'expires_in' => 3600])
            ->queue(200, self::GRANT_ANSWER)
            ->queue(200, self::TOKEN_ANSWER);

        $grant = $agent->requestWorkloadGrant(self::AUDIENCE);
        self::assertFalse($this->fake->last()->hasHeader('DPoP'));

        // Redeem always carries a proof when the agent has a key.
        $agent->redeemWorkloadGrant($grant, self::RESOURCE);
        self::assertSame(self::TOKEN_URL, self::proof($this->fake->last())['htu']);
    }

    public function testTheAgentRedeemsAtItsOwnOrganizationByDefault(): void
    {
        $this->fake->queue(200, self::TOKEN_ANSWER);

        $token = $this->agent()->redeemWorkloadGrant(self::GRANT, self::RESOURCE, scopes: 'tickets:read');

        self::assertCount(1, $this->fake->requests, 'no sign-in: the grant is the credential');
        $request = $this->fake->last();
        self::assertSame('POST', $request->getMethod());
        self::assertSame(self::TOKEN_URL, (string) $request->getUri());
        self::assertSame('tickets:read', self::form($request)['scope']);
        self::assertNoCredentials($request);
        self::assertFalse($request->hasHeader('DPoP'));
        self::assertSame(self::TOKEN_ANSWER, $token);
    }

    public function testTheResultTypeIsPublic(): void
    {
        $returns = static fn (string $class, string $method): string => (string) (new \ReflectionMethod($class, $method))->getReturnType();
        self::assertSame(WorkloadGrant::class, $returns(Auth::class, 'requestWorkloadGrant'));
        self::assertSame(WorkloadGrant::class, $returns(LumoAuthAgent::class, 'requestWorkloadGrant'));
        self::assertSame('array', $returns(Auth::class, 'redeemWorkloadGrant'));
        self::assertSame('array', $returns(LumoAuthAgent::class, 'redeemWorkloadGrant'));
        foreach (['grant', 'expiresIn', 'scope', 'audience'] as $member) {
            $grant = new WorkloadGrant('g', 300, 's', 'a');
            self::assertSame(['grant' => 'g', 'expiresIn' => 300, 'scope' => 's', 'audience' => 'a'][$member], $grant->{$member});
            try {
                $grant->{$member} = 'x';
                self::fail("$member is read-only");
            } catch (\Error $e) {
                self::assertStringContainsString('Cannot modify', $e->getMessage());
            }
        }
    }
}
