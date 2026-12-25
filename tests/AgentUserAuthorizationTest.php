<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthApprovalDeniedError;
use LumoAuth\Error\LumoAuthApprovalTimeoutError;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthNetworkError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Jose\Jws;
use LumoAuth\LumoAuthAgent;
use LumoAuth\OAuth\ClientAssertionSigner;
use LumoAuth\Tests\Support\ContractFiles;
use LumoAuth\Tests\Support\FakeTransportException;
use LumoAuth\TraceContext;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\RequestInterface;

/**
 * sdk-contract/vectors/agent-ciba.json (a user's approval that the agent starts) and
 * the rules of an agent with an API key (vectors/request-address.json).
 */
final class AgentUserAuthorizationTest extends TestCase
{
    private const API = 'https://auth.acme.test/orgs/acme-corp/api/v1';
    private const DETAILS = ['type' => 'email_access', 'actions' => ['send'], 'identifier' => 'board@acme.com'];

    /** @var array<string, mixed> */
    private array $vector;
    private float $now = 1_800_000_000.0;
    /** @var list<float> */
    private array $sleeps = [];

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract is not checked out next to sdk-php.');
        }
        $this->vector = ContractFiles::load('vectors/agent-ciba.json');
        foreach (['LUMOAUTH_AGENT_API_KEY', 'LUMOAUTH_AGENT_CLIENT_SECRET', 'LUMOAUTH_AGENT_CLIENT_ID'] as $name) {
            putenv($name);
        }
    }

    #[\Override]
    protected function tearDown(): void
    {
        foreach (['LUMOAUTH_AGENT_API_KEY', 'LUMOAUTH_AGENT_CLIENT_SECRET', 'LUMOAUTH_AGENT_CLIENT_ID'] as $name) {
            putenv($name);
        }
    }

    /** @param array<string, mixed> $options */
    private function agent(array $options = []): LumoAuthAgent
    {
        $factory = new Psr17Factory();

        return new LumoAuthAgent(...$options + [
            'clientId' => 'agt_report_bot',
            'baseUrl' => 'https://auth.acme.test',
            'orgId' => 'acme-corp',
            'httpClient' => $this->fake,
            'requestFactory' => $factory,
            'streamFactory' => $factory,
            'clock' => fn (): float => $this->now,
            'sleep' => function (float $seconds): void {
                $this->sleeps[] = $seconds;
                $this->now += $seconds;
            },
        ]);
    }

    /** An agent with a secret that holds the access token of the vector already. */
    private function signedIn(): LumoAuthAgent
    {
        $this->fake->queue(200, ['access_token' => 'AGENT_ACCESS_TOKEN', 'token_type' => 'Bearer', 'expires_in' => 86400]);
        $agent = $this->agent(['clientSecret' => 'AGENT_SECRET']);
        $agent->authenticate();
        $this->fake->requests = [];

        return $agent;
    }

    /** @return array<string, string> */
    private static function form(RequestInterface $request): array
    {
        parse_str((string) $request->getBody(), $form);

        /** @var array<string, string> $form */
        return $form;
    }

    public function testTheStartCaseOfTheVector(): void
    {
        $case = $this->vector['start_case'];
        $input = $case['input'];
        $agent = $this->signedIn();
        $this->fake->queue(200, $case['answer']);
        $request = $agent->startUserAuthorization(
            $input['authorization_details'],
            loginHint: $input['login_hint'],
            bindingMessage: $input['binding_message'],
            requestedExpiry: $input['requested_expiry'],
            requestedTtl: $input['requested_ttl'],
        );
        $sent = $this->fake->last();
        self::assertSame(self::API . '/oauth/bc-authorize', (string) $sent->getUri());
        self::assertSame($case['authorization_header'], $sent->getHeaderLine('Authorization'));
        $form = self::form($sent);
        self::assertSame(json_decode($case['form']['authorization_details'], true), json_decode($form['authorization_details'], true));
        self::assertSame(array_diff_key($case['form'], ['authorization_details' => 1]), array_diff_key($form, ['authorization_details' => 1]));
        // The agent is the initiator: no client ID, secret, agent ID or scope.
        self::assertSame([], array_intersect(array_keys($form), ['client_id', 'client_secret', 'agent_id', 'scope']));
        self::assertTrue(TraceContext::isValidTraceparent($sent->getHeaderLine('traceparent')));
        self::assertSame($case['result'], ['auth_req_id' => $request->authReqId, 'expires_in' => $request->expiresIn, 'interval' => $request->interval]);

        // A list with exactly one object is the same request; an ID token hint names the user too.
        $this->fake->queue(200, ['auth_req_id' => 'r2']);
        $request = $agent->startUserAuthorization([self::DETAILS], idTokenHint: 'ID.TOKEN');
        $form = self::form($this->fake->last());
        self::assertSame(self::DETAILS, json_decode($form['authorization_details'], true));
        self::assertSame(['id_token_hint', 'authorization_details'], array_keys($form));
        // The defaults of an answer without them.
        self::assertSame(5, $request->interval);
        self::assertSame(300, $request->expiresIn);

        $this->fake->queue(200, ['expires_in' => 300]);
        $this->expectException(LumoAuthValidationError::class);
        $agent->startUserAuthorization(self::DETAILS, loginHint: 'ada@acme.com');
    }

    public function testInvalidStartInputsOfTheVectorAreRefusedBeforeAnyRequest(): void
    {
        $agent = $this->signedIn();
        foreach ($this->vector['invalid_start_inputs'] as $case) {
            try {
                $agent->startUserAuthorization(
                    array_key_exists('authorization_details', $case) ? $case['authorization_details'] : self::DETAILS,
                    loginHint: $case['login_hint'] ?? null,
                    idTokenHint: $case['id_token_hint'] ?? null,
                );
                self::fail($case['why'] . ' must be refused');
            } catch (LumoAuthValidationError) {
            }
        }
        foreach ([
            'a binding message of 256 characters' => ['bindingMessage' => str_repeat('m', 256)],
            'an expiry of 0' => ['requestedExpiry' => 0],
            'a type that is not a string' => ['authorizationDetails' => ['type' => 7]],
        ] as $what => $options) {
            try {
                $agent->startUserAuthorization(...$options + ['authorizationDetails' => self::DETAILS, 'loginHint' => 'ada@acme.com']);
                self::fail($what . ' must be refused');
            } catch (LumoAuthValidationError) {
            }
        }
        self::assertSame([], $this->fake->requests);
        $this->fake->queue(200, ['auth_req_id' => 'ok']);
        $agent->startUserAuthorization(self::DETAILS, loginHint: 'ada@acme.com', bindingMessage: str_repeat('é', 255));
        self::assertCount(1, $this->fake->requests);
    }

    public function testThePollFormsOfTheVector(): void
    {
        $signer = ClientAssertionSigner::generate('ES256', 'agent-key-1');
        foreach ($this->vector['poll_forms'] as $case) {
            $this->fake->requests = [];
            $agent = match ($case['credential']) {
                'client_secret' => $this->agent(['clientSecret' => 'AGENT_SECRET']),
                'private_key_jwt' => $this->agent(['privateKey' => $signer, 'dpop' => true]),
                'api_key' => $this->agent(['clientId' => null, 'apiKey' => 'agk_3f0c9a']),
                // PHP has no agent that holds only an access token.
                default => null,
            };
            if ($agent === null) {
                self::assertSame('access_token_only', $case['credential']);
                continue;
            }
            $this->fake->queue(400, ['error' => 'authorization_pending', 'error_description' => 'Waiting for the user.']);
            $poll = $agent->pollUserAuthorization('9d1c5f2e6b');
            self::assertTrue($poll->pending);
            self::assertFalse($poll->isApproved());
            self::assertSame('Waiting for the user.', $poll->description);
            // One request: the poll never signs the agent in first.
            self::assertCount(1, $this->fake->requests, $case['credential']);
            $sent = $this->fake->last();
            self::assertSame(self::API . '/oauth/token', (string) $sent->getUri());
            self::assertFalse($sent->hasHeader('Authorization'), $case['credential']);
            $form = self::form($sent);
            if ($case['credential'] === 'private_key_jwt') {
                self::assertSame(array_keys($case['form']), array_keys($form));
                $assertion = Jws::split($form['client_assertion']);
                self::assertSame('agt_report_bot', $assertion['payload']['sub']);
                self::assertSame(self::API, $assertion['payload']['aud']);
                unset($form['client_assertion'], $case['form']['client_assertion']);
                // The client has a DPoP signer: a proof for the token endpoint.
                self::assertSame(self::API . '/oauth/token', Jws::split($sent->getHeaderLine('DPoP'))['payload']['htu']);
            } else {
                self::assertFalse($sent->hasHeader('DPoP'));
            }
            self::assertSame($case['form'], $form, $case['credential']);
        }
        // A new assertion for each request.
        $agent = $this->agent(['privateKey' => $signer]);
        $this->fake->queue(400, ['error' => 'slow_down'])->queue(400, ['error' => 'authorization_pending']);
        self::assertTrue($agent->pollUserAuthorization('9d1c5f2e6b')->slowDown);
        $first = self::form($this->fake->last())['client_assertion'];
        $agent->pollUserAuthorization('9d1c5f2e6b');
        self::assertNotSame($first, self::form($this->fake->last())['client_assertion']);
    }

    public function testEveryPollCaseOfTheVector(): void
    {
        $classes = [
            'LumoAuthApprovalDeniedError' => LumoAuthApprovalDeniedError::class,
            'LumoAuthApprovalTimeoutError' => LumoAuthApprovalTimeoutError::class,
            'LumoAuthApiError' => LumoAuthApiError::class,
            'LumoAuthValidationError' => LumoAuthValidationError::class,
        ];
        $approved = null;
        foreach ($this->vector['poll_cases'] as $case) {
            if ($case['status'] === 200 && isset($case['body']['access_token'])) {
                $approved = $case['body'];
            }
        }
        self::assertNotNull($approved);
        foreach ($this->vector['poll_cases'] as $i => $case) {
            // One poll.
            $agent = $this->signedIn();
            $this->fake->queue($case['status'], $case['body']);
            try {
                $poll = $agent->pollUserAuthorization('9d1c5f2e6b');
                if (str_starts_with($case['poll'], 'pending')) {
                    self::assertTrue($poll->pending, "case $i");
                    self::assertSame(str_contains($case['poll'], 'slow_down'), $poll->slowDown, "case $i");
                    self::assertNull($poll->accessToken);
                } else {
                    self::assertSame('the token answer', $case['poll'], "case $i");
                    self::assertTrue($poll->isApproved());
                    self::assertSame($case['body']['access_token'], $poll->accessToken);
                    self::assertSame($case['body']['token_type'], $poll->tokenType);
                    self::assertSame($case['body']['expires_in'], $poll->expiresIn);
                    self::assertSame($case['body']['authorization_details'], $poll->authorizationDetails);
                    self::assertSame($case['body']['jit_request_id'], $poll->jitRequestId);
                    self::assertSame($case['body']['task_id'], $poll->taskId);
                    self::assertStringNotContainsString($case['body']['access_token'], print_r($poll, true));
                }
            } catch (\Throwable $e) {
                self::assertSame(1, preg_match('/^raise (\w+)$/', $case['poll'], $m), "case $i: " . $e->getMessage());
                self::assertInstanceOf($classes[$m[1]], $e, "case $i");
            }

            // The whole flow.
            $agent = $this->signedIn();
            $this->sleeps = [];
            $this->fake->queue(200, $this->vector['start_case']['answer'])->queue($case['status'], $case['body']);
            $continues = str_contains($case['require'], 'poll again');
            if ($continues) {
                $this->fake->queue(200, $approved);
            }
            $progress = [];
            try {
                $result = $agent->requireUserAuthorization(self::DETAILS, loginHint: 'ada@acme.com', onPending: static function (?string $text) use (&$progress): void { $progress[] = $text; });
            } catch (\Throwable $e) {
                self::assertSame(1, preg_match('/^raise (\w+)$/', $case['require'], $m), "case $i: " . $e->getMessage());
                self::assertInstanceOf($classes[$m[1]], $e, "case $i");
                continue;
            }
            // It returns only with a token.
            self::assertTrue($result->isApproved(), "case $i");
            self::assertSame($approved['access_token'], $result->accessToken);
            if ($continues) {
                self::assertSame(str_contains($case['require'], 'interval += 5') ? [5.0, 10.0] : [5.0, 5.0], $this->sleeps, "case $i");
                self::assertSame([$case['body']['error_description'] ?? null], $progress, "case $i");
                self::assertCount(3, $this->fake->requests);
            } else {
                self::assertSame('return the token answer', $case['require']);
                // No poll after the token answer.
                self::assertCount(2, $this->fake->requests);
            }
            // One public call: one trace ID.
            self::assertCount(1, array_unique(array_map(static fn (RequestInterface $r): ?string => TraceContext::traceIdOf($r->getHeaderLine('traceparent')), $this->fake->requests)));
        }
    }

    public function testRequireEndsWhenTheRequestExpiresAndDoesNotRepeatAfterATransportError(): void
    {
        $agent = $this->signedIn();
        $this->fake->queue(200, ['auth_req_id' => 'r1', 'expires_in' => 12, 'interval' => 5]);
        $this->fake->queue(400, ['error' => 'authorization_pending'])->queue(400, ['error' => 'authorization_pending']);
        try {
            $agent->requireUserAuthorization(self::DETAILS, loginHint: 'ada@acme.com');
            self::fail('The wait must end when the request expires.');
        } catch (LumoAuthApprovalTimeoutError) {
        }
        // The start and the two polls that fit in 12 seconds.
        self::assertCount(3, $this->fake->requests);

        $agent = $this->signedIn();
        $this->fake->queue(200, ['auth_req_id' => 'r2'])->fail(new FakeTransportException('connection reset'));
        $this->expectException(LumoAuthNetworkError::class);
        $agent->requireUserAuthorization(self::DETAILS, loginHint: 'ada@acme.com');
    }

    public function testADpopBoundAgentSendsAProofWithTheTokenHash(): void
    {
        $dpop = DpopProofSigner::generate();
        $this->fake->queue(200, ['access_token' => 'bound-token', 'token_type' => 'DPoP', 'expires_in' => 3600])->queue(200, ['auth_req_id' => 'r1']);
        $agent = $this->agent(['clientSecret' => 'AGENT_SECRET', 'dpop' => $dpop]);
        $agent->startUserAuthorization(self::DETAILS, loginHint: 'ada@acme.com');
        $sent = $this->fake->last();
        self::assertSame('DPoP bound-token', $sent->getHeaderLine('Authorization'));
        $proof = Jws::split($sent->getHeaderLine('DPoP'))['payload'];
        self::assertSame(DpopProofSigner::accessTokenHash('bound-token'), $proof['ath']);
        self::assertSame(self::API . '/oauth/bc-authorize', $proof['htu']);
    }

    // ── An agent with an API key ─────────────────────────────────────────

    public function testAnApiKeyAgentSendsTheKeyAsBearerAndRequestsNoToken(): void
    {
        $key = 'agk_3f0c9a_SECRET';
        $agent = $this->agent(['clientId' => null, 'apiKey' => $key]);
        self::assertSame([], $agent->authenticate());
        self::assertSame([], $this->fake->requests);

        $this->fake->queue(200, ['allowed' => true])->queue(200, ['recorded' => 1])->queue(200, ['auth_req_id' => 'r1']);
        self::assertTrue($agent->isAllowed('refunds:issue'));
        $agent->reportToolCalls([['tool' => 't', 'decision' => 'allowed']]);
        $agent->startUserAuthorization(self::DETAILS, loginHint: 'ada@acme.com');
        self::assertCount(3, $this->fake->requests);
        foreach ($this->fake->requests as $request) {
            self::assertStringStartsWith(self::API . '/', (string) $request->getUri());
            self::assertSame('Bearer ' . $key, $request->getHeaderLine('Authorization'));
            self::assertFalse($request->hasHeader('DPoP'));
            self::assertFalse($request->hasHeader('X-API-Key'));
            self::assertStringNotContainsString($key, (string) $request->getBody());
        }
        // LUMOAUTH_AGENT_API_KEY is the default of the option.
        putenv('LUMOAUTH_AGENT_API_KEY=' . $key);
        $this->fake->queue(200, ['allowed' => true]);
        $this->agent(['clientId' => null])->isAllowed('refunds:issue');
        self::assertSame('Bearer ' . $key, $this->fake->last()->getHeaderLine('Authorization'));
        // A secret wins over an API key of the environment.
        $this->fake->queue(200, ['access_token' => 'at', 'expires_in' => 300])->queue(200, ['allowed' => true]);
        $this->agent(['clientSecret' => 'AGENT_SECRET'])->isAllowed('refunds:issue');
        self::assertSame('Bearer at', $this->fake->last()->getHeaderLine('Authorization'));
    }

    public function testAnApiKeyIsNeverUsedInPlaceOfAnAccessToken(): void
    {
        $key = 'agk_3f0c9a_SECRET';
        $agent = $this->agent(['clientId' => null, 'apiKey' => $key]);
        foreach ([
            'accessToken' => static fn () => $agent->accessToken(),
            'getMcpToken' => static fn () => $agent->getMcpToken('https://mcp.example.com/mcp'),
            'requestWorkloadGrant' => static fn () => $agent->requestWorkloadGrant('https://auth.tickets.example'),
            'requestTransactionToken' => static fn () => $agent->requestTransactionToken('USER_ACCESS_TOKEN'),
            // The general client of the agent would take its credential as the subject token.
            'mcp->exchange' => static fn () => $agent->lumo->mcp->exchange('https://mcp.example.com/mcp'),
            'tokenExchange (subject)' => static fn () => $agent->lumo->auth->tokenExchange($key),
            'tokenExchange (actor)' => static fn () => $agent->lumo->auth->tokenExchange('USER_TOKEN', actorToken: $key),
            'delegation->exchange' => static fn () => $agent->delegation->exchange('USER_TOKEN', $key),
        ] as $what => $call) {
            try {
                $call();
                self::fail($what . ' must be refused for an agent with an API key');
            } catch (LumoAuthConfigError $e) {
                self::assertStringNotContainsString($key, $e->getMessage() . $e->getTraceAsString(), $what);
            }
        }
        // The key does not go to another origin.
        try {
            $agent->lumo->http()->request('GET', 'https://other.example/x');
            self::fail('The key must not go to another server.');
        } catch (LumoAuthValidationError) {
        }
        self::assertSame([], $this->fake->requests);
        // It is in no debug form.
        $dump = print_r($agent, true) . var_export($agent->__debugInfo(), true);
        self::assertStringNotContainsString($key, $dump);
        self::assertStringContainsString('api_key', $dump);
    }

    public function testApiKeyConfigurationErrors(): void
    {
        $key = 'agk_3f0c9a_SECRET';
        foreach ([
            'a key with a secret' => ['apiKey' => $key, 'clientSecret' => 'AGENT_SECRET'],
            'a key with a private key' => ['apiKey' => $key, 'privateKey' => ClientAssertionSigner::generate()],
            'all three' => ['apiKey' => $key, 'clientSecret' => 'AGENT_SECRET', 'privateKey' => ClientAssertionSigner::generate()],
            'a key with DPoP' => ['apiKey' => $key, 'dpop' => true],
            'a key with a DPoP signer' => ['apiKey' => $key, 'dpop' => DpopProofSigner::generate()],
            'an organization key' => ['apiKey' => 'lmk_ORG_SECRET'],
            'a key with white space' => ['apiKey' => 'agk_a b_SECRET'],
        ] as $what => $options) {
            try {
                $this->agent($options);
                self::fail($what . ' must be refused');
            } catch (LumoAuthConfigError $e) {
                // The value is never shown, also not a value of another kind.
                self::assertStringNotContainsString('SECRET', $e->getMessage(), $what);
            }
        }
        putenv('LUMOAUTH_AGENT_API_KEY=lmk_ORG_SECRET');
        try {
            $this->agent(['clientId' => null]);
            self::fail('A key of another kind in the environment must be refused.');
        } catch (LumoAuthConfigError $e) {
            self::assertStringNotContainsString('SECRET', $e->getMessage());
            self::assertStringContainsString('LUMOAUTH_AGENT_API_KEY', $e->getMessage());
        }
        self::assertSame([], $this->fake->requests);
    }
}
