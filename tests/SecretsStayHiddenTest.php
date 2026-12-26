<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\AAuth\Signer;
use LumoAuth\Enrollment\EnrollmentStart;
use LumoAuth\Error\LumoAuthError;
use LumoAuth\Error\LumoAuthNetworkError;
use LumoAuth\Jose\SigningKey;
use LumoAuth\LumoAuth;
use LumoAuth\LumoAuthAgent;
use LumoAuth\OAuth\BackchannelAuthorization;
use LumoAuth\OAuth\ClientAuth;
use LumoAuth\OAuth\DeviceAuthorization;
use LumoAuth\OAuth\IdentityAssertion;
use LumoAuth\OAuth\PushedAuthorizationRequest;
use LumoAuth\OAuth\TransactionToken;
use LumoAuth\OAuth\UserAuthorization;
use LumoAuth\OAuth\WorkloadGrant;
use LumoAuth\Resource\ApprovalResult;
use LumoAuth\Secret;
use LumoAuth\Verify\DpopRequest;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Client\RequestExceptionInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/** Dumps, serialization and stack traces hold no credential. */
final class SecretsStayHiddenTest extends TestCase
{
    private static function dump(mixed $value): string
    {
        ob_start();
        var_dump($value);

        $text = (string) ob_get_clean() . print_r($value, true);
        if (class_exists(\Symfony\Component\VarDumper\Cloner\VarCloner::class)) {
            // dump() and dd() list private properties too, whatever __debugInfo() says.
            $text .= (new \Symfony\Component\VarDumper\Dumper\CliDumper())->dump((new \Symfony\Component\VarDumper\Cloner\VarCloner())->cloneVar($value), true);
        }

        return $text;
    }

    public function testDumpsAndSerializationHoldNoCredential(): void
    {
        $lumo = $this->client(apiKey: 'lmk_SECRET', clientId: 'client_1', clientSecret: 'cs_SECRET');
        $token = 'at_SECRET';
        $asUser = $this->client(apiKey: null, tokenProvider: static fn (): string => $token);
        $agent = new LumoAuthAgent(clientId: 'agt_1', clientSecret: 'cs_SECRET', baseUrl: 'https://auth.acme.test', orgId: 'acme-corp', httpClient: $this->fake);
        $this->fake->queue(200, ['access_token' => 'at_SECRET', 'expires_in' => 300]);
        self::assertSame('at_SECRET', $agent->accessToken());
        $objects = [
            $lumo, $lumo->http(), $lumo->auth, $lumo->poppy, $lumo->mcp, $lumo->delegation, $lumo->permissions, $asUser, $agent,
            ClientAuth::secretBasic('c', 'cs_SECRET'), ClientAuth::clientAssertion('c', 'ca_SECRET'), Secret::of('SECRET'),
        ];
        foreach ($objects as $object) {
            self::assertStringNotContainsString('SECRET', self::dump($object), $object::class);
            $this->refusesSerialization($object);
        }
        self::assertStringContainsString('API key', self::dump($lumo), 'the kind of the credential is shown');
        self::assertStringContainsString('client_1', self::dump($lumo->auth));
    }

    public function testDumpsOfATokenUserHoldNoToken(): void
    {
        $users = [new \LumoAuth\Symfony\Security\LumoAuthUser('u1', ['sub' => 'u1'], token: 'at_SECRET')];
        if (interface_exists(\Illuminate\Contracts\Auth\Authenticatable::class)) {
            $users[] = new \LumoAuth\Laravel\Auth\LumoAuthUser(['sub' => 'u1'], 'at_SECRET');
        }
        foreach ($users as $user) {
            self::assertSame('at_SECRET', $user->token());
            self::assertStringNotContainsString('SECRET', self::dump($user) . serialize($user), $user::class);
            // The session copy works, without the token.
            $copy = unserialize(serialize($user));
            self::assertNull($copy->token());
            self::assertSame(['sub' => 'u1'], $copy instanceof \LumoAuth\Laravel\Auth\LumoAuthUser ? $copy->claims() : $copy->getClaims());
        }
    }

    public function testDumpsOfAPrivateKeyHoldThePublicPartOnly(): void
    {
        $seed = str_repeat('SEED-5!-', 4);
        $signer = new Signer($seed);
        self::assertStringNotContainsString('SEED-5!-', self::dump($signer));
        self::assertStringNotContainsString('SEED-5!-', self::dump(SigningKey::fromEd25519Seed($seed)));
        $this->refusesSerialization($signer);
        $this->refusesSerialization(SigningKey::generate('EdDSA'));
    }

    public function testDumpsOfAnswersHoldNoCode(): void
    {
        $answers = [
            DeviceAuthorization::fromArray(['device_code' => 'SECRET', 'user_code' => 'SECRET', 'verification_uri' => 'https://x.test', 'verification_uri_complete' => 'https://x.test?c=SECRET']),
            BackchannelAuthorization::fromArray(['auth_req_id' => 'SECRET']),
            PushedAuthorizationRequest::fromArray(['request_uri' => 'SECRET', 'expires_in' => 60]),
            new ApprovalResult(status: 'approved', token: 'SECRET', taskId: 't1'),
            new TransactionToken('SECRET', 300),
            new WorkloadGrant('SECRET', 300, 'orders:read', 'https://as.example'),
            new IdentityAssertion('SECRET', 300, 'orders:read', 'https://as.example'),
            new UserAuthorization(pending: false, accessToken: 'SECRET', tokenType: 'DPoP', raw: ['access_token' => 'SECRET']),
            new DpopRequest('GET', 'https://api.example.com/x', 'SECRET'),
        ];
        foreach ($answers as $answer) {
            self::assertStringNotContainsString('SECRET', self::dump($answer) . var_export($answer, true) . json_encode($answer), $answer::class);
            // A web application keeps such an answer in its session.
            $copy = unserialize(serialize($answer));
            self::assertEquals($answer, $copy);
            foreach ((new \ReflectionClass($answer))->getConstant('HIDDEN') as $member) {
                self::assertTrue(isset($answer->{$member}), $answer::class . " $member");
                self::assertStringContainsString('SECRET', json_encode($answer->{$member}), $answer::class . " $member");
                self::assertSame($answer->{$member}, $copy->{$member});
                try {
                    $answer->{$member} = 'x';
                    self::fail('the member is read-only');
                } catch (\Error $e) {
                    self::assertStringContainsString('Cannot modify', $e->getMessage());
                }
            }
        }
        self::assertNotEquals(new TransactionToken('a'), new TransactionToken('b'), 'two answers with different tokens differ');
        self::assertFalse(isset((new UserAuthorization(pending: true))->accessToken));

        $start = new EnrollmentStart('SECRET', 'ABCD-EFGH', 'https://x.test', 'https://x.test?c=1', 'fp', 600, 5);
        self::assertStringNotContainsString('SECRET', self::dump($start) . var_export($start, true));
        self::assertSame('SECRET', $start->enrollmentCode());
    }

    /** What a session of an earlier version of the SDK holds is still read. */
    public function testAnAnswerThatAnEarlierVersionSerializedIsRead(): void
    {
        $old = sprintf('O:%d:"%s":3:{s:5:"token";s:5:"tok-1";s:9:"expiresIn";i:300;s:15:"issuedTokenType";s:1:"t";}', strlen(TransactionToken::class), TransactionToken::class);
        self::assertEquals(new TransactionToken('tok-1', 300, 't'), unserialize($old));
    }

    /** @return iterable<string, array{0: bool, 1: \Closure(LumoAuth): mixed, 2: string}> */
    public static function failingCalls(): iterable
    {
        yield 'approval' => [false, static fn (LumoAuth $l) => $l->approvals->redeem('SECRETtoken'), 'POST https://auth.acme.test/orgs/acme-corp/api/v1/agents/me/approvals/{token}/redeem failed'];
        yield 'approval on a custom domain' => [true, static fn (LumoAuth $l) => $l->approvals->status('SECRETtoken'), 'GET https://auth.acme.test/api/v1/agents/me/approvals/{token}/status failed'];
        yield 'a token with characters that are encoded' => [false, static fn (LumoAuth $l) => $l->approvals->status('SECRET/to ken'), '/approvals/{token}/status failed'];
        yield 'a path of your own' => [false, static fn (LumoAuth $l) => $l->http()->request('GET', '/orgs/acme-corp/api/v1/other/SECRET-1/items', query: ['code' => 'SECRET-2']), 'GET https://auth.acme.test/orgs/acme-corp/api/v1/other/{…}/items?… failed'];
        yield 'another server' => [false, static fn (LumoAuth $l) => $l->http()->request('GET', 'https://rs.example:8443/v1/SECRET-1?t=SECRET-2', headers: ['Authorization' => 'Bearer SECRET-3'], auth: false), 'GET https://rs.example:8443/v1/{…}?… failed'];
    }

    /** @param \Closure(LumoAuth): mixed $call */
    #[DataProvider('failingCalls')]
    public function testANetworkErrorHoldsNoSecret(bool $customDomain, \Closure $call, string $expected): void
    {
        $client = new class () implements ClientInterface {
            public function sendRequest(RequestInterface $request): ResponseInterface
            {
                // As Guzzle and Symfony do: the URL is in the text, and the exception holds the request.
                $text = sprintf('cURL error 7: no route for %s (path %s, key %s, %s)', $request->getUri(), $request->getUri()->getPath(), $request->getHeaderLine('X-API-Key'), $request->getHeaderLine('Authorization'));

                throw new class ($text, $request) extends \RuntimeException implements RequestExceptionInterface {
                    public function __construct(string $message, private readonly RequestInterface $request)
                    {
                        parent::__construct($message, 7);
                    }

                    public function getRequest(): RequestInterface
                    {
                        return $this->request;
                    }
                };
            }
        };
        $factory = new Psr17Factory();
        $lumo = $customDomain
            ? new LumoAuth(apiKey: 'lmk_SECRET', customDomain: 'auth.acme.test', httpClient: $client, requestFactory: $factory, streamFactory: $factory)
            : new LumoAuth(apiKey: 'lmk_SECRET', baseUrl: 'https://auth.acme.test', orgId: 'acme-corp', httpClient: $client, requestFactory: $factory, streamFactory: $factory);
        try {
            $call($lumo);
            self::fail('the call must fail');
        } catch (LumoAuthNetworkError $e) {
            self::assertStringContainsString($expected, $e->getMessage());
            self::assertStringContainsString('cURL error 7: no route', $e->getMessage());
            self::assertSame(7, $e->getPrevious()->getCode());
            for ($error = $e; $error !== null; $error = $error->getPrevious()) {
                self::assertStringNotContainsString('SECRET', $error->getMessage());
                self::assertNotInstanceOf(RequestExceptionInterface::class, $error);
            }
        }
    }

    private function refusesSerialization(object $object): void
    {
        try {
            serialize($object);
            self::fail($object::class . ' must not be serialized');
        } catch (\LogicException) {
            $this->addToAssertionCount(1);
        }
    }

    public function testStackTracesHoldNoCredential(): void
    {
        if (PHP_VERSION_ID < 80200) {
            self::markTestSkipped('#[SensitiveParameter] needs PHP 8.2.');
        }
        $before = ini_set('zend.exception_ignore_args', '0');
        try {
            $lumo = $this->client(apiKey: 'lmk_SECRET');
            $aauth = new \LumoAuth\AAuth\AAuthClient(Signer::generateKeypair()[0], $lumo->http(), orgId: 'acme-corp');
            $calls = [
                'exchangeCode' => fn () => $lumo->auth->exchangeCode('code-SECRET', 'https://a.test/cb', 'c', 'cs-SECRET', 'verifier-SECRET'),
                'refreshToken' => fn () => $lumo->auth->refreshToken('rt-SECRET', 'c', 'cs-SECRET'),
                'revoke' => fn () => $lumo->auth->revoke('rt-SECRET', null, 'c', 'cs-SECRET'),
                'tokenExchange' => fn () => $lumo->auth->tokenExchange('at-SECRET', 'at2-SECRET', clientId: 'c', clientAssertion: 'ca-SECRET'),
                'userinfo' => fn () => $lumo->auth->userinfo('at-SECRET'),
                'clientCredentials' => fn () => $lumo->auth->clientCredentials('c', 'cs-SECRET'),
                'delegation' => fn () => $lumo->delegation->exchange('at-SECRET', 'at2-SECRET'),
                'mcp' => fn () => $lumo->mcp->exchange('https://mcp.example.com/mcp', 'at-SECRET'),
                'approval' => fn () => $lumo->approvals->redeem('ap-SECRET'),
                'attest' => fn () => $lumo->agents->attest('agt_1', 'att-SECRET'),
                'aauth' => fn () => $aauth->requestAuthorization('rt-SECRET', 'read', 'at-SECRET'),
                'aauth request' => fn () => $aauth->signedRequest('GET', 'https://rs.example/x', 'at-SECRET'),
            ];
            foreach ($calls as $what => $call) {
                $this->fake->fail(new Support\FakeTransportException('no connection'));
                try {
                    $call();
                    self::fail("$what must throw");
                } catch (LumoAuthError $e) {
                    self::assertNotSame([], array_filter(array_column($e->getTrace(), 'args')), 'the trace has arguments');
                    foreach ($e->getTrace() as $frame) {
                        if (str_starts_with($frame['class'] ?? '', 'LumoAuth\\') && !str_starts_with($frame['class'], 'LumoAuth\\Tests\\')) {
                            self::assertStringNotContainsString('SECRET', self::arguments($frame['args'] ?? []), $what . ': ' . $frame['class'] . '::' . $frame['function'] . '()');
                        }
                    }
                }
            }
        } finally {
            ini_set('zend.exception_ignore_args', (string) $before);
        }
    }

    /** The scalars and arrays of a frame, as an error tracker records them. */
    private static function arguments(mixed $value): string
    {
        return is_array($value) ? implode(' ', array_map(self::arguments(...), $value)) : (is_scalar($value) ? (string) $value : '');
    }
}
