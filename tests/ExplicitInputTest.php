<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\LumoAuth;
use LumoAuth\LumoAuthAgent;
use PHPUnit\Framework\Attributes\DataProvider;

/** An empty subject or token never becomes a call for somebody else. Null still means "not given". */
final class ExplicitInputTest extends TestCase
{
    protected function tearDown(): void
    {
        putenv('LUMOAUTH_API_KEY');
        putenv('LUMOAUTH_AGENT_API_KEY');
        parent::tearDown();
    }

    /** @return iterable<string, array{0: string}> */
    public static function blanks(): iterable
    {
        yield 'empty' => [''];
        yield 'blank' => [" \t"];
    }

    #[DataProvider('blanks')]
    public function testAnEmptySubjectOrTokenIsRefusedBeforeAnyRequest(string $blank): void
    {
        $lumo = $this->client(clientId: 'client_1', clientSecret: 'cs_1', tokenProvider: static fn (): string => 'at-service');
        $agent = new LumoAuthAgent(clientId: 'agt_1', clientSecret: 's', dpop: DpopProofSigner::generate(), baseUrl: 'https://auth.acme.test', orgId: 'acme-corp', httpClient: $this->fake);
        $calls = [
            'userinfo' => fn () => $lumo->auth->userinfo($blank),
            'mcp->exchange' => fn () => $lumo->mcp->exchange('https://mcp.example.com/mcp', $blank),
            'mcp->getToken' => fn () => $lumo->mcp->getToken('https://mcp.example.com/mcp', $blank),
            'mcp->authorizeTool' => fn () => $lumo->mcp->authorizeTool('mcp_1', 'user', $blank, 'search'),
            'getConnectionToken' => fn () => $lumo->agents->getConnectionToken('conn_1', $blank),
            'attest' => fn () => $lumo->agents->attest($blank, 'att'),
            'jit->createTask' => fn () => $lumo->jit->createTask('t', onBehalfOf: $blank),
            'approvals->create' => fn () => $lumo->approvals->create('t', 'r', $blank),
            'tokenExchange subject' => fn () => $lumo->auth->tokenExchange($blank),
            'tokenExchange actor' => fn () => $lumo->auth->tokenExchange('at-user', $blank),
            'delegation->exchange' => fn () => $lumo->delegation->exchange('at-user', $blank),
            'registerClient' => fn () => $lumo->auth->registerClient(['client_name' => 'x'], $blank),
            'introspect' => fn () => $lumo->auth->introspect($blank),
            'backchannelAuthorize' => fn () => $lumo->auth->backchannelAuthorize('openid', loginHint: 'ada@acme.com', idTokenHint: $blank),
            'check userId' => fn () => $lumo->permissions->check('a.b', userId: $blank),
            'check agentId' => fn () => $lumo->permissions->check('a.b', agentId: $blank),
            'dpopHeaders' => fn () => $agent->dpopHeaders('GET', 'https://mcp.example.com/mcp', $blank),
        ];
        foreach ($calls as $what => $call) {
            try {
                $call();
                self::fail("$what must be refused");
            } catch (LumoAuthValidationError) {
                self::assertSame([], $this->fake->requests, $what);
            }
        }
    }

    #[DataProvider('blanks')]
    public function testAnEmptyApiKeyDoesNotFallBackToTheEnvironment(string $blank): void
    {
        putenv('LUMOAUTH_API_KEY=lmk_env');
        putenv('LUMOAUTH_AGENT_API_KEY=agk_env');
        self::assertSame('lmk_env', (new LumoAuth(httpClient: $this->fake))->http()->apiKey(), 'left out: the environment');
        foreach ([fn () => new LumoAuth(apiKey: $blank, httpClient: $this->fake), fn () => new LumoAuthAgent(apiKey: $blank, httpClient: $this->fake)] as $create) {
            try {
                $create();
                self::fail('an empty API key must be refused');
            } catch (LumoAuthValidationError $e) {
                self::assertStringContainsString('apiKey', $e->getMessage());
            }
        }
    }

    #[DataProvider('blanks')]
    public function testAnEmptyTokenOfTheProviderIsNotReplacedByTheApiKey(string $blank): void
    {
        $lumo = $this->client(tokenProvider: static fn (): string => $blank);
        try {
            $lumo->permissions->check('a.b');
            self::fail('an empty token must be refused');
        } catch (LumoAuthValidationError) {
            self::assertSame([], $this->fake->requests);
        }
        // null says that there is no token.
        $this->client(tokenProvider: static fn (): ?string => null)->permissions->check('a.b');
        self::assertSame('lk_test', $this->fake->last()->getHeaderLine('X-API-Key'));
    }

    #[DataProvider('blanks')]
    public function testAnEmptyClientSecretOrPrivateKeyIsRefused(string $blank): void
    {
        putenv('LUMOAUTH_CLIENT_SECRET=cs_env');
        putenv('LUMOAUTH_AGENT_CLIENT_SECRET=acs_env');
        putenv('LUMOAUTH_AGENT_API_KEY=');
        $client = fn (?string $secret) => new LumoAuth(httpClient: $this->fake, orgId: 'acme', clientId: 'c', clientSecret: $secret);
        $auth = $this->client()->auth;
        $calls = [
            'the client' => fn () => $client($blank),
            'the secret of an agent' => fn () => new LumoAuthAgent(clientId: 'agt_1', clientSecret: $blank, httpClient: $this->fake),
            'the key of an agent' => fn () => new LumoAuthAgent(clientId: 'agt_1', privateKey: $blank, httpClient: $this->fake),
            'exchangeCode' => fn () => $auth->exchangeCode('code', 'https://a.test/cb', 'c', $blank),
            'refreshToken' => fn () => $auth->refreshToken('rt', 'c', $blank),
            'clientCredentials' => fn () => $auth->clientCredentials('c', $blank),
            'tokenExchange' => fn () => $auth->tokenExchange('at', clientId: 'c', clientSecret: $blank),
            'tokenExchange, assertion' => fn () => $auth->tokenExchange('at', clientId: 'c', clientAssertion: $blank),
            'revoke' => fn () => $auth->revoke('rt', null, 'c', $blank),
        ];
        try {
            foreach ($calls as $what => $call) {
                try {
                    $call();
                    self::fail("$what: an empty value must be refused");
                } catch (LumoAuthValidationError $e) {
                    self::assertStringContainsString('is empty', $e->getMessage(), $what);
                }
            }
            self::assertSame([], $this->fake->requests);
            // null, and an empty value of the environment, keep the default.
            self::assertTrue($client(null)->auth->__debugInfo()['hasClientSecret']);
            putenv('LUMOAUTH_CLIENT_SECRET=');
            self::assertFalse($client(null)->auth->__debugInfo()['hasClientSecret']);
        } finally {
            foreach (['LUMOAUTH_CLIENT_SECRET', 'LUMOAUTH_AGENT_CLIENT_SECRET', 'LUMOAUTH_AGENT_API_KEY'] as $name) {
                putenv($name);
            }
        }
    }

    public function testTheSymfonyBundleReadsAnEmptySecretAsUnset(): void
    {
        $lumo = \LumoAuth\Symfony\LumoAuthBundle::createClient('', null, 'acme', 'c', '', null, $this->fake);
        self::assertFalse($lumo->auth->__debugInfo()['hasClientSecret']);
    }
}
