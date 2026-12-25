<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthNotFoundError;
use LumoAuth\Error\LumoAuthPermissionDeniedError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Jose\Jwk;
use LumoAuth\Jose\Jws;
use LumoAuth\LumoAuthAgent;
use LumoAuth\OAuth\ClientAssertionSigner;
use LumoAuth\TraceContext;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\RequestInterface;

final class AgentClientTest extends TestCase
{
    private const API = 'https://auth.acme.test/orgs/acme-corp/api/v1';
    private float $now = 1_800_000_000.0;

    /** @param array<string, mixed> $options */
    private function agent(array $options = []): LumoAuthAgent
    {
        $factory = new Psr17Factory();

        return new LumoAuthAgent(...$options + [
            'clientId' => 'agt_1',
            'clientSecret' => 'agent-secret',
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

    public function testTheTokenIsFetchedOnceRenewedAndSentOnEveryCall(): void
    {
        $this->fake
            ->queue(200, ['access_token' => 'at-1', 'token_type' => 'Bearer', 'expires_in' => 300, 'scope' => 'refunds:issue'])
            ->queue(200, ['allowed' => true, 'action' => 'refunds:issue'])
            ->queue(200, ['allowed' => false])
            ->queue(200, ['access_token' => 'at-2', 'token_type' => 'Bearer', 'expires_in' => 300])
            ->queue(200, ['allowed' => true]);
        $agent = $this->agent();
        $traceparent = '00-f8106ce6bcb296f31902492905eee06d-a1b2c3d4e5f60718-01';

        self::assertTrue($agent->isAllowed('refunds:issue', ['amount' => 40], $traceparent));
        [$token, $ask] = $this->fake->requests;
        self::assertSame(self::API . '/oauth/token', (string) $token->getUri());
        self::assertSame(['grant_type' => 'client_credentials', 'client_id' => 'agt_1', 'client_secret' => 'agent-secret'], self::form($token));
        self::assertSame(self::API . '/agents/ask', (string) $ask->getUri());
        self::assertSame('Bearer at-1', $ask->getHeaderLine('Authorization'));
        self::assertSame($traceparent, $ask->getHeaderLine('traceparent'));
        self::assertSame($traceparent, $token->getHeaderLine('traceparent'), 'the sign-in of this call belongs to the same trace');
        self::assertSame(['action' => 'refunds:issue', 'context' => ['amount' => 40]], json_decode((string) $ask->getBody(), true));
        self::assertSame(['refunds:issue'], $agent->tokenScopes());

        self::assertFalse($agent->isAllowed('refunds:issue'));
        $started = $this->fake->last()->getHeaderLine('traceparent');
        self::assertMatchesRegularExpression('/^00-[0-9a-f]{32}-[0-9a-f]{16}-00$/', $started, 'the SDK starts a trace when the caller names none');
        self::assertNotSame(TraceContext::traceIdOf($traceparent), TraceContext::traceIdOf($started));
        self::assertCount(3, $this->fake->requests, 'the token is reused');

        $this->now += 241; // 60 s before expiry
        self::assertTrue($agent->isAllowed('refunds:issue'));
        self::assertCount(5, $this->fake->requests);
        self::assertSame('Bearer at-2', $this->fake->last()->getHeaderLine('Authorization'));
    }

    public function testAPrivateKeyJwtAgentSignsAnAssertionPerToken(): void
    {
        $signer = ClientAssertionSigner::generate('ES256', 'agent-2026-11');
        $this->fake->queue(200, ['access_token' => 'at', 'expires_in' => 300])->queue(200, ['sub' => 'agent_agt_1', 'capabilities' => ['invoices:*']]);
        $agent = $this->agent(['clientSecret' => null, 'privateKey' => $signer]);

        self::assertTrue($agent->hasCapability('Invoices.Read'));
        self::assertFalse($agent->hasCapability('refunds:issue'));
        $form = self::form($this->fake->requests[0]);
        self::assertArrayNotHasKey('client_secret', $form);
        self::assertSame(ClientAssertionSigner::CLIENT_ASSERTION_TYPE, $form['client_assertion_type']);
        $assertion = Jws::split($form['client_assertion']);
        self::assertSame(['agt_1', 'agt_1', self::API], [$assertion['payload']['iss'], $assertion['payload']['sub'], $assertion['payload']['aud']]);
        self::assertSame('client-authentication+jwt', $assertion['header']['typ']);
        self::assertTrue(Jwk::verify($signer->publicJwk(), 'ES256', $assertion['signingInput'], $assertion['signature']));

        // A PEM works as well (kid from keyId).
        $pemAgent = $this->agent(['clientSecret' => null, 'privateKey' => $signer->toPem(), 'keyId' => 'agent-2026-11']);
        self::assertSame('agent-2026-11', Jws::split($pemAgent->clientAssertion())['header']['kid']);
    }

    public function testADpopBoundTokenCarriesAProofOnEveryRequest(): void
    {
        $dpop = DpopProofSigner::generate();
        $this->fake
            ->queue(200, ['access_token' => 'at-dpop', 'token_type' => 'DPoP', 'expires_in' => 300])
            ->queue(200, ['allowed' => true]);
        $agent = $this->agent(['dpop' => $dpop]);
        $agent->ask('reports:read');

        [$token, $ask] = $this->fake->requests;
        $tokenProof = Jws::split($token->getHeaderLine('DPoP'))['payload'];
        self::assertSame(self::API . '/oauth/token', $tokenProof['htu']);
        self::assertArrayNotHasKey('ath', $tokenProof);
        self::assertSame('DPoP at-dpop', $ask->getHeaderLine('Authorization'));
        $askProof = Jws::split($ask->getHeaderLine('DPoP'));
        self::assertSame(self::API . '/agents/ask', $askProof['payload']['htu']);
        self::assertSame(DpopProofSigner::accessTokenHash('at-dpop'), $askProof['payload']['ath']);
        self::assertSame($dpop->key->jwkMembers(), $askProof['header']['jwk']);
        self::assertSame('DPoP', $agent->tokenType());
        $headers = $agent->dpopHeaders('POST', 'https://mcp.example.com/mcp');
        self::assertSame('DPoP at-dpop', $headers['Authorization']);

        // A server that answers Bearer: the plain scheme, no proof.
        $this->fake->requests = [];
        $this->fake->queue(200, ['access_token' => 'at-plain', 'token_type' => 'Bearer', 'expires_in' => 300])->queue(200, ['allowed' => true]);
        $plain = $this->agent(['dpop' => true]);
        $plain->ask('reports:read');
        self::assertSame('Bearer at-plain', $this->fake->last()->getHeaderLine('Authorization'));
        self::assertFalse($this->fake->last()->hasHeader('DPoP'));
    }

    public function testTokenVault(): void
    {
        $this->fake
            ->queue(200, ['access_token' => 'at', 'expires_in' => 300])
            ->queue(200, ['agent' => ['agent_id' => 'agt_1'], 'connections' => [['connection_id' => 'conn_gh', 'provider' => 'github', 'user_delegated' => true]], 'data' => []])
            ->queue(200, ['access_token' => 'gho_secret', 'token_type' => 'Bearer', 'expires_at' => '2026-11-28T10:00:00+00:00', 'scopes' => ['repo']])
            ->queue(200, ['access_token' => 'gho_machine', 'token_type' => 'Bearer', 'expires_at' => null, 'scopes' => []])
            ->queue(404, ['error' => 'grant_not_found']);
        $agent = $this->agent();

        self::assertSame('conn_gh', $agent->listConnections()[0]['connection_id']);
        self::assertSame(self::API . '/agents/me/connections', (string) $this->fake->last()->getUri());
        self::assertSame('GET', $this->fake->last()->getMethod());

        self::assertSame('gho_secret', $agent->getConnectionToken('conn_gh', 'maya@example.com')['access_token']);
        $request = $this->fake->last();
        self::assertSame('POST', $request->getMethod());
        self::assertSame(self::API . '/agents/me/connections/conn_gh/token', (string) $request->getUri());
        self::assertSame('{"user_id":"maya@example.com"}', (string) $request->getBody());
        self::assertSame('application/json', $request->getHeaderLine('Content-Type'));
        self::assertSame('Bearer at', $request->getHeaderLine('Authorization'));

        $agent->getConnectionToken('conn_gh');
        self::assertSame('{}', (string) $this->fake->last()->getBody());

        try {
            $agent->getConnectionToken('conn_gh', 'nobody@example.com');
            self::fail('grant_not_found must be thrown');
        } catch (LumoAuthNotFoundError $e) {
            self::assertSame('grant_not_found', $e->errorCode);
        }
        $this->expectException(LumoAuthValidationError::class);
        $agent->getConnectionToken(' ');
    }

    public function testVaultRefusalsAreTyped(): void
    {
        $this->fake->queue(200, ['access_token' => 'at', 'expires_in' => 300])->queue(403, ['error' => 'agent_not_allowed']);
        $this->expectException(LumoAuthPermissionDeniedError::class);
        $this->agent()->getConnectionToken('conn_x');
    }

    public function testMcpTokenExchangeWithDpop(): void
    {
        $dpop = DpopProofSigner::generate();
        $this->fake
            ->queue(200, ['access_token' => 'at', 'token_type' => 'DPoP', 'expires_in' => 300])
            ->queue(200, ['access_token' => 'mcp-at', 'token_type' => 'DPoP', 'expires_in' => 300, 'issued_token_type' => 'urn:ietf:params:oauth:token-type:access_token']);
        $token = $this->agent(['dpop' => $dpop])->getMcpToken('https://mcp.example.com/mcp');

        self::assertSame('mcp-at', $token['access_token']);
        $exchange = $this->fake->last();
        $form = self::form($exchange);
        self::assertSame('urn:ietf:params:oauth:grant-type:token-exchange', $form['grant_type']);
        self::assertSame('at', $form['subject_token']);
        self::assertSame('https://mcp.example.com/mcp', $form['resource']);
        self::assertFalse($exchange->hasHeader('Authorization'));
        self::assertSame(self::API . '/oauth/token', Jws::split($exchange->getHeaderLine('DPoP'))['payload']['htu']);
    }

    public function testWorkloadAttestationWithDpop(): void
    {
        $dpop = DpopProofSigner::generate();
        $this->fake
            ->queue(401, ['error' => 'use_dpop_nonce'], ['DPoP-Nonce' => 'n-att', 'WWW-Authenticate' => 'DPoP error="use_dpop_nonce"'])
            ->queue(200, ['access_token' => 'at', 'token_type' => 'DPoP', 'expires_in' => 900]);
        $lumo = $this->client();
        $answer = $lumo->agents->attest('agt_1', 'eyJ.oidc', dpop: $dpop);
        self::assertSame('DPoP', $answer['token_type']);
        self::assertCount(2, $this->fake->requests);
        $proof = Jws::split($this->fake->last()->getHeaderLine('DPoP'))['payload'];
        self::assertSame(self::API . '/agents/agt_1/attest', $proof['htu']);
        self::assertSame('n-att', $proof['nonce']);
        self::assertArrayNotHasKey('ath', $proof);
        self::assertFalse($this->fake->last()->hasHeader('Authorization'));
    }

    public function testCredentialsAreRequired(): void
    {
        foreach ([
            // A secret without a client ID, and two methods together.
            ['clientId' => '', 'clientSecret' => 'x'],
            ['privateKey' => ClientAssertionSigner::generate()],
            ['apiKey' => 'agk_0123'],
        ] as $i => $options) {
            try {
                $this->agent($options);
                self::fail("case $i must be refused");
            } catch (LumoAuthConfigError) {
            }
        }
        self::assertSame([], $this->fake->requests);
    }

    public function testAnAgentWithoutACredentialIsRefusedByTheFirstCallThatNeedsAToken(): void
    {
        $home = sys_get_temp_dir() . '/lumoauth-none-' . bin2hex(random_bytes(6));
        // No credential and no stored enrollment: the constructor makes no request and does not throw.
        $agent = $this->agent(['clientSecret' => null, 'home' => $home]);
        foreach ([
            static fn () => $agent->isAllowed('refunds:issue'),
            static fn () => $agent->authenticate(),
            static fn () => $agent->accessToken(),
            static fn () => $agent->requestTransactionToken('USER_ACCESS_TOKEN'),
            static fn () => $agent->pollUserAuthorization('9d1c5f2e6b'),
        ] as $i => $call) {
            try {
                $call();
                self::fail("call $i must be refused");
            } catch (LumoAuthConfigError $e) {
                // The message names what was looked for and the call that enrolls the machine.
                foreach (['LUMOAUTH_AGENT_CLIENT_SECRET', 'LUMOAUTH_AGENT_PRIVATE_KEY', 'LUMOAUTH_AGENT_API_KEY', '"default"', $home, 'LumoAuthAgent::enroll('] as $part) {
                    self::assertStringContainsString($part, $e->getMessage());
                }
            }
        }
        // The agent never starts an enrollment by itself.
        self::assertSame([], $this->fake->requests);
        self::assertDirectoryDoesNotExist($home);
    }

    public function testTheBudgetCheckFailsClosed(): void
    {
        $token = [200, ['access_token' => 'at-1', 'token_type' => 'Bearer', 'expires_in' => 300]];
        foreach ([
            [['budget_policy' => ['exhausted' => false]], false],
            [['budget_policy' => ['exhausted' => true]], true],
            // An answer that does not say "false" is not read as "there is budget".
            [['budget_policy' => ['exhausted' => 'false']], true],
            [['budget_policy' => ['exhausted' => 0]], true],
            [['budget_policy' => ['max_tokens' => 10]], true],
            // No budget policy: nothing to exhaust.
            [['sub' => 'agt_1'], false],
        ] as $i => [$info, $expected]) {
            $this->fake->queue(...$token)->queue(200, $info);
            self::assertSame($expected, $this->agent()->isBudgetExhausted(), "case $i");
        }
        $this->fake->queue(...$token)->queue(503, ['error' => 'unavailable']);
        $this->expectException(\LumoAuth\Error\LumoAuthApiError::class);
        $this->agent()->isBudgetExhausted();
    }

    public function testNoSecretIsInADebugOrSerializedForm(): void
    {
        $this->fake->queue(200, ['access_token' => 'at-SECRET-1', 'token_type' => 'Bearer', 'expires_in' => 300]);
        $agent = $this->agent(['clientSecret' => 'agent-SECRET-2']);
        $agent->authenticate();
        $dump = print_r($agent, true) . var_export($agent->__debugInfo(), true);
        self::assertStringNotContainsString('at-SECRET-1', $dump);
        self::assertStringNotContainsString('agent-SECRET-2', $dump);
        self::assertStringContainsString('client_secret', $dump);
        $this->expectException(\LogicException::class);
        serialize($agent);
    }
}
