<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Capabilities;
use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthTokenError;
use LumoAuth\Jose\Base64Url;
use LumoAuth\Jose\Jws;
use LumoAuth\Jose\SigningKey;
use LumoAuth\Tests\Support\ContractFiles;
use LumoAuth\Verify\AccessTokenVerifier;
use LumoAuth\Verify\DpopRequest;
use PHPUnit\Framework\Attributes\DataProvider;

final class VerifyAccessTokenTest extends TestCase
{
    private const ISSUER = 'https://app.lumoauth.dev/orgs/acme-corp/api/v1';
    private const RESOURCE = 'https://mcp.example.com/mcp';
    private const NOW = 1795802400;

    private static ?SigningKey $key = null;

    private static function key(): SigningKey
    {
        return self::$key ??= SigningKey::generate('RS256', 'acme-corp-rs256-1');
    }

    /**
     * @param array<string, mixed> $changes
     * @param array<string, mixed> $header
     */
    private static function token(array $changes = [], array $header = ['typ' => 'at+jwt'], ?SigningKey $key = null): string
    {
        $claims = array_merge([
            'iss' => self::ISSUER, 'sub' => 'agent_agt_1', 'aud' => self::RESOURCE, 'exp' => self::NOW + 300,
            'iat' => self::NOW, 'jti' => 'j1', 'scope' => 'tools:read tools:call', 'client_id' => 'agt_1',
            'is_agent' => true, 'capabilities' => ['invoices:*', 'web.search'],
        ], $changes);

        return Jws::sign($header, array_filter($claims, static fn ($v): bool => $v !== null), $key ?? self::key());
    }

    private function verifier(bool $requireDpop = false): AccessTokenVerifier
    {
        return new AccessTokenVerifier(self::ISSUER, self::RESOURCE, jwks: self::key()->jwks(), requireDpop: $requireDpop, clock: static fn (): float => (float) self::NOW);
    }

    public function testAValidTokenGivesItsClaims(): void
    {
        $claims = $this->verifier()->verify(self::token());
        self::assertSame('agent_agt_1', $claims->sub);
        self::assertSame('agt_1', $claims->agentId());
        self::assertSame([self::RESOURCE], $claims->aud);
        self::assertTrue($claims->hasScope('tools:call'));
        self::assertFalse($claims->hasScope('tools'));
        self::assertSame(['admin'], $claims->missingScopes(['tools:read', 'admin']));
        self::assertTrue($claims->hasCapability('invoices:read'));
        self::assertTrue($claims->hasCapability('web:search'), 'a stored dot form compares as the colon form');
        self::assertFalse($claims->hasCapability('refunds:issue'));
        self::assertFalse($claims->isDpopBound());
        // aud as a list, typ in the media-type form.
        self::assertSame('agent_agt_1', $this->verifier()->verify(self::token(['aud' => ['other', self::RESOURCE]], ['typ' => 'application/at+jwt']))->sub);
    }

    /** @return iterable<string, array{0: string, 1: string}> */
    public static function refusedTokens(): iterable
    {
        $other = SigningKey::generate('RS256', 'acme-corp-rs256-1');
        yield 'wrong typ' => [self::token([], ['typ' => 'JWT']), 'TOKEN_WRONG_TYPE'];
        yield 'no typ' => [self::token([], []), 'TOKEN_WRONG_TYPE'];
        yield 'another issuer' => [self::token(['iss' => 'https://app.lumoauth.dev/orgs/other/api/v1']), 'TOKEN_WRONG_ISSUER'];
        yield 'another API' => [self::token(['aud' => 'https://api.example.com']), 'TOKEN_WRONG_AUDIENCE'];
        yield 'no aud' => [self::token(['aud' => null]), 'TOKEN_WRONG_AUDIENCE'];
        yield 'expired' => [self::token(['exp' => self::NOW - 61]), 'TOKEN_EXPIRED'];
        yield 'no exp' => [self::token(['exp' => null]), 'TOKEN_MISSING_CLAIM'];
        yield 'not yet valid' => [self::token(['nbf' => self::NOW + 120]), 'TOKEN_NOT_YET_VALID'];
        yield 'no sub' => [self::token(['sub' => '']), 'TOKEN_MISSING_CLAIM'];
        yield 'test token' => [self::token(['token_use' => 'test']), 'TOKEN_TEST_TOKEN'];
        yield 'forged' => [self::token([], ['typ' => 'at+jwt'], $other), 'TOKEN_BAD_SIGNATURE'];
        yield 'unknown kid' => [self::token([], ['typ' => 'at+jwt', 'kid' => 'nope']), 'TOKEN_UNKNOWN_KEY'];
        yield 'malformed' => ['abc.def', 'TOKEN_MALFORMED'];
        yield 'empty' => ['', 'TOKEN_MISSING'];
        $payload = explode('.', self::token())[1];
        yield 'alg none' => [Base64Url::encode('{"typ":"at+jwt","alg":"none"}') . '.' . $payload . '.AAAA', 'TOKEN_BAD_ALG'];
        yield 'HS256' => [Base64Url::encode('{"typ":"at+jwt","alg":"HS256","kid":"acme-corp-rs256-1"}') . '.' . $payload . '.AAAA', 'TOKEN_BAD_ALG'];
        yield 'EdDSA' => [Base64Url::encode('{"typ":"at+jwt","alg":"EdDSA","kid":"acme-corp-rs256-1"}') . '.' . $payload . '.AAAA', 'TOKEN_BAD_ALG'];
    }

    #[DataProvider('refusedTokens')]
    public function testRefusedTokens(string $token, string $code): void
    {
        try {
            $this->verifier()->verify($token);
            self::fail('the token must be refused');
        } catch (LumoAuthTokenError $e) {
            self::assertSame($code, $e->errorCode, $e->getMessage());
            self::assertStringStartsWith('Bearer realm="api", error="invalid_token"', $e->challenge());
        }
    }

    public function testDpopBoundTokens(): void
    {
        $dpop = DpopProofSigner::generate();
        $token = self::token(['cnf' => ['jkt' => $dpop->thumbprint()]]);
        $url = self::RESOURCE . '?x=1';
        $request = static fn (?string $proof, string $scheme = 'DPoP', string $method = 'POST', string $u = self::RESOURCE . '?x=1'): DpopRequest => new DpopRequest($method, $u, $proof, $scheme);

        $claims = $this->verifier()->verify($token, $request($dpop->createProof('POST', $url, $token, now: self::NOW)));
        self::assertTrue($claims->isDpopBound());
        self::assertSame($dpop->thumbprint(), $claims->dpopThumbprint());

        $replayed = $dpop->createProof('POST', $url, $token, now: self::NOW);
        $verifier = $this->verifier();
        $verifier->verify($token, $request($replayed));
        $cases = [
            'no proof' => [null, 'DPOP_REQUIRED', $verifier, $request(null)],
            'Bearer scheme' => [null, 'DPOP_WRONG_SCHEME', $verifier, $request($dpop->createProof('POST', $url, $token, now: self::NOW), 'Bearer')],
            'replayed' => [null, 'DPOP_REPLAYED', $verifier, $request($replayed)],
            'another key' => [null, 'DPOP_KEY_MISMATCH', $verifier, $request(DpopProofSigner::generate()->createProof('POST', $url, $token, now: self::NOW))],
            'another method' => [null, 'DPOP_INVALID', $verifier, $request($dpop->createProof('GET', $url, $token, now: self::NOW))],
            'another URL' => [null, 'DPOP_INVALID', $verifier, $request($dpop->createProof('POST', 'https://mcp.example.com/other', $token, now: self::NOW))],
            'no ath' => [null, 'DPOP_INVALID', $verifier, $request($dpop->createProof('POST', $url, null, now: self::NOW))],
            'too old' => [null, 'DPOP_INVALID', $verifier, $request($dpop->createProof('POST', $url, $token, now: self::NOW - 301))],
            'in the future' => [null, 'DPOP_INVALID', $verifier, $request($dpop->createProof('POST', $url, $token, now: self::NOW + 61))],
            'not a proof' => [null, 'DPOP_INVALID', $verifier, $request('x.y.z')],
        ];
        foreach ($cases as $name => [, $code, $v, $req]) {
            try {
                $v->verify($token, $req);
                self::fail("$name must be refused");
            } catch (LumoAuthTokenError $e) {
                self::assertSame($code, $e->errorCode, $name . ': ' . $e->getMessage());
                self::assertSame('DPoP', $e->scheme, $name);
            }
        }
        // A plain token presented with the DPoP scheme, and a resource that requires DPoP.
        try {
            $this->verifier()->verify(self::token(), $request('x', 'DPoP'));
            self::fail('an unbound token with the DPoP scheme must be refused');
        } catch (LumoAuthTokenError $e) {
            self::assertSame('DPOP_NOT_BOUND', $e->errorCode);
        }
        try {
            $this->verifier(requireDpop: true)->verify(self::token());
            self::fail('require DPoP');
        } catch (LumoAuthTokenError $e) {
            self::assertSame('DPOP_REQUIRED', $e->errorCode);
            self::assertSame('DPoP realm="api", error="invalid_token"', $e->challenge());
        }
    }

    public function testKeysComeFromDiscoveryAndAreFetchedAgainForAnUnknownKid(): void
    {
        $rotated = SigningKey::generate('ES256', 'acme-corp-es256-2');
        $this->fake
            ->queue(200, ['issuer' => 'https://auth.acme.test/orgs/acme-corp/api/v1', 'jwks_uri' => 'https://auth.acme.test/orgs/acme-corp/api/v1/.well-known/jwks.json'])
            ->queue(200, self::key()->jwks())
            ->queue(200, ['keys' => [self::key()->publicJwk(), $rotated->publicJwk()]]);
        $now = (float) self::NOW;
        $verifier = AccessTokenVerifier::forClient($this->client(), self::RESOURCE);
        $token = static fn (SigningKey $k): string => Jws::sign(['typ' => 'at+jwt'], [
            'iss' => 'https://auth.acme.test/orgs/acme-corp/api/v1', 'sub' => 'u1', 'aud' => self::RESOURCE, 'exp' => time() + 300,
        ], $k);

        self::assertSame('u1', $verifier->verify($token(self::key()))->sub);
        self::assertCount(2, $this->fake->requests);
        self::assertSame('https://auth.acme.test/orgs/acme-corp/api/v1/.well-known/openid-configuration', (string) $this->fake->requests[0]->getUri());
        // A key that was rotated in after the first fetch: one more fetch, once 30 s passed.
        self::assertSame('u1', $verifier->verify($token($rotated), now: microtime(true) + 31)->sub);
        self::assertCount(3, $this->fake->requests);
        foreach ($this->fake->requests as $request) {
            self::assertFalse($request->hasHeader('X-API-Key'));
            self::assertFalse($request->hasHeader('Authorization'));
        }
        unset($now);
    }

    public function testCustomDomainIssuer(): void
    {
        $verifier = new AccessTokenVerifier(null, self::RESOURCE, jwks: self::key()->jwks(), customDomain: 'auth.acme.com', clock: static fn (): float => (float) self::NOW);
        self::assertSame('https://auth.acme.com', $verifier->issuer);
        self::assertSame('https://auth.acme.com/api/v1', $verifier->jwks->metadataBase);
        self::assertSame('u', $verifier->verify(self::token(['iss' => 'https://auth.acme.com', 'sub' => 'u']))->sub);
        try {
            $verifier->verify(self::token());
            self::fail('the platform issuer is refused on a custom domain');
        } catch (LumoAuthTokenError $e) {
            self::assertSame('TOKEN_WRONG_ISSUER', $e->errorCode);
        }
        $this->expectException(LumoAuthConfigError::class);
        new AccessTokenVerifier(self::ISSUER, self::RESOURCE, customDomain: 'auth.acme.com');
    }

    public function testCapabilityMatchingFollowsTheContractVector(): void
    {
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
        $vector = ContractFiles::load('vectors/agent-capabilities.json');
        foreach ($vector['normalize'] as $case) {
            self::assertSame($case['expected'], Capabilities::normalize($case['input']), json_encode($case) ?: '');
        }
        foreach ($vector['covers'] as $case) {
            self::assertSame($case['expected'], Capabilities::covers($case['capability'], $case['action']), json_encode($case) ?: '');
        }
        foreach ($vector['any_covers'] as $case) {
            self::assertSame($case['expected'], Capabilities::anyCovers($case['capabilities'], $case['action']), json_encode($case) ?: '');
        }
    }
}
