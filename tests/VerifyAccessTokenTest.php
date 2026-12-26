<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Capabilities;
use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthTokenError;
use LumoAuth\Jose\Base64Url;
use LumoAuth\Jose\Jwk;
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
        yield 'bound to a client certificate' => [self::token(['cnf' => ['x5t#S256' => 'bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2']]), 'TOKEN_UNSUPPORTED_BINDING'];
        yield 'bound to a key by value' => [self::token(['cnf' => ['jwk' => ['kty' => 'EC']]]), 'TOKEN_UNSUPPORTED_BINDING'];
        yield 'an empty jkt' => [self::token(['cnf' => ['jkt' => '']]), 'TOKEN_UNSUPPORTED_BINDING'];
        yield 'a jkt that is not text' => [self::token(['cnf' => ['jkt' => ['x']]]), 'TOKEN_UNSUPPORTED_BINDING'];
        yield 'an empty cnf' => [self::token(['cnf' => new \stdClass()]), 'TOKEN_UNSUPPORTED_BINDING'];
        yield 'a cnf that is not an object' => [self::token(['cnf' => 'x5t']), 'TOKEN_UNSUPPORTED_BINDING'];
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

    public function testAProofKeyIsComparedBeforeItIsUsed(): void
    {
        // An RSA key of 16384 bits: a signature check with it is work that the caller chooses.
        $large = ['kty' => 'RSA', 'e' => 'AQAB', 'n' => Base64Url::encode("\xff" . str_repeat("\x5a", 2046) . "\x01")];
        $url = 'https://mcp.example.com/mcp';
        $proof = static fn (array $jwk): string => Base64Url::encode((string) json_encode(['typ' => 'dpop+jwt', 'alg' => 'RS256', 'jwk' => $jwk])) . '.' . Base64Url::encode('{"jti":"0123456789abcdef"}') . '.' . Base64Url::encode(str_repeat('x', 2048));
        $code = function (string $jkt, array $jwk) use ($proof, $url): string {
            try {
                $this->verifier()->verify(self::token(['cnf' => ['jkt' => $jkt]]), new DpopRequest('GET', $url, $proof($jwk)));
            } catch (LumoAuthTokenError $e) {
                return $e->errorCode . ' ' . $e->getMessage();
            }

            return 'accepted';
        };
        self::assertStringStartsWith('DPOP_KEY_MISMATCH', $code('another', $large));
        // Also with the thumbprint of the token, a key of this size is refused before it is used.
        $answer = $code(Jwk::thumbprint($large), $large);
        self::assertStringStartsWith('DPOP_INVALID', $answer);
        self::assertStringContainsString('2048 to 8192 bits', $answer);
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

    /** sdk-contract/vectors/dpop-proof.json: the jti, the iat window and the replay record. */
    public function testTheDpopProofRulesOfTheVector(): void
    {
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract is not checked out next to sdk-php.');
        }
        $vector = ContractFiles::load('vectors/dpop-proof.json');
        self::assertSame($vector['values'], [
            'jti_min_characters' => AccessTokenVerifier::PROOF_JTI_MIN_CHARACTERS,
            'jti_max_characters' => AccessTokenVerifier::PROOF_JTI_MAX_CHARACTERS,
            'max_age_seconds_default' => AccessTokenVerifier::DEFAULT_PROOF_MAX_AGE,
            'max_age_seconds_limit' => AccessTokenVerifier::MAX_PROOF_MAX_AGE,
            'future_skew_seconds' => AccessTokenVerifier::PROOF_FUTURE_SKEW,
        ]);
        $key = SigningKey::generate('ES256');
        $token = self::token(['cnf' => ['jkt' => $key->thumbprint()]]);
        $clock = (float) self::NOW;
        $proof = static function (array $changes, ?SigningKey $with = null, ?string $for = null) use ($key, $token): string {
            $with ??= $key;
            $claims = ['jti' => Base64Url::encode(random_bytes(24)), 'htm' => 'POST', 'htu' => self::RESOURCE, 'iat' => self::NOW, 'ath' => DpopProofSigner::accessTokenHash($for ?? $token)];
            foreach ($changes as $name => $value) {
                if ($value === null) {
                    unset($claims[$name]);
                } else {
                    $claims[$name] = $value;
                }
            }

            return Jws::sign(['typ' => 'dpop+jwt', 'alg' => $with->alg, 'jwk' => $with->jwkMembers()], $claims, $with->withKid(null));
        };
        $verifier = static function (array $options = []) use (&$clock): AccessTokenVerifier {
            return new AccessTokenVerifier(self::ISSUER, self::RESOURCE, ...$options + ['jwks' => self::key()->jwks(), 'clock' => static function () use (&$clock): float { return $clock; }]);
        };
        $accepted = static function (AccessTokenVerifier $v, string $proofText, ?string $with = null) use ($token): ?string {
            try {
                $v->verify($with ?? $token, new DpopRequest('POST', self::RESOURCE, $proofText, 'DPoP'));

                return null;
            } catch (LumoAuthTokenError $e) {
                // A refusal never echoes the proof or the token.
                self::assertStringNotContainsString($proofText, $e->getMessage() . $e->challenge());
                self::assertStringNotContainsString($with ?? $token, $e->getMessage() . $e->challenge());

                return $e->errorCode;
            }
        };

        foreach ($vector['jti_cases'] as $case) {
            self::assertSame($case['accepted'] ? null : 'DPOP_INVALID', $accepted($verifier(), $proof(['jti' => $case['jti']])), 'jti: ' . $case['why']);
        }
        // The length is counted in characters: 16 letters of two bytes each, 512 and 513 characters.
        self::assertNull($accepted($verifier(), $proof(['jti' => str_repeat('ä', 16)])));
        self::assertNull($accepted($verifier(), $proof(['jti' => str_repeat('a', 512)])));
        self::assertSame('DPOP_INVALID', $accepted($verifier(), $proof(['jti' => str_repeat('a', 513)])));

        foreach ($vector['iat_cases'] as $i => $case) {
            $maxAge = $case['max_age_seconds'] ?? null;
            try {
                $v = $verifier($maxAge === null ? [] : ['proofMaxAge' => $maxAge]);
            } catch (LumoAuthConfigError) {
                // An option above 300 is refused when the verifier is created: it never widens the window.
                self::assertGreaterThan(300, $maxAge);
                self::assertFalse($case['accepted'], "iat case $i");
                continue;
            }
            self::assertSame($case['accepted'], $accepted($v, $proof(['iat' => self::NOW + $case['offset_seconds']])) === null, "iat case $i");
        }
        foreach ([0, -1, 301] as $bad) {
            try {
                $verifier(['proofMaxAge' => $bad]);
                self::fail("proofMaxAge $bad must be refused");
            } catch (LumoAuthConfigError) {
            }
        }
        // A larger clock skew for the token does not widen the window of the proof.
        self::assertSame('DPOP_INVALID', $accepted($verifier(['clockSkew' => 600]), $proof(['iat' => self::NOW + 61])));
        self::assertSame('DPOP_INVALID', $accepted($verifier(), $proof(['iat' => 'now'])));
        self::assertSame('DPOP_INVALID', $accepted($verifier(), $proof(['iat' => null])));

        foreach ($vector['replay_cases'] as $i => $case) {
            $v = $verifier();
            $jti = Base64Url::encode(random_bytes(24));
            // The first proof is as far ahead as the window allows, so only the record can refuse the second use.
            $clock = (float) self::NOW + $case['first_at'];
            self::assertNull($accepted($v, $proof(['jti' => $jti, 'iat' => self::NOW + 59])), "replay case $i, first use");
            $clock = (float) self::NOW + $case['second_at'];
            if ($case['other_key'] ?? false) {
                $other = SigningKey::generate('ES256');
                $otherToken = self::token(['cnf' => ['jkt' => $other->thumbprint()]]);
                $second = $accepted($v, $proof(['jti' => $jti, 'iat' => self::NOW + 59], $other, $otherToken), $otherToken);
            } else {
                $second = $accepted($v, $proof(['jti' => $jti, 'iat' => self::NOW + 59]));
            }
            self::assertSame($case['accepted_second'] ? null : 'DPOP_REPLAYED', $second, "replay case $i");
        }
        $clock = (float) self::NOW;
        // With a max age of 300 the record lives 360 seconds.
        $v = $verifier(['proofMaxAge' => 300]);
        $jti = Base64Url::encode(random_bytes(24));
        self::assertNull($accepted($v, $proof(['jti' => $jti, 'iat' => self::NOW + 59])));
        $clock = (float) self::NOW + 358;
        self::assertSame('DPOP_REPLAYED', $accepted($v, $proof(['jti' => $jti, 'iat' => self::NOW + 59])));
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
