<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthTokenError;
use LumoAuth\Jose\Base64Url;
use LumoAuth\Jose\SigningKey;
use LumoAuth\Verify\AccessTokenClaims;
use LumoAuth\Verify\JitTokenClaims;
use LumoAuth\Verify\JitTokenVerifier;
use PHPUnit\Framework\Attributes\DataProvider;

/** Local verification of JIT tokens: the rules of the Python SDK and the MCP packages, case for case. */
final class VerifyJitTest extends TestCase
{
    private const ORG = 'acme-corp';
    private const ISSUER = 'https://app.lumoauth.dev/orgs/acme-corp/api/v1';
    private const NOW = 1795802400;
    private const USER = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b';
    private const AGENT = 'agt_research-bot';
    private const DETAILS = [['type' => 'file_access', 'actions' => ['read'], 'identifier' => 'report_2024.pdf']];

    private static ?SigningKey $rsa = null;
    private static ?SigningKey $ec = null;

    private static function rsa(): SigningKey
    {
        return self::$rsa ??= SigningKey::generate('RS256', 'acme-corp-rs256-1');
    }

    private static function ec(): SigningKey
    {
        return self::$ec ??= SigningKey::generate('ES256', 'acme-corp-es256-1');
    }

    /** @return array{keys: list<array<string, string>>} */
    private static function jwks(bool $rsaAlg = true): array
    {
        $rsa = self::rsa()->publicJwk();
        if (!$rsaAlg) {
            unset($rsa['alg']);
        }
        $ec = self::ec()->publicJwk();
        unset($ec['alg']);

        return ['keys' => [$rsa, $ec]];
    }

    /**
     * A JIT token in the shape that JwtService::generateJitToken issues.
     *
     * @param array<string, mixed> $changes
     * @param array<string, mixed>|null $header
     */
    private static function token(array $changes = [], ?array $header = null, ?SigningKey $key = null, string $alg = 'RS256'): string
    {
        $body = array_merge([
            'iss' => self::ISSUER,
            'sub' => self::USER,
            'aud' => self::ORG,
            'iat' => self::NOW,
            'nbf' => self::NOW,
            'exp' => self::NOW + 600,
            'jti' => '9e0c27d4',
            'jit' => true,
            'permissions' => [
                'agent_id' => self::AGENT,
                'task_id' => 'task_abc',
                'jit_request_id' => 'req_1',
                'authorization_details' => self::DETAILS,
                'act' => ['sub' => 'agent_' . self::AGENT],
            ],
            'task_id' => 'task_abc',
        ], $changes);
        $key ??= str_starts_with($alg, 'ES') ? self::ec() : self::rsa();
        if ($key->keyType() === 'RSA') {
            $key = $key->withAlg($alg);
        }
        $header ??= ['typ' => 'JWT', 'alg' => $alg, 'kid' => str_starts_with($alg, 'ES') ? 'acme-corp-es256-1' : 'acme-corp-rs256-1'];
        $input = Base64Url::encode((string) json_encode($header)) . '.' . Base64Url::encode((string) json_encode($body));

        return $input . '.' . Base64Url::encode($key->sign($input));
    }

    private static function caller(string $sub = self::USER, ?string $actor = 'agent_' . self::AGENT): AccessTokenClaims
    {
        return new AccessTokenClaims(
            sub: $sub, iss: self::ISSUER, aud: ['https://api.example.com'], exp: self::NOW + 600,
            scopes: [], isAgent: $actor === null && str_starts_with($sub, 'agent_'), capabilities: [],
            act: $actor !== null ? ['sub' => $actor] : null,
        );
    }

    private function verify(string $token, ?AccessTokenClaims $caller = null, ?array $jwks = null): JitTokenClaims
    {
        return (new JitTokenVerifier(self::ISSUER, jwks: $jwks ?? self::jwks()))->verify($token, $caller, self::NOW);
    }

    private function refused(string $token, string $code = 'JIT_TOKEN_INVALID', ?AccessTokenClaims $caller = null): string
    {
        try {
            $this->verify($token, $caller);
        } catch (LumoAuthTokenError $e) {
            self::assertSame($code, $e->errorCode, $e->getMessage());

            return $e->getMessage();
        }
        self::fail('the JIT token must be refused');
    }

    // ── Accepted ──────────────────────────────────────────────────────────

    public function testADelegatedApprovalIsAcceptedForItsCaller(): void
    {
        $claims = $this->verify(self::token(), self::caller());
        self::assertSame(self::USER, $claims->subject);
        self::assertSame(self::AGENT, $claims->agentId);
        self::assertSame(self::DETAILS, $claims->authorizationDetails);
        self::assertSame(['task_abc', 'req_1', '9e0c27d4', self::NOW + 600], [$claims->taskId, $claims->requestId, $claims->jti, $claims->exp]);
        self::assertTrue($claims->covers('file_access', actions: ['read'], identifier: 'report_2024.pdf'));
        self::assertFalse($claims->covers('file_access', actions: ['delete'], identifier: 'report_2024.pdf'));
        self::assertFalse($claims->covers('file_access', actions: ['read'], identifier: 'other.pdf'));
        self::assertFalse($claims->covers('payment'));
    }

    public function testAnAgentsOwnApprovalIsAcceptedForTheAgent(): void
    {
        $token = self::token(['sub' => 'agent_' . self::AGENT, 'permissions' => ['agent_id' => self::AGENT, 'authorization_details' => self::DETAILS]]);
        self::assertSame('agent_' . self::AGENT, $this->verify($token, self::caller('agent_' . self::AGENT, null))->subject);
    }

    /** @return iterable<string, array{0: string}> */
    public static function allowedAlgorithms(): iterable
    {
        yield 'RS256' => ['RS256'];
        yield 'PS256' => ['PS256'];
        yield 'ES256' => ['ES256'];
    }

    #[DataProvider('allowedAlgorithms')]
    public function testAllowedAlgorithms(string $alg): void
    {
        // The RSA key serves RS256 and PS256 here.
        self::assertSame(self::AGENT, $this->verify(self::token(alg: $alg), jwks: self::jwks(rsaAlg: false))->agentId);
    }

    public function testTypAnyCaseAudienceListAndWildcards(): void
    {
        $token = self::token(['aud' => ['other', self::ORG]], ['typ' => 'jwt', 'alg' => 'RS256', 'kid' => 'acme-corp-rs256-1']);
        self::assertSame(self::USER, $this->verify($token)->subject);
        $wide = self::token(['permissions' => ['agent_id' => self::AGENT, 'authorization_details' => [['type' => '*', 'actions' => ['*'], 'identifier' => '*']]]]);
        self::assertTrue($this->verify($wide)->covers('payment', actions: ['approve'], identifier: 'INV-1'));
    }

    public function testOrgIdComesFromTheIssuer(): void
    {
        self::assertSame(self::ORG, JitTokenVerifier::orgIdFromIssuer(self::ISSUER));
        self::assertNull(JitTokenVerifier::orgIdFromIssuer('https://auth.acme.com'));
        self::assertSame(self::ORG, (new JitTokenVerifier(self::ISSUER, jwks: self::jwks()))->orgId);
    }

    public function testCustomDomainNeedsTheOrgId(): void
    {
        try {
            new JitTokenVerifier(null, customDomain: 'auth.acme.com', jwks: self::jwks());
            self::fail('the slug is needed on a custom domain');
        } catch (LumoAuthConfigError) {
        }
        $verifier = new JitTokenVerifier(null, self::ORG, jwks: self::jwks(), customDomain: 'auth.acme.com');
        self::assertSame(self::AGENT, $verifier->verify(self::token(['iss' => 'https://auth.acme.com']), now: self::NOW)->agentId);
    }

    public function testForClientUsesTheOrganizationAndItsKeys(): void
    {
        $this->fake
            ->queue(200, ['issuer' => 'https://auth.acme.test/orgs/acme-corp/api/v1', 'jwks_uri' => 'https://auth.acme.test/orgs/acme-corp/api/v1/.well-known/jwks.json'])
            ->queue(200, self::jwks());
        $verifier = JitTokenVerifier::forClient($this->client());
        self::assertSame('acme-corp', $verifier->orgId);
        $claims = $verifier->verify(self::token(['iss' => 'https://auth.acme.test/orgs/acme-corp/api/v1']), now: self::NOW);
        self::assertSame(self::AGENT, $claims->agentId);
        self::assertFalse($this->fake->requests[0]->hasHeader('X-API-Key'), 'the key set is public: no credential is sent');
    }

    // ── Refused ───────────────────────────────────────────────────────────

    /** @return iterable<string, array{0: array<string, mixed>}> */
    public static function wrongHeaders(): iterable
    {
        yield 'at+jwt' => [['typ' => 'at+jwt', 'alg' => 'RS256', 'kid' => 'acme-corp-rs256-1']];
        yield 'no typ' => [['alg' => 'RS256', 'kid' => 'acme-corp-rs256-1']];
        yield 'HS256' => [['typ' => 'JWT', 'alg' => 'HS256', 'kid' => 'acme-corp-rs256-1']];
        yield 'none' => [['typ' => 'JWT', 'alg' => 'none', 'kid' => 'acme-corp-rs256-1']];
        yield 'no kid' => [['typ' => 'JWT', 'alg' => 'RS256']];
    }

    /** @param array<string, mixed> $header */
    #[DataProvider('wrongHeaders')]
    public function testWrongHeaderIsRefused(array $header): void
    {
        $this->refused(self::token(header: $header));
    }

    /** @return iterable<string, array{0: array<string, mixed>}> */
    public static function wrongClaims(): iterable
    {
        yield 'another issuer' => [['iss' => 'https://app.lumoauth.dev/orgs/other/api/v1']];
        yield 'another org' => [['aud' => 'other-org']];
        yield 'an API as aud' => [['aud' => 'https://api.example.com']];
        yield 'jit as text' => [['jit' => 'true']];
        yield 'jit false' => [['jit' => false]];
        yield 'expired' => [['exp' => self::NOW - 61]];
        yield 'exp as text' => [['exp' => 'later']];
        yield 'nbf later' => [['nbf' => self::NOW + 3600]];
        yield 'iat later' => [['iat' => self::NOW + 3600]];
        yield 'empty sub' => [['sub' => '']];
        yield 'permissions as text' => [['permissions' => 'file_access']];
        yield 'no agent' => [['permissions' => ['authorization_details' => self::DETAILS]]];
        yield 'no details' => [['permissions' => ['agent_id' => self::AGENT, 'authorization_details' => []]]];
        yield 'detail without type' => [['permissions' => ['agent_id' => self::AGENT, 'authorization_details' => [['actions' => ['read']]]]]];
    }

    /** @param array<string, mixed> $changes */
    #[DataProvider('wrongClaims')]
    public function testWrongClaimsAreRefused(array $changes): void
    {
        $this->refused(self::token($changes));
    }

    public function testTopLevelAuthorizationDetailsAreNotRead(): void
    {
        $this->refused(self::token(['permissions' => ['agent_id' => self::AGENT], 'authorization_details' => self::DETAILS]));
    }

    public function testAForgedSignatureIsRefused(): void
    {
        self::assertStringContainsString('signature', $this->refused(self::token(key: SigningKey::generate('RS256'))));
    }

    public function testAnUnknownKidIsRefused(): void
    {
        $this->refused(self::token(header: ['typ' => 'JWT', 'alg' => 'RS256', 'kid' => 'nope']));
    }

    public function testTheKeyMustFitTheAlgorithm(): void
    {
        // The RSA key is declared RS256: a PS256 token with it is refused.
        $this->refused(self::token(alg: 'PS256'));
        // An EC token that names the RSA key.
        $this->refused(self::token(header: ['typ' => 'JWT', 'alg' => 'ES256', 'kid' => 'acme-corp-rs256-1'], key: self::ec(), alg: 'ES256'));
    }

    public function testAnAccessTokenIsNoApproval(): void
    {
        $this->refused(self::token(['aud' => 'https://api.example.com'], ['typ' => 'at+jwt', 'alg' => 'RS256', 'kid' => 'acme-corp-rs256-1']));
    }

    /** @return iterable<string, array{0: AccessTokenClaims}> */
    public static function otherCallers(): iterable
    {
        yield 'another user' => [self::caller('someone-else')];
        yield 'another agent for the same user' => [self::caller(actor: 'agent_agt_other')];
        yield "the user's own token: no agent" => [self::caller(actor: null)];
        yield "the agent's own call with a delegated approval" => [self::caller('agent_' . self::AGENT, null)];
    }

    #[DataProvider('otherCallers')]
    public function testAnApprovalOfAnotherCallerIsRefused(AccessTokenClaims $who): void
    {
        $this->refused(self::token(), 'JIT_TOKEN_NOT_FOR_CALLER', $who);
    }

    public function testAnAgentsOwnApprovalIsRefusedInACallForAUser(): void
    {
        $own = self::token(['sub' => 'agent_' . self::AGENT, 'permissions' => ['agent_id' => self::AGENT, 'authorization_details' => self::DETAILS]]);
        $this->refused($own, 'JIT_TOKEN_NOT_FOR_CALLER', self::caller());
    }

    public function testABoundActorMustBeTheCallerAgent(): void
    {
        $token = self::token(['permissions' => ['agent_id' => self::AGENT, 'authorization_details' => self::DETAILS, 'act' => ['sub' => 'agent_agt_other']]]);
        $this->refused($token, 'JIT_TOKEN_NOT_FOR_CALLER', self::caller());
    }
}
