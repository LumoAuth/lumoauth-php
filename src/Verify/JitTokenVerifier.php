<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthTokenError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Http\HttpClient;
use LumoAuth\Jose\Jwk;
use LumoAuth\Jose\Jws;
use LumoAuth\LumoAuth;

/**
 * Local verification of LumoAuth JIT tokens: the approval of one Just-in-Time request
 * (`POST /jit/request/{id}/token`), which an agent sends to your API next to its access
 * token. A JIT token is not an access token: its `typ` is `JWT`, its `aud` is the
 * organization slug, and the approval is in `permissions.authorization_details`.
 *
 *     $approval = JitTokenVerifier::forClient($lumo)->verify($jitToken, caller: $accessTokenClaims);
 *     if (!$approval->covers('payment_initiation', actions: ['refund'], identifier: 'INV-1001')) { … 403 … }
 *
 * The rules (the same as `verify_jit_token` of the Python SDK and the MCP packages):
 *  1. a compact JWS with JSON header and payload;
 *  2. header `typ` is `JWT` (any case): `at+jwt`, another value or none is refused;
 *  3. header `alg` is RS256/384/512, PS256/384/512 or ES256/384/512, and `kid` is set;
 *  4. the key with that `kid` comes from the organization's key set; its `use` is `sig`
 *     or absent, its `kty` (and `crv`) fit the alg, its `alg` (when set) is the header's;
 *     the signature verifies;
 *  5. `iss` is the organization issuer (a trailing `/` ignored);
 *  6. `aud` is the organization slug, or a list that holds it;
 *  7. `jit` is the JSON boolean true;
 *  8. `exp` is a number and now − skew < exp; `nbf` and `iat`, when present, are numbers
 *     no later than now + skew;
 *  9. `sub` is a non-empty string; `permissions` is an object with a non-empty string
 *     `agent_id` and `authorization_details` that hold at least one object with a string
 *     `type` (those objects are the approval; a top-level `authorization_details` is not read);
 * 10. with $caller (the verified access token of the same request): `sub` is the caller's
 *     `sub`, `"agent_" . permissions.agent_id` is the caller's agent (`act.sub` of a
 *     delegated token, else its `sub`), and `permissions.act.sub`, when present, is that
 *     agent too.
 *
 * Not checked: revocation before `exp` (introspect the token for that) and `jti`
 * replay (a JIT token is reusable until it expires, by design).
 */
final class JitTokenVerifier
{
    /** @var array<string, array{0: string, 1: ?string}> alg => [kty, crv] */
    private const ALGS = [
        'RS256' => ['RSA', null], 'RS384' => ['RSA', null], 'RS512' => ['RSA', null],
        'PS256' => ['RSA', null], 'PS384' => ['RSA', null], 'PS512' => ['RSA', null],
        'ES256' => ['EC', 'P-256'], 'ES384' => ['EC', 'P-384'], 'ES512' => ['EC', 'P-521'],
    ];

    public readonly string $issuer;
    public readonly string $orgId;
    public readonly JwksCache $jwks;
    /** @var \Closure(): float */
    private readonly \Closure $clock;

    /**
     * @param string|null $orgId the organization slug (the `aud` of its JIT tokens); read from $issuer
     *                           when that has the form `…/orgs/{slug}/api/v1`; required with $customDomain
     * @param (callable(string): mixed)|null $fetch
     * @param array<string, mixed>|null $jwks
     * @param (callable(): float)|null $clock
     *
     * @throws LumoAuthConfigError when the issuer or the organization slug is unknown
     */
    public function __construct(
        ?string $issuer,
        ?string $orgId = null,
        ?callable $fetch = null,
        ?array $jwks = null,
        ?string $customDomain = null,
        public readonly int $clockSkew = 60,
        ?callable $clock = null,
        ?string $metadataBase = null,
        ?KeySetStore $keyStore = null,
    ) {
        [$this->issuer, $base] = AccessTokenVerifier::resolveIssuer($issuer, $customDomain);
        $slug = $orgId !== null && $orgId !== '' ? $orgId : self::orgIdFromIssuer($this->issuer);
        if ($slug === null) {
            throw new LumoAuthConfigError('orgId is required to verify JIT tokens: their aud is the organization slug. Pass orgId (LUMOAUTH_ORG_ID).');
        }
        $this->orgId = $slug;
        $this->clock = $clock === null ? static fn (): float => microtime(true) : \Closure::fromCallable($clock);
        $this->jwks = new JwksCache($this->issuer, $fetch ?? static function (string $url): mixed {
            return (new HttpClient(''))->request('GET', $url, auth: false, maxBody: HttpClient::MAX_METADATA_BYTES);
        }, $metadataBase ?? $base, $jwks, store: $keyStore);
    }

    /** A verifier for the organization of a LumoAuth client (issuer, slug and HTTP client). */
    public static function forClient(LumoAuth $lumo, int $clockSkew = 60, ?KeySetStore $keyStore = null): self
    {
        $http = $lumo->http();

        return new self(
            $lumo->issuer(),
            $lumo->orgId,
            static fn (string $url): mixed => $http->request('GET', $url, auth: false, maxBody: HttpClient::MAX_METADATA_BYTES),
            clockSkew: $clockSkew,
            metadataBase: $http->baseUrl() . $http->orgPath(''),
            keyStore: $keyStore,
        );
    }

    /** The organization slug of an issuer of the form `…/orgs/{slug}/api/v1`. */
    public static function orgIdFromIssuer(string $issuer): ?string
    {
        return preg_match('#/orgs/([^/]+)/api/v1/?$#', $issuer, $m) === 1 ? rawurldecode($m[1]) : null;
    }

    /**
     * @param AccessTokenClaims|null $caller the verified access token of the same request
     *
     * @throws LumoAuthTokenError JIT_TOKEN_INVALID, JIT_TOKEN_NOT_FOR_CALLER, or the code of the key lookup (TOKEN_KEYS_UNAVAILABLE)
     */
    public function verify(#[\SensitiveParameter] string $token, ?AccessTokenClaims $caller = null, ?float $now = null): JitTokenClaims
    {
        $refuse = static fn (string $message, string $code = 'JIT_TOKEN_INVALID'): LumoAuthTokenError => new LumoAuthTokenError($message, $code);
        try {
            $parts = Jws::split($token);
        } catch (LumoAuthValidationError) {
            throw $refuse('The JIT token is not a JWT.');
        }
        $header = $parts['header'];
        $payload = $parts['payload'];
        $typ = $header['typ'] ?? null;
        if (!is_string($typ) || strtolower($typ) !== 'jwt') {
            throw $refuse(sprintf('The JIT token\'s typ must be JWT, got "%s".', is_string($typ) ? $typ : 'none'));
        }
        $alg = $header['alg'] ?? null;
        $spec = is_string($alg) ? (self::ALGS[$alg] ?? null) : null;
        if ($spec === null) {
            throw $refuse(sprintf('The JIT token\'s alg "%s" is not accepted.', is_string($alg) ? $alg : '?'));
        }
        $kid = $header['kid'] ?? null;
        if (!is_string($kid) || $kid === '') {
            throw $refuse('The JIT token has no kid.');
        }
        $iss = $payload['iss'] ?? null;
        if (!is_string($iss) || rtrim($iss, '/') !== $this->issuer) {
            throw $refuse('The JIT token comes from another issuer.');
        }
        try {
            $key = $this->jwks->keyFor($kid, $now);
        } catch (LumoAuthTokenError $e) {
            if ($e->errorCode === 'TOKEN_UNKNOWN_KEY') {
                throw $refuse(sprintf('No signing key with kid "%s" in the organization\'s keys.', $kid));
            }
            throw $refuse('Cannot read the organization\'s signing keys: ' . $e->getMessage(), $e->errorCode);
        }
        if (!in_array($key['use'] ?? 'sig', ['sig'], true)) {
            throw $refuse('The signing key is not a signature key.');
        }
        [$kty, $crv] = $spec;
        if (($key['kty'] ?? null) !== $kty || ($crv !== null && ($key['crv'] ?? null) !== $crv)) {
            throw $refuse(sprintf('The signing key does not fit alg %s.', $alg));
        }
        if (isset($key['alg']) && $key['alg'] !== $alg) {
            throw $refuse(sprintf('The signing key is for alg %s.', is_string($key['alg']) ? $key['alg'] : '?'));
        }
        try {
            $valid = Jwk::verify($key, $alg, $parts['signingInput'], $parts['signature']);
        } catch (LumoAuthValidationError) {
            throw $refuse('The signing key cannot be read.');
        }
        if (!$valid) {
            throw $refuse('The JIT token signature is invalid.');
        }
        $aud = $payload['aud'] ?? null;
        $audiences = is_string($aud) ? [$aud] : (is_array($aud) ? $aud : []);
        if (!in_array($this->orgId, $audiences, true)) {
            throw $refuse('The JIT token is for another organization.');
        }
        if (($payload['jit'] ?? null) !== true) {
            throw $refuse('The token is not a JIT token (jit is not true).');
        }
        $now ??= ($this->clock)();
        $exp = $payload['exp'] ?? null;
        if (!(is_int($exp) || is_float($exp)) || $now - $this->clockSkew >= $exp) {
            throw $refuse('The JIT token has expired.');
        }
        foreach (['nbf', 'iat'] as $name) {
            $value = $payload[$name] ?? null;
            if ($value !== null && (!(is_int($value) || is_float($value)) || $value > $now + $this->clockSkew)) {
                throw $refuse(sprintf('The JIT token is not valid yet (%s).', $name));
            }
        }
        $sub = $payload['sub'] ?? null;
        if (!is_string($sub) || $sub === '') {
            throw $refuse('The JIT token has no sub.');
        }
        $permissions = $payload['permissions'] ?? null;
        if (!is_array($permissions) || array_is_list($permissions) && $permissions !== []) {
            throw $refuse('The JIT token has no permissions.');
        }
        $agentId = $permissions['agent_id'] ?? null;
        if (!is_string($agentId) || $agentId === '') {
            throw $refuse('The JIT token names no agent.');
        }
        $details = [];
        foreach (is_array($permissions['authorization_details'] ?? null) ? $permissions['authorization_details'] : [] as $item) {
            if (is_array($item) && !array_is_list($item) && is_string($item['type'] ?? null)) {
                $details[] = $item;
            }
        }
        if ($details === []) {
            throw $refuse('The JIT token approves nothing (no authorization_details).');
        }
        if ($caller !== null) {
            $actSub = $caller->act['sub'] ?? null;
            $callerAgent = is_string($actSub) && $actSub !== '' ? $actSub : $caller->sub;
            $bound = $permissions['act'] ?? null;
            $delegatedAgent = is_array($bound) ? ($bound['sub'] ?? null) : null;
            if ($sub !== $caller->sub || 'agent_' . $agentId !== $callerAgent || ($delegatedAgent !== null && $delegatedAgent !== $callerAgent)) {
                throw $refuse('The JIT token was issued to another caller.', 'JIT_TOKEN_NOT_FOR_CALLER');
            }
        }

        return new JitTokenClaims(
            $details,
            $sub,
            $agentId,
            (int) $exp,
            is_string($payload['jti'] ?? null) ? $payload['jti'] : null,
            is_string($permissions['task_id'] ?? null) ? $permissions['task_id'] : null,
            is_string($permissions['jit_request_id'] ?? null) ? $permissions['jit_request_id'] : null,
            $payload,
        );
    }
}
