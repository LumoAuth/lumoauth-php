<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthTokenError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Http\HttpClient;
use LumoAuth\Jose\Jwk;
use LumoAuth\Jose\Jws;
use LumoAuth\LumoAuth;

/**
 * Local verification of LumoAuth `at+jwt` access tokens, for an API or an MCP server
 * that receives them. It checks the signature against the organization's keys (from
 * the discovery document), the `typ` header (`at+jwt`), `iss`, `aud` (your resource
 * URI), `exp` and `nbf` (60 seconds of leeway), refuses test tokens
 * (`token_use=test`), and for a DPoP-bound token (`cnf.jkt`) checks the request's DPoP
 * proof: `typ`, signature by the bound key, `htm`, `htu`, `iat`, `ath`, the nonce when
 * you issue one, and that its `jti` was not used before.
 *
 *     $verifier = AccessTokenVerifier::forClient($lumo, 'https://api.example.com');
 *     $claims = $verifier->verify($token);
 *     if (!$claims->hasScope('orders:read')) { … 403 … }
 *
 * Every refusal is a LumoAuthTokenError whose `errorCode` says why (TOKEN_EXPIRED,
 * TOKEN_WRONG_AUDIENCE, DPOP_REQUIRED, …) and whose challenge() is the
 * `WWW-Authenticate` value to answer with. A token is not checked for revocation
 * before it expires: introspect it (Auth::introspect()) where that matters.
 */
final class AccessTokenVerifier
{
    /** Algorithms that LumoAuth signs access tokens with. */
    public const TOKEN_ALGS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512'];
    /** Seconds that a DPoP proof may be old (sdk-contract/vectors/dpop-proof.json). */
    public const DEFAULT_PROOF_MAX_AGE = 60;
    /** The highest value of $proofMaxAge: LumoAuth's own window. */
    public const MAX_PROOF_MAX_AGE = 300;
    /** Seconds that the `iat` of a DPoP proof may be ahead of this clock, at most. */
    public const PROOF_FUTURE_SKEW = 60;
    public const PROOF_JTI_MIN_CHARACTERS = 16;
    public const PROOF_JTI_MAX_CHARACTERS = 512;

    public readonly string $issuer;
    public readonly JwksCache $jwks;
    private readonly ReplayCache $replay;
    /** @var \Closure(): float */
    private readonly \Closure $clock;

    /**
     * @param string|null $issuer the organization issuer, such as `https://app.lumoauth.dev/orgs/acme/api/v1`;
     *                            leave it out with $customDomain
     * @param string $resource your resource URI: the token's `aud` must contain it
     * @param (callable(string): mixed)|null $fetch GET a URL and return the decoded JSON (discovery, key set);
     *                            defaults to an HTTP client found by php-http/discovery
     * @param array<string, mixed>|null $jwks a key set to use instead of fetching (tests, pinning)
     * @param string|null $customDomain the organization's own domain: the issuer is then the bare domain and the
     *                            metadata is read below `https://<domain>/api/v1`
     * @param int $clockSkew seconds of leeway for `exp` and `nbf` of the token. The `iat` of a DPoP proof may be
     *                            ahead by this value, and by 60 seconds at most
     * @param int $proofMaxAge seconds that a DPoP proof may be old: 60 by default, 1 to 300. A used proof is
     *                            remembered for this time and the leeway together
     * @param (callable(): float)|null $clock
     * @param KeySetStore|null $keyStore keeps the key set between processes (PHP-FPM): Psr16KeySetStore, Psr6KeySetStore
     *
     * @throws LumoAuthConfigError for a missing or malformed issuer or resource, and for $proofMaxAge outside 1 to 300
     */
    public function __construct(
        ?string $issuer,
        public readonly string $resource,
        ?callable $fetch = null,
        ?array $jwks = null,
        ?string $jwksUri = null,
        public readonly int $clockSkew = 60,
        public readonly bool $requireDpop = false,
        ?ReplayCache $replayCache = null,
        public readonly int $proofMaxAge = self::DEFAULT_PROOF_MAX_AGE,
        ?string $customDomain = null,
        ?callable $clock = null,
        ?string $metadataBase = null,
        ?KeySetStore $keyStore = null,
    ) {
        if (trim($resource) === '') {
            throw new LumoAuthConfigError('resource is required: your resource URI, the aud of the tokens you accept.');
        }
        if ($proofMaxAge < 1 || $proofMaxAge > self::MAX_PROOF_MAX_AGE) {
            // A longer window is never accepted: LumoAuth itself accepts a proof for 300 seconds.
            throw new LumoAuthConfigError(sprintf('proofMaxAge is a number of seconds from 1 to %d. The default is %d.', self::MAX_PROOF_MAX_AGE, self::DEFAULT_PROOF_MAX_AGE));
        }
        [$this->issuer, $base] = self::resolveIssuer($issuer, $customDomain);
        $this->clock = $clock === null ? static fn (): float => microtime(true) : \Closure::fromCallable($clock);
        $this->replay = $replayCache ?? new InMemoryReplayCache(clock: $this->clock);
        $this->jwks = new JwksCache($this->issuer, $fetch ?? self::defaultFetch(), $metadataBase ?? $base, $jwks, $jwksUri, store: $keyStore);
    }

    /**
     * A verifier for the organization of a LumoAuth client: its issuer (platform host or
     * custom domain) and its HTTP client for the discovery document and the keys.
     */
    public static function forClient(LumoAuth $lumo, string $resource, bool $requireDpop = false, ?ReplayCache $replayCache = null, int $clockSkew = 60, ?KeySetStore $keyStore = null, int $proofMaxAge = self::DEFAULT_PROOF_MAX_AGE): self
    {
        $http = $lumo->http();

        return new self(
            $lumo->issuer(),
            $resource,
            static fn (string $url): mixed => $http->request('GET', $url, auth: false, maxBody: HttpClient::MAX_METADATA_BYTES),
            clockSkew: $clockSkew,
            requireDpop: $requireDpop,
            replayCache: $replayCache,
            proofMaxAge: $proofMaxAge,
            metadataBase: $http->baseUrl() . $http->orgPath(''),
            keyStore: $keyStore,
        );
    }

    /**
     * Verify $token and return its claims.
     *
     * @param DpopRequest|null $dpop the request's DPoP details; required for a DPoP-bound token
     *
     * @throws LumoAuthTokenError
     */
    public function verify(#[\SensitiveParameter] string $token, ?DpopRequest $dpop = null, ?float $now = null): AccessTokenClaims
    {
        $now ??= ($this->clock)();
        if ($token === '') {
            throw new LumoAuthTokenError('No access token.', 'TOKEN_MISSING');
        }
        try {
            $parts = Jws::split($token);
        } catch (LumoAuthValidationError $e) {
            throw new LumoAuthTokenError('Malformed access token: ' . $e->getMessage(), 'TOKEN_MALFORMED');
        }
        $header = $parts['header'];
        $typ = $header['typ'] ?? null;
        if (!is_string($typ) || !in_array($typ, ['at+jwt', 'application/at+jwt'], true)) {
            throw new LumoAuthTokenError(sprintf('The token typ must be at+jwt, got "%s".', is_string($typ) ? $typ : 'none'), 'TOKEN_WRONG_TYPE');
        }
        $alg = $header['alg'] ?? null;
        if (!is_string($alg) || !in_array($alg, self::TOKEN_ALGS, true)) {
            throw new LumoAuthTokenError(sprintf('The token alg "%s" is not accepted (RS*, PS*, ES* only).', is_string($alg) ? $alg : '?'), 'TOKEN_BAD_ALG');
        }
        $key = $this->jwks->keyFor(is_string($header['kid'] ?? null) ? $header['kid'] : null, $now);
        if (isset($key['alg']) && $key['alg'] !== $alg) {
            throw new LumoAuthTokenError(sprintf('The token alg "%s" does not match the key\'s alg.', $alg), 'TOKEN_BAD_ALG');
        }
        try {
            $valid = Jwk::verify($key, $alg, $parts['signingInput'], $parts['signature']);
        } catch (LumoAuthValidationError $e) {
            throw new LumoAuthTokenError('Cannot verify the signature: ' . $e->getMessage(), 'TOKEN_BAD_SIGNATURE');
        }
        if (!$valid) {
            throw new LumoAuthTokenError('The token signature is invalid.', 'TOKEN_BAD_SIGNATURE');
        }
        $claims = $this->checkClaims($parts['payload'], $header, $now);

        if ($dpop !== null && strcasecmp($dpop->scheme, DpopProofSigner::SCHEME) === 0 && !$claims->isDpopBound()) {
            throw new LumoAuthTokenError('The token is not DPoP-bound but was presented with the DPoP scheme.', 'DPOP_NOT_BOUND', 'DPoP');
        }
        if ($claims->isDpopBound()) {
            $this->checkDpop($claims, $token, $dpop, $now);
        } elseif ($this->requireDpop) {
            throw new LumoAuthTokenError('This resource accepts only DPoP-bound tokens (cnf.jkt).', 'DPOP_REQUIRED', 'DPoP');
        }

        return $claims;
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $header
     */
    private function checkClaims(array $payload, array $header, float $now): AccessTokenClaims
    {
        $iss = $payload['iss'] ?? null;
        if (!is_string($iss) || rtrim($iss, '/') !== $this->issuer) {
            throw new LumoAuthTokenError(sprintf('The token issuer "%s" is not "%s".', is_string($iss) ? $iss : '?', $this->issuer), 'TOKEN_WRONG_ISSUER');
        }
        $audRaw = $payload['aud'] ?? null;
        $aud = is_string($audRaw) ? [$audRaw] : (is_array($audRaw) && array_is_list($audRaw) && array_filter($audRaw, 'is_string') === $audRaw ? $audRaw : []);
        if (!in_array($this->resource, $aud, true)) {
            throw new LumoAuthTokenError(sprintf('The token audience does not include "%s": it was issued for another API.', $this->resource), 'TOKEN_WRONG_AUDIENCE');
        }
        $exp = $payload['exp'] ?? null;
        if (!self::isNumber($exp)) {
            throw new LumoAuthTokenError('The token has no exp claim.', 'TOKEN_MISSING_CLAIM');
        }
        if ($now - $this->clockSkew >= $exp) {
            throw new LumoAuthTokenError('The token has expired.', 'TOKEN_EXPIRED');
        }
        $nbf = $payload['nbf'] ?? null;
        if ($nbf !== null) {
            if (!self::isNumber($nbf)) {
                throw new LumoAuthTokenError('The token nbf is not a number.', 'TOKEN_MISSING_CLAIM');
            }
            if ($nbf > $now + $this->clockSkew) {
                throw new LumoAuthTokenError('The token is not valid yet (nbf).', 'TOKEN_NOT_YET_VALID');
            }
        }
        $sub = $payload['sub'] ?? null;
        if (!is_string($sub) || $sub === '') {
            throw new LumoAuthTokenError('The token has no sub claim.', 'TOKEN_MISSING_CLAIM');
        }
        if (($payload['token_use'] ?? null) === 'test') {
            throw new LumoAuthTokenError('Test tokens (token_use=test) are not accepted by resource servers.', 'TOKEN_TEST_TOKEN');
        }
        $cnf = $payload['cnf'] ?? null;
        if ($cnf !== null && (!is_array($cnf) || !is_string($cnf['jkt'] ?? null) || $cnf['jkt'] === '')) {
            // Never a plain bearer token: the token is bound to something, such as a client certificate (x5t#S256).
            throw new LumoAuthTokenError('The token is bound to a key (cnf) without a jkt, and this binding cannot be checked.', 'TOKEN_UNSUPPORTED_BINDING');
        }
        $scope = $payload['scope'] ?? null;
        $scopes = is_string($scope) ? array_values(array_filter(explode(' ', $scope), static fn (string $s): bool => $s !== ''))
            : (is_array($scope) ? array_values(array_filter($scope, 'is_string')) : []);
        $capabilities = is_array($payload['capabilities'] ?? null) ? array_values(array_filter($payload['capabilities'], 'is_string')) : [];
        $iat = $payload['iat'] ?? null;

        return new AccessTokenClaims(
            sub: $sub,
            iss: $iss,
            aud: $aud,
            exp: (int) $exp,
            scopes: $scopes,
            isAgent: ($payload['is_agent'] ?? null) === true,
            capabilities: $capabilities,
            jti: is_string($payload['jti'] ?? null) ? $payload['jti'] : null,
            nbf: $nbf !== null ? (int) $nbf : null,
            iat: self::isNumber($iat) ? (int) $iat : null,
            clientId: is_string($payload['client_id'] ?? null) ? $payload['client_id'] : null,
            act: is_array($payload['act'] ?? null) ? $payload['act'] : null,
            cnf: $cnf,
            tokenUse: is_string($payload['token_use'] ?? null) ? $payload['token_use'] : null,
            claims: $payload,
            header: $header,
        );
    }

    private function checkDpop(AccessTokenClaims $claims, #[\SensitiveParameter] string $token, ?DpopRequest $dpop, float $now): void
    {
        if ($dpop !== null && strcasecmp($dpop->scheme, DpopProofSigner::SCHEME) !== 0) {
            throw new LumoAuthTokenError(sprintf('A DPoP-bound token must use the DPoP authorization scheme, not "%s".', $dpop->scheme), 'DPOP_WRONG_SCHEME', 'DPoP');
        }
        if ($dpop === null || $dpop->proof === null || $dpop->proof === '') {
            throw new LumoAuthTokenError('The token is DPoP-bound but the request carries no DPoP proof.', 'DPOP_REQUIRED', 'DPoP');
        }
        $bad = static fn (string $message, string $code = 'DPOP_INVALID'): LumoAuthTokenError => new LumoAuthTokenError($message, $code, 'DPoP', $code === 'DPOP_USE_NONCE' ? 'use_dpop_nonce' : 'invalid_dpop_proof');
        try {
            $proof = Jws::split($dpop->proof);
        } catch (LumoAuthValidationError $e) {
            throw $bad('Malformed DPoP proof: ' . $e->getMessage());
        }
        $header = $proof['header'];
        if (strtolower((string) ($header['typ'] ?? '')) !== 'dpop+jwt') {
            throw $bad('The DPoP proof typ must be dpop+jwt.');
        }
        $alg = $header['alg'] ?? null;
        if (!is_string($alg) || !in_array($alg, Jwk::ASYMMETRIC_ALGS, true)) {
            throw $bad('The DPoP proof alg is not accepted.');
        }
        $jwk = $header['jwk'] ?? null;
        if (!is_array($jwk)) {
            throw $bad('The DPoP proof has no jwk header.');
        }
        try {
            $thumbprint = Jwk::thumbprint($jwk);
            // The key comes from the caller: it is compared before anything is computed with it.
            if (!hash_equals((string) $claims->dpopThumbprint(), $thumbprint)) {
                throw $bad("The DPoP proof key does not match the token's cnf.jkt.", 'DPOP_KEY_MISMATCH');
            }
            $valid = Jwk::verify($jwk, $alg, $proof['signingInput'], $proof['signature']);
        } catch (LumoAuthValidationError $e) {
            throw $bad('The DPoP proof key is not usable: ' . $e->getMessage());
        }
        if (!$valid) {
            throw $bad('The DPoP proof signature is invalid.');
        }
        $p = $proof['payload'];
        $jti = $p['jti'] ?? null;
        $jtiLength = is_string($jti) ? preg_match_all('/./us', $jti) : false;
        if ($jtiLength === false || $jtiLength < self::PROOF_JTI_MIN_CHARACTERS || $jtiLength > self::PROOF_JTI_MAX_CHARACTERS) {
            throw $bad('The DPoP proof needs a jti of 16 to 512 characters.');
        }
        if (!is_string($p['htm'] ?? null) || strtoupper($p['htm']) !== strtoupper($dpop->method)) {
            throw $bad('The DPoP proof htm does not match the request method.');
        }
        try {
            $expectedHtu = DpopProofSigner::canonicalHtu($dpop->url);
        } catch (LumoAuthValidationError $e) {
            throw new LumoAuthConfigError('DpopRequest url is not an absolute URL: ' . $e->getMessage());
        }
        if (!is_string($p['htu'] ?? null) || rtrim($p['htu'], '/') !== rtrim($expectedHtu, '/')) {
            throw $bad('The DPoP proof htu does not match the request URL.');
        }
        $iat = $p['iat'] ?? null;
        if (!self::isNumber($iat)) {
            throw $bad('The DPoP proof has no iat.');
        }
        $futureSkew = max(0, min($this->clockSkew, self::PROOF_FUTURE_SKEW));
        if ($iat > $now + $futureSkew) {
            throw $bad('The DPoP proof iat is in the future.');
        }
        if ($iat < $now - $this->proofMaxAge) {
            throw $bad('The DPoP proof is too old.');
        }
        if (($p['ath'] ?? null) !== DpopProofSigner::accessTokenHash($token)) {
            throw $bad('The DPoP proof ath does not match the presented token.');
        }
        if ($dpop->nonce !== null && ($p['nonce'] ?? null) !== $dpop->nonce) {
            throw $bad('The DPoP proof nonce is missing or stale.', 'DPOP_USE_NONCE');
        }
        // The record lives as long as the proof could be accepted: its age and the leeway together.
        if ($this->replay->checkAndAdd($thumbprint . ':' . $jti, $this->proofMaxAge + $futureSkew)) {
            throw $bad('The DPoP proof jti was used before.', 'DPOP_REPLAYED');
        }
    }

    /** @return array{0: string, 1: string} [issuer, metadata base] */
    public static function resolveIssuer(?string $issuer, ?string $customDomain): array
    {
        $domain = HttpClient::normalizeCustomDomain($customDomain);
        if ($domain !== null) {
            if ($issuer !== null && rtrim($issuer, '/') !== $domain) {
                throw new LumoAuthConfigError(sprintf('issuer and customDomain disagree: on a custom domain the issuer is the domain itself (%s). Pass customDomain alone.', $domain));
            }

            return [$domain, $domain . '/api/v1'];
        }
        if ($issuer === null || preg_match('#^https?://#i', $issuer) !== 1) {
            throw new LumoAuthConfigError("issuer must be the organization's https issuer URL, such as https://app.lumoauth.dev/orgs/acme/api/v1.");
        }

        return [rtrim($issuer, '/'), rtrim($issuer, '/')];
    }

    /** @return \Closure(string): mixed */
    private static function defaultFetch(): \Closure
    {
        $http = null;

        return static function (string $url) use (&$http): mixed {
            $http ??= new HttpClient('');

            return $http->request('GET', $url, auth: false, maxBody: HttpClient::MAX_METADATA_BYTES);
        };
    }

    private static function isNumber(mixed $value): bool
    {
        return is_int($value) || is_float($value);
    }
}
