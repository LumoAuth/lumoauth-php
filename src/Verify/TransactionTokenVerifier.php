<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

use LumoAuth\Error\LumoAuthTokenError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Http\HttpClient;
use LumoAuth\Jose\Jwk;
use LumoAuth\Jose\Jws;
use LumoAuth\LumoAuth;
use LumoAuth\Resource\Auth;

/**
 * Local verification of a transaction token in an internal service
 * (draft-ietf-oauth-transaction-tokens; sdk-contract/vectors/transaction-tokens.json).
 * The entry service of a call chain gets the token with Auth::requestTransactionToken()
 * and sends it in the `Txn-Token` header.
 *
 *     $claims = TransactionTokenVerifier::forClient($lumo)->verify($request->headers->get('Txn-Token'));
 *     if (!in_array('calendar:read', $claims->scopes(), true)) { … 403 … }
 *
 * The checks, in this order, and none of them can be switched off:
 *  1. the compact form has three parts;
 *  2. header `typ` is exactly `txn_token+jwt` (an access token is refused);
 *  3. header `alg` is RS256/384/512, PS256/384/512 or ES256/384/512 (never `none`, never HS*);
 *  4. the signature verifies with the organization's key of that `kid`;
 *  5. `iss` is the organization's issuer;
 *  6. `aud` is exactly the string `<issuer>/txn` (a list is refused);
 *  7. `exp` is in the future, and `iat` and `nbf` are not in the future, each with at
 *     most 60 seconds of leeway.
 *
 * A refused token throws LumoAuthTokenError. No claims are returned for it.
 */
final class TransactionTokenVerifier
{
    /** @var array<string, array{0: string, 1: ?string}> alg => [kty, crv] */
    private const ALGS = [
        'RS256' => ['RSA', null], 'RS384' => ['RSA', null], 'RS512' => ['RSA', null],
        'PS256' => ['RSA', null], 'PS384' => ['RSA', null], 'PS512' => ['RSA', null],
        'ES256' => ['EC', 'P-256'], 'ES384' => ['EC', 'P-384'], 'ES512' => ['EC', 'P-521'],
    ];
    /** The most leeway in seconds that the time checks allow. */
    public const MAX_CLOCK_SKEW = 60;

    public readonly string $issuer;
    public readonly string $audience;
    public readonly int $clockSkew;
    public readonly JwksCache $jwks;
    /** @var \Closure(): float */
    private readonly \Closure $clock;

    /**
     * @param string|null $issuer the organization's issuer; with $customDomain it is that domain
     * @param (callable(string): mixed)|null $fetch reads a JSON document from a URL (the key set)
     * @param array<string, mixed>|null $jwks a key set that is already loaded
     * @param int $clockSkew leeway of the time checks in seconds, 0 to 60
     * @param (callable(): float)|null $clock
     *
     * @throws \LumoAuth\Error\LumoAuthConfigError when the issuer is unknown
     */
    public function __construct(
        ?string $issuer,
        ?callable $fetch = null,
        ?array $jwks = null,
        ?string $customDomain = null,
        int $clockSkew = self::MAX_CLOCK_SKEW,
        ?callable $clock = null,
        ?string $metadataBase = null,
        ?KeySetStore $keyStore = null,
    ) {
        [$this->issuer, $base] = AccessTokenVerifier::resolveIssuer($issuer, $customDomain);
        $this->audience = $this->issuer . Auth::TRANSACTION_TOKEN_AUDIENCE_SUFFIX;
        $this->clockSkew = max(0, min(self::MAX_CLOCK_SKEW, $clockSkew));
        $this->clock = $clock === null ? static fn (): float => microtime(true) : \Closure::fromCallable($clock);
        $this->jwks = new JwksCache($this->issuer, $fetch ?? static function (string $url): mixed {
            return (new HttpClient(''))->request('GET', $url, auth: false, maxBody: HttpClient::MAX_METADATA_BYTES);
        }, $metadataBase ?? $base, $jwks, store: $keyStore);
    }

    /** A verifier for the organization of a LumoAuth client (its issuer and HTTP client). */
    public static function forClient(LumoAuth $lumo, int $clockSkew = self::MAX_CLOCK_SKEW, ?KeySetStore $keyStore = null): self
    {
        $http = $lumo->http();

        return new self(
            $lumo->issuer(),
            static fn (string $url): mixed => $http->request('GET', $url, auth: false, maxBody: HttpClient::MAX_METADATA_BYTES),
            clockSkew: $clockSkew,
            metadataBase: $http->baseUrl() . $http->orgPath(''),
            keyStore: $keyStore,
        );
    }

    /**
     * @throws LumoAuthTokenError TXN_TOKEN_INVALID, or the code of the key lookup (TOKEN_KEYS_UNAVAILABLE)
     */
    public function verify(#[\SensitiveParameter] string $token, ?float $now = null): TransactionTokenClaims
    {
        $refuse = static fn (string $message, string $code = 'TXN_TOKEN_INVALID'): LumoAuthTokenError => new LumoAuthTokenError($message, $code);
        try {
            $parts = Jws::split($token);
        } catch (LumoAuthValidationError) {
            throw $refuse('The transaction token is not a JWT of three parts.');
        }
        $header = $parts['header'];
        $payload = $parts['payload'];
        if (($header['typ'] ?? null) !== Auth::TRANSACTION_TOKEN_TYP) {
            throw $refuse('The token is not a transaction token: its typ is not ' . Auth::TRANSACTION_TOKEN_TYP . '.');
        }
        $alg = $header['alg'] ?? null;
        $spec = is_string($alg) ? (self::ALGS[$alg] ?? null) : null;
        if ($spec === null) {
            throw $refuse('The algorithm of the transaction token is not accepted.');
        }
        $kid = $header['kid'] ?? null;
        if (!is_string($kid) || $kid === '') {
            throw $refuse('The transaction token has no kid.');
        }
        try {
            $key = $this->jwks->keyFor($kid, $now);
        } catch (LumoAuthTokenError $e) {
            if ($e->errorCode === 'TOKEN_UNKNOWN_KEY') {
                throw $refuse('The organization publishes no signing key with the kid of the transaction token.');
            }
            throw $refuse('Cannot read the organization\'s signing keys: ' . $e->getMessage(), $e->errorCode);
        }
        [$kty, $crv] = $spec;
        if (($key['use'] ?? 'sig') !== 'sig'
            || ($key['kty'] ?? null) !== $kty
            || ($crv !== null && ($key['crv'] ?? null) !== $crv)
            || (isset($key['alg']) && $key['alg'] !== $alg)
        ) {
            throw $refuse('The signing key does not fit the algorithm of the transaction token.');
        }
        try {
            $valid = Jwk::verify($key, $alg, $parts['signingInput'], $parts['signature']);
        } catch (LumoAuthValidationError) {
            $valid = false;
        }
        if (!$valid) {
            throw $refuse('The signature of the transaction token is not valid.');
        }
        if (($payload['iss'] ?? null) !== $this->issuer) {
            throw $refuse('The transaction token comes from another issuer.');
        }
        // The server signs one string. A list is refused, also one that holds the value.
        if (($payload['aud'] ?? null) !== $this->audience) {
            throw $refuse('The transaction token is for another audience.');
        }
        $now ??= ($this->clock)();
        $exp = $payload['exp'] ?? null;
        if (!(is_int($exp) || is_float($exp)) || $now - $this->clockSkew >= $exp) {
            throw $refuse('The transaction token has expired.');
        }
        $iat = $payload['iat'] ?? null;
        if (!(is_int($iat) || is_float($iat)) || $iat > $now + $this->clockSkew) {
            throw $refuse('The transaction token has no valid iat.');
        }
        $nbf = $payload['nbf'] ?? null;
        if ($nbf !== null && (!(is_int($nbf) || is_float($nbf)) || $nbf > $now + $this->clockSkew)) {
            throw $refuse('The transaction token is not valid yet.');
        }

        return new TransactionTokenClaims($payload);
    }
}
