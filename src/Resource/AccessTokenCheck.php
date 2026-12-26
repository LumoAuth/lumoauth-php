<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\Env;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthTokenError;
use LumoAuth\LumoAuth;
use LumoAuth\Verify\AccessTokenClaims;
use LumoAuth\Verify\AccessTokenVerifier;
use LumoAuth\Verify\DpopRequest;
use LumoAuth\Verify\KeySetStore;
use LumoAuth\Verify\ReplayCache;

/**
 * Checks the access token of a request that an API received, for the framework
 * packages (the Laravel `lumoauth.auth` middleware and `lumoauth` guard, the Symfony
 * access token handler). sdk-contract/vectors/resource-server-bearer.json holds the rules.
 *
 * Every token is verified locally (AccessTokenVerifier): a three-part JWT, the header
 * `typ` `at+jwt` (or its long name `application/at+jwt`), an asymmetric algorithm, the signature against the
 * organization's keys, `iss`, `aud` = the audience, `exp` / `nbf`, no test token, and
 * the DPoP proof of a DPoP-bound token (at most 60 seconds old, used once). LumoAuth
 * is not called per request: the keys are cached. UserInfo is never asked, because it
 * accepts a token that was issued for another API.
 *
 * The audience is required. It is the Resource URI of this API: the value that a
 * client sends as `resource` when it asks for a token. Without it the constructor
 * throws LumoAuthConfigError, and no setting switches the check off.
 *
 *     $check = new AccessTokenCheck($lumo, 'https://api.example.com');
 *     $claims = $check->authenticate($method, $url, $authorizationHeader, $dpopHeader);
 */
final class AccessTokenCheck
{
    /** A DPoP proof is accepted for 60 seconds after its `iat`. */
    public const PROOF_MAX_AGE = 60;
    public const NOT_ACCEPTED = 'The access token is not accepted.';

    /** The audience that every token must carry in `aud`. */
    public readonly string $audience;
    /** @var list<string> The scopes that every request must carry. */
    public readonly array $requiredScopes;
    /** The address of the protected resource metadata of this API (RFC 9728), or null. Every 401 challenge names it. */
    public readonly ?string $resourceMetadata;
    private readonly AccessTokenVerifier $verifier;
    private readonly ?string $publicOrigin;

    /**
     * @param string|null $audience the Resource URI of this API; default: the environment variable LUMOAUTH_AUDIENCE
     * @param KeySetStore|null $keyStore keeps the organization's keys between requests
     * @param list<string>|string|null $requiredScopes scopes that every request must carry (a list, or one space-separated string); compared exactly
     * @param bool $requireDpop refuse every token that is not DPoP-bound
     * @param ReplayCache|null $replayCache remembers the used DPoP proofs; default: the memory of this process
     * @param string|null $publicOrigin the public origin of this API, such as `https://api.example.com`, for an
     *                                  application behind a proxy: the `htu` of a DPoP proof is compared with it and the request path
     * @param string|null $resourceMetadata the address where this API serves its protected resource metadata (RFC 9728), such as
     *                                  `https://api.example.com/.well-known/oauth-protected-resource`. Every 401 then
     *                                  carries it as `resource_metadata`, so that a client finds the authorization server
     *
     * @throws LumoAuthConfigError when no audience is set, or an option is malformed
     */
    public function __construct(
        LumoAuth $lumo,
        ?string $audience = null,
        ?AccessTokenVerifier $verifier = null,
        ?KeySetStore $keyStore = null,
        array|string|null $requiredScopes = null,
        bool $requireDpop = false,
        ?ReplayCache $replayCache = null,
        ?string $publicOrigin = null,
        ?string $resourceMetadata = null,
    ) {
        $this->audience = self::requireAudience($audience);
        $this->requiredScopes = self::scopeList($requiredScopes);
        $metadata = $resourceMetadata === null ? '' : trim($resourceMetadata);
        if ($metadata !== '' && preg_match('#\Ahttps?://[^\s"\\\\<>]+\z#i', $metadata) !== 1) {
            throw new LumoAuthConfigError('The address of the protected resource metadata must be a full URL, such as https://api.example.com/.well-known/oauth-protected-resource.');
        }
        $this->resourceMetadata = $metadata === '' ? null : $metadata;
        $origin = $publicOrigin === null ? '' : rtrim(trim($publicOrigin), '/');
        if ($origin !== '' && preg_match('#\Ahttps?://[^/?\#]+\z#i', $origin) !== 1) {
            throw new LumoAuthConfigError('The public origin must be an origin such as https://api.example.com, without a path.');
        }
        $this->publicOrigin = $origin === '' ? null : $origin;
        $this->verifier = $verifier ?? AccessTokenVerifier::forClient(
            $lumo,
            $this->audience,
            requireDpop: $requireDpop,
            replayCache: $replayCache,
            keyStore: $keyStore,
            proofMaxAge: self::PROOF_MAX_AGE,
        );
    }

    /**
     * The audience of the option, else of LUMOAUTH_AUDIENCE. The option wins.
     *
     * @throws LumoAuthConfigError when neither is set
     */
    public static function requireAudience(?string $audience): string
    {
        $value = $audience === null ? '' : trim($audience);
        if ($value === '') {
            $value = trim((string) Env::get('LUMOAUTH_AUDIENCE'));
        }
        if ($value === '') {
            throw new LumoAuthConfigError(
                'The bearer check has no audience. Set the audience to the Resource URI of this API, by the audience option or by LUMOAUTH_AUDIENCE. '
                . 'An access token is accepted only when its aud contains this value.',
            );
        }

        return $value;
    }

    /**
     * Check the credential of one request.
     *
     * @param string      $url           the request URL as the server saw it
     * @param string|null $authorization the `Authorization` header
     * @param string|null $dpopProof     the `DPoP` header
     *
     * @throws LumoAuthTokenError the request carries no token (TOKEN_MISSING), the token is refused, a required
     *                            scope is missing (TOKEN_INSUFFICIENT_SCOPE), or the keys cannot be read (TOKEN_KEYS_UNAVAILABLE)
     */
    public function authenticate(string $method, string $url, #[\SensitiveParameter] ?string $authorization, ?string $dpopProof = null): AccessTokenClaims
    {
        [$scheme, $token] = self::credential($authorization);
        if ($token === null) {
            throw new LumoAuthTokenError('The request carries no access token.', 'TOKEN_MISSING');
        }

        return $this->verify($token, new DpopRequest($method, $this->publicUrl($url), $dpopProof, $scheme));
    }

    /**
     * Verify $token and return its verified claims.
     *
     * @param DpopRequest|null $dpop the request's DPoP details; required for a DPoP-bound token
     *
     * @throws LumoAuthTokenError
     */
    public function verify(#[\SensitiveParameter] string $token, ?DpopRequest $dpop = null): AccessTokenClaims
    {
        $scheme = $dpop !== null && strcasecmp($dpop->scheme, 'DPoP') === 0 ? 'DPoP' : 'Bearer';
        $claims = $this->verifier->verify($token, $dpop);
        // An ID token (`JWT`) and a transaction token (`txn_token+jwt`) are refused. `application/at+jwt`
        // is the long name of the same type in RFC 9068; no other value and no other spelling is accepted.
        if (!in_array($claims->header['typ'] ?? null, ['at+jwt', 'application/at+jwt'], true)) {
            throw new LumoAuthTokenError('The token typ must be at+jwt.', 'TOKEN_WRONG_TYPE', $scheme);
        }
        if ($claims->missingScopes($this->requiredScopes) !== []) {
            throw new LumoAuthTokenError('The access token lacks a required scope.', 'TOKEN_INSUFFICIENT_SCOPE', $scheme, 'insufficient_scope');
        }

        return $claims;
    }

    /**
     * The verified claims of $token as an array.
     *
     * @return array<string, mixed>
     *
     * @throws LumoAuthTokenError
     */
    public function check(#[\SensitiveParameter] string $token, ?DpopRequest $dpop = null): array
    {
        return $this->verify($token, $dpop)->claims;
    }

    /** The URL that a DPoP proof must name: the request URL, on the public origin when one is set. */
    public function publicUrl(string $url): string
    {
        if ($this->publicOrigin === null) {
            return $url;
        }
        $path = (string) (parse_url($url, PHP_URL_PATH) ?? '');

        return $this->publicOrigin . ($path === '' ? '/' : $path);
    }

    /**
     * The scheme and the token of an `Authorization` header: `Bearer` or `DPoP` (RFC 9449 section 7.1).
     * The token is null when the header carries neither.
     *
     * @return array{0: string, 1: ?string}
     */
    public static function credential(#[\SensitiveParameter] ?string $authorization): array
    {
        if ($authorization === null || preg_match('/\A(Bearer|DPoP) +(\S+)\s*\z/i', $authorization, $m) !== 1) {
            return ['Bearer', null];
        }

        return [strcasecmp($m[1], 'DPoP') === 0 ? 'DPoP' : 'Bearer', $m[2]];
    }

    /**
     * The answer to a request that was not accepted. It never says which check failed
     * in more detail than the error code, and it never holds the token.
     *
     * - no token: 401, `WWW-Authenticate: Bearer realm="api"`
     * - a refused token: 401, `error="invalid_token"` (the `DPoP` scheme for a bound token)
     * - both 401 answers name `resource_metadata` when the check knows the address
     * - a missing required scope: 403, `error="insufficient_scope"` and the scope list
     * - the keys cannot be read, or the cause is not a verdict about the token: 503 `temporarily_unavailable`
     *
     * @return array{status: int, headers: array<string, string>, body: array{error: string, error_description: string}}
     */
    public function refusal(\Throwable $e, string $realm = 'api'): array
    {
        $code = $e instanceof LumoAuthTokenError ? $e->errorCode : null;
        if ($code === null || $code === 'TOKEN_KEYS_UNAVAILABLE' || $code === 'DPOP_REPLAY_CACHE_UNAVAILABLE') {
            return [
                'status' => 503,
                'headers' => ['Cache-Control' => 'no-store'],
                'body' => ['error' => 'temporarily_unavailable', 'error_description' => 'The access token cannot be checked right now.'],
            ];
        }
        /** @var LumoAuthTokenError $e */
        $scheme = $e->scheme === 'DPoP' ? 'DPoP' : 'Bearer';
        if ($code === 'TOKEN_MISSING') {
            return [
                'status' => 401,
                'headers' => ['WWW-Authenticate' => self::challenge(realm: $realm, resourceMetadata: $this->resourceMetadata), 'Cache-Control' => 'no-store'],
                'body' => ['error' => 'unauthorized', 'error_description' => 'An access token is required.'],
            ];
        }
        if ($code === 'TOKEN_INSUFFICIENT_SCOPE') {
            $text = 'The access token lacks a required scope.';
            $header = self::challenge('insufficient_scope', $text, $realm, $scheme) . ', scope="' . addcslashes(implode(' ', $this->requiredScopes), '"\\') . '"';

            return [
                'status' => 403,
                'headers' => ['WWW-Authenticate' => $header, 'Cache-Control' => 'no-store'],
                'body' => ['error' => 'insufficient_scope', 'error_description' => $text],
            ];
        }

        return [
            'status' => 401,
            'headers' => ['WWW-Authenticate' => self::challenge('invalid_token', self::NOT_ACCEPTED, $realm, $scheme, $this->resourceMetadata), 'Cache-Control' => 'no-store'],
            'body' => ['error' => 'invalid_token', 'error_description' => self::NOT_ACCEPTED],
        ];
    }

    /**
     * The value of a `WWW-Authenticate` header (RFC 6750 section 3). Without $error it is
     * the challenge for a request that sent no token. $resourceMetadata is the address
     * of the protected resource metadata of the API (RFC 9728 section 5.1).
     */
    public static function challenge(?string $error = null, ?string $description = null, string $realm = 'api', string $scheme = 'Bearer', ?string $resourceMetadata = null): string
    {
        $header = $scheme . ' realm="' . addcslashes($realm, '"\\') . '"';
        if ($error !== null) {
            $header .= ', error="' . addcslashes($error, '"\\') . '"';
            if ($description !== null && $description !== '') {
                $header .= ', error_description="' . addcslashes($description, '"\\') . '"';
            }
        }
        if ($resourceMetadata !== null && $resourceMetadata !== '') {
            $header .= ', resource_metadata="' . addcslashes($resourceMetadata, '"\\') . '"';
        }

        return $header;
    }

    /**
     * @param list<string>|string|null $scopes
     * @return list<string>
     */
    private static function scopeList(array|string|null $scopes): array
    {
        if ($scopes === null) {
            return [];
        }
        if (is_string($scopes)) {
            $scopes = explode(' ', $scopes);
        }
        $list = [];
        foreach ($scopes as $scope) {
            if (!is_string($scope)) {
                throw new LumoAuthConfigError('The required scopes must be a list of strings, or one space-separated string.');
            }
            if ($scope !== '') {
                $list[] = $scope;
            }
        }

        return array_values(array_unique($list));
    }
}
