<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\Error\LumoAuthAuthenticationError;
use LumoAuth\Error\LumoAuthTokenError;
use LumoAuth\LumoAuth;
use LumoAuth\Verify\AccessTokenVerifier;
use LumoAuth\Verify\DpopRequest;
use LumoAuth\Verify\KeySetStore;

/**
 * Checks a bearer access token that an API received, for the framework guards
 * (Laravel `lumoauth.auth`, the Symfony access-token handler).
 *
 * With $audience (the identifier of your API: the `resource` that clients ask tokens
 * for, such as `https://api.example.com`) the token is verified locally
 * (AccessTokenVerifier): signature against the organization's keys, `typ: at+jwt`,
 * `iss`, `aud` = $audience, `exp` / `nbf`, no test token, and the DPoP proof of a
 * DPoP-bound token. No call to LumoAuth is made per request (the keys are cached).
 * An opaque token is refused: give the clients' application the JWT access token
 * format. The claims are the token's (`sub`, `scope`, `client_id`, …).
 *
 * Without $audience LumoAuth checks the token through the userinfo endpoint (signature,
 * expiry, revocation, a live account), which also accepts tokens that were issued for
 * another API; the claims are then userinfo's.
 *
 *     $claims = (new AccessTokenCheck($lumo, 'https://api.example.com'))->check($token);
 */
final class AccessTokenCheck
{
    private readonly ?AccessTokenVerifier $verifier;

    /** @param KeySetStore|null $keyStore keeps the organization's keys between requests (local verification) */
    public function __construct(private readonly LumoAuth $lumo, private readonly ?string $audience = null, ?AccessTokenVerifier $verifier = null, ?KeySetStore $keyStore = null)
    {
        $expected = $audience === null ? '' : trim($audience);
        $this->verifier = $verifier ?? ($expected === '' ? null : AccessTokenVerifier::forClient($lumo, $expected, keyStore: $keyStore));
    }

    /** True when tokens are verified locally (an audience is set). */
    public function verifiesLocally(): bool
    {
        return $this->verifier !== null;
    }

    /**
     * @param DpopRequest|null $dpop the request's DPoP details, for a DPoP-bound token (local verification)
     * @return array<string, mixed> the token's claims (local verification) or the userinfo claims
     *
     * @throws LumoAuthTokenError          local verification refused the token (TOKEN_KEYS_UNAVAILABLE: the keys could not be read)
     * @throws LumoAuthAuthenticationError LumoAuth refused the token (userinfo)
     * @throws \LumoAuth\Error\LumoAuthError when LumoAuth cannot be asked (network, configuration)
     */
    public function check(string $token, ?DpopRequest $dpop = null): array
    {
        if ($this->verifier !== null) {
            return $this->verifier->verify($token, $dpop)->claims;
        }
        $claims = $this->lumo->auth->userinfo($token);
        if (!is_string($claims['sub'] ?? null) || $claims['sub'] === '') {
            throw new LumoAuthAuthenticationError('The access token names nobody.', 'invalid_token', 401);
        }

        return $claims;
    }

    /**
     * The fixed text that a guard answers for a refused token: never the detail of the
     * refusal, which stays in the log.
     */
    public static function refusalText(\Throwable $e): string
    {
        if ($e instanceof LumoAuthTokenError) {
            return match (true) {
                $e->errorCode === 'TOKEN_WRONG_AUDIENCE' => 'The access token is for another API.',
                $e->errorCode === 'TOKEN_EXPIRED' => 'The access token has expired.',
                str_starts_with($e->errorCode, 'DPOP_') => 'The DPoP proof of the request is missing or not valid.',
                default => 'The access token is not valid.',
            };
        }

        return 'The access token is not valid.';
    }

    /**
     * The `aud` values of a JWT, without checking its signature (do that first), or null
     * for an opaque token or a JWT without `aud`.
     *
     * @return list<string>|null
     */
    public static function audienceOf(string $token): ?array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return null;
        }
        $body = strtr($parts[1], '-_', '+/');
        $json = base64_decode($body . str_repeat('=', (4 - strlen($body) % 4) % 4), true);
        $payload = $json === false ? null : json_decode($json, true);
        if (!is_array($payload)) {
            return null;
        }
        $aud = $payload['aud'] ?? null;
        if (is_string($aud) && $aud !== '') {
            return [$aud];
        }
        if (is_array($aud)) {
            $list = array_values(array_filter($aud, static fn ($a): bool => is_string($a) && $a !== ''));

            return $list === [] ? null : $list;
        }

        return null;
    }

    /**
     * The value of a `WWW-Authenticate` header (RFC 6750 section 3). Without $error it is
     * the challenge for a request that sent no token.
     */
    public static function challenge(?string $error = null, ?string $description = null, string $realm = 'api', string $scheme = 'Bearer'): string
    {
        $header = $scheme . ' realm="' . addcslashes($realm, '"\\') . '"';
        if ($error !== null) {
            $header .= ', error="' . addcslashes($error, '"\\') . '"';
            if ($description !== null && $description !== '') {
                $header .= ', error_description="' . addcslashes($description, '"\\') . '"';
            }
        }

        return $header;
    }
}
