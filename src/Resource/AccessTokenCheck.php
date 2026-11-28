<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\Error\LumoAuthAuthenticationError;
use LumoAuth\LumoAuth;

/**
 * Checks a bearer access token that an API received, for the framework guards
 * (Laravel `lumoauth.auth`, the Symfony access-token handler).
 *
 * LumoAuth checks the token: its signature, expiry and revocation, through the
 * userinfo endpoint, which answers with the claims of the person or agent. The
 * userinfo endpoint also accepts a token that was issued for another API, so set
 * $audience to the identifier of your API (the `resource` that clients ask tokens
 * for, such as `https://api.example.com`): the token's `aud` must then name it.
 * Only a JWT access token carries `aud` that can be read here; an opaque token is
 * refused when an audience is set. The `aud` is read from the token that LumoAuth
 * has just accepted, so it is the value that LumoAuth signed.
 *
 *     $claims = (new AccessTokenCheck($lumo, 'https://api.example.com'))->check($token);
 */
final class AccessTokenCheck
{
    public function __construct(private readonly LumoAuth $lumo, private readonly ?string $audience = null)
    {
    }

    /**
     * @return array<string, mixed> the userinfo claims (`sub`, …)
     *
     * @throws LumoAuthAuthenticationError when LumoAuth refuses the token, or its audience is not $audience
     * @throws \LumoAuth\Error\LumoAuthError when LumoAuth cannot be asked (network, configuration)
     */
    public function check(string $token): array
    {
        $claims = $this->lumo->auth->userinfo($token);
        if (!is_string($claims['sub'] ?? null) || $claims['sub'] === '') {
            throw new LumoAuthAuthenticationError('The access token names nobody.', 'invalid_token', 401);
        }
        $expected = $this->audience === null ? '' : rtrim(trim($this->audience), '/');
        if ($expected !== '') {
            $audiences = self::audienceOf($token);
            if ($audiences === null) {
                throw new LumoAuthAuthenticationError('The audience of the access token cannot be checked: use a JWT access token.', 'invalid_token', 401);
            }
            if (!in_array($expected, array_map(static fn (string $a): string => rtrim($a, '/'), $audiences), true)) {
                throw new LumoAuthAuthenticationError('The access token is for another API.', 'invalid_token', 401);
            }
        }

        return $claims;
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
    public static function challenge(?string $error = null, ?string $description = null, string $realm = 'api'): string
    {
        $header = 'Bearer realm="' . addcslashes($realm, '"\\') . '"';
        if ($error !== null) {
            $header .= ', error="' . addcslashes($error, '"\\') . '"';
            if ($description !== null && $description !== '') {
                $header .= ', error_description="' . addcslashes($description, '"\\') . '"';
            }
        }

        return $header;
    }
}
