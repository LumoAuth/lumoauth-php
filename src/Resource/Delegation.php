<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\Http\HttpClient;

/** Chain of agency: consent flow helpers, RFC 8693 token exchange, `act` chain introspection. */
final class Delegation
{
    /**
     * The most actors that a delegation chain can hold. LumoAuth refuses a token exchange
     * whose `act` chain would be deeper with 400 `invalid_request` ("Delegation chain too
     * deep: …"), which throws LumoAuthApiError.
     */
    public const MAX_DELEGATION_DEPTH = 5;

    private readonly Auth $auth;

    public function __construct(private readonly HttpClient $http)
    {
        $this->auth = new Auth($http);
    }

    /**
     * The URL where a person consents to delegated access. The person consents to an
     * APPLICATION: $clientId is the client ID of an application of the organization and
     * $redirectUri one of its registered redirect URIs. An agent's ID is refused (an agent
     * never starts a sign-in). Pass a PKCE $codeChallenge (S256, required for a public
     * application); add `offline_access` to $scopes for a refresh token, which revoke()
     * needs. Without scopes it asks for `documents:read`. Without $codeChallenge the URL
     * carries `prompt=consent` and `access_type=offline`, as in earlier releases.
     * $authorizationDetails (RFC 9396) asks for fine-grained permissions as well.
     *
     * @param list<string>|null $scopes
     * @param list<array<string, mixed>>|null $authorizationDetails
     */
    public function consentUrl(string $clientId, string $redirectUri, ?array $scopes = null, ?string $state = null, ?string $codeChallenge = null, ?array $authorizationDetails = null): string
    {
        if ($codeChallenge !== null && $codeChallenge !== '') {
            return $this->auth->authorizationUrl($clientId, $redirectUri, implode(' ', $scopes ?: ['documents:read']), $state, codeChallenge: $codeChallenge, codeChallengeMethod: 'S256', authorizationDetails: $authorizationDetails);
        }

        return $this->auth->authorizationUrl($clientId, $redirectUri, implode(' ', $scopes ?: ['documents:read']), $state, prompt: 'consent', accessType: 'offline', authorizationDetails: $authorizationDetails);
    }

    /**
     * Redeem the consent code as the application: its client ID, its secret when it is
     * confidential, and the PKCE verifier. Never with the agent's credentials.
     *
     * @return array<string, mixed>
     */
    public function exchangeCode(#[\SensitiveParameter] string $code, string $redirectUri, string $clientId, #[\SensitiveParameter] ?string $clientSecret = null, #[\SensitiveParameter] ?string $codeVerifier = null): array
    {
        return $this->auth->exchangeCode($code, $redirectUri, $clientId, $clientSecret, $codeVerifier);
    }

    /** @return array<string, mixed> */
    public function refreshUserToken(#[\SensitiveParameter] string $refreshToken, string $clientId, #[\SensitiveParameter] ?string $clientSecret = null): array
    {
        return $this->auth->refreshToken($refreshToken, $clientId, $clientSecret);
    }

    /**
     * The delegated JWT carries an `act` claim recording the chain. $resource (RFC 8707 https
     * URL) becomes its `aud`; without it the token is bound to the acting agent.
     *
     * @param list<string>|null $scopes @return array<string, mixed>
     */
    public function exchange(#[\SensitiveParameter] string $subjectToken, #[\SensitiveParameter] string $actorToken, ?array $scopes = null, ?string $resource = null): array
    {
        return $this->auth->tokenExchange($subjectToken, actorToken: $actorToken, scopes: $scopes, resource: $resource);
    }

    /**
     * Revoke the person's refresh token as the application ($clientId and, for a
     * confidential application, $clientSecret of the application that holds it). That ends
     * the whole grant, including every delegated token that an agent got from it. The
     * agent's own credentials cannot revoke the application's token.
     */
    public function revoke(#[\SensitiveParameter] string $token, string $tokenTypeHint = 'refresh_token', ?string $clientId = null, #[\SensitiveParameter] ?string $clientSecret = null): mixed
    {
        return $this->auth->revoke($token, $tokenTypeHint, $clientId, $clientSecret);
    }

    /** Actor subjects from the `act` chain, outermost first (no signature verification). @return list<string> */
    public static function parseActorChain(#[\SensitiveParameter] string $token): array
    {
        $payload = self::decodeJwtPayload($token);
        $actors = [];
        $act = $payload['act'] ?? null;
        while (is_array($act)) {
            if (isset($act['sub']) && is_string($act['sub'])) {
                $actors[] = $act['sub'];
            }
            $act = $act['act'] ?? null;
        }

        return $actors;
    }

    public static function subject(#[\SensitiveParameter] string $token): ?string
    {
        $sub = self::decodeJwtPayload($token)['sub'] ?? null;

        return is_string($sub) ? $sub : null;
    }

    /** @return array<string, mixed>|null */
    private static function decodeJwtPayload(#[\SensitiveParameter] string $token): ?array
    {
        $parts = explode('.', $token);
        if (count($parts) < 2) {
            return null;
        }
        $decoded = base64_decode(strtr($parts[1], '-_', '+/') . str_repeat('=', (4 - strlen($parts[1]) % 4) % 4), true);
        if ($decoded === false) {
            return null;
        }
        $payload = json_decode($decoded, true);

        return is_array($payload) ? $payload : null;
    }
}
