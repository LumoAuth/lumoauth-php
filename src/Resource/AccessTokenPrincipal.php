<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\OAuth\AuthorizationDetails;

/**
 * Who calls an API, read from the verified claims of the access token only. The user
 * classes of the framework packages (LumoAuth\Laravel\Auth\LumoAuthUser,
 * LumoAuth\Symfony\Security\LumoAuthUser) share these accessors.
 */
trait AccessTokenPrincipal
{
    /** @return array<string, mixed> every verified claim of the token */
    abstract protected function principalClaims(): array;

    /** @return list<string> the scopes of the token */
    public function scopes(): array
    {
        $scope = $this->principalClaims()['scope'] ?? null;
        if (is_string($scope)) {
            return array_values(array_filter(explode(' ', $scope), static fn (string $s): bool => $s !== ''));
        }

        return self::principalStrings($scope);
    }

    /** The scopes as one space-separated string. */
    public function scope(): string
    {
        return implode(' ', $this->scopes());
    }

    /** Whether the token carries the scope. Scopes compare exactly. */
    public function hasScope(string $scope): bool
    {
        return in_array($scope, $this->scopes(), true);
    }

    /** The client that the token was issued to. */
    public function clientId(): ?string
    {
        $clientId = $this->principalClaims()['client_id'] ?? null;

        return is_string($clientId) && $clientId !== '' ? $clientId : null;
    }

    /** True when the caller is an agent: `is_agent` is the boolean true. */
    public function isAgent(): bool
    {
        return ($this->principalClaims()['is_agent'] ?? null) === true;
    }

    /** The agent's ID (`agt_…`) when the caller is an agent, else null. */
    public function agentId(): ?string
    {
        if (!$this->isAgent()) {
            return null;
        }
        $claims = $this->principalClaims();
        if (is_string($claims['agent_id'] ?? null) && $claims['agent_id'] !== '') {
            return $claims['agent_id'];
        }
        $sub = is_string($claims['sub'] ?? null) ? $claims['sub'] : '';

        return str_starts_with($sub, 'agent_') ? substr($sub, 6) : null;
    }

    /** @return array<string, mixed>|null the actor chain of a delegated token (`act`), else null */
    public function act(): ?array
    {
        $act = $this->principalClaims()['act'] ?? null;

        return is_array($act) ? $act : null;
    }

    /** @return list<string> the `roles` claim of the token, empty when it carries none */
    public function tokenRoles(): array
    {
        return self::principalStrings($this->principalClaims()['roles'] ?? null);
    }

    /** @return list<string> the capabilities of the token, empty when it carries none */
    public function capabilities(): array
    {
        return self::principalStrings($this->principalClaims()['capabilities'] ?? null);
    }

    /** @return list<array<string, mixed>> the RFC 9396 authorization details of the token */
    public function authorizationDetails(): array
    {
        $claims = $this->principalClaims();
        $entries = AuthorizationDetails::of($claims);
        if (is_array($claims['permissions'] ?? null)) {
            $entries = array_merge($entries, AuthorizationDetails::entries($claims['permissions']['authorization_details'] ?? null));
        }

        return $entries;
    }

    /** True when the token is DPoP-bound: the proof of the request was verified. */
    public function isDpopBound(): bool
    {
        $cnf = $this->principalClaims()['cnf'] ?? null;

        return is_array($cnf) && is_string($cnf['jkt'] ?? null) && $cnf['jkt'] !== '';
    }

    /** @return list<string> */
    private static function principalStrings(mixed $value): array
    {
        return is_array($value) ? array_values(array_filter($value, 'is_string')) : [];
    }
}
