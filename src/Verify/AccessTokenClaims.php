<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

use LumoAuth\Capabilities;
use LumoAuth\OAuth\AuthorizationDetails;

/** The verified claims of a LumoAuth access token (AccessTokenVerifier::verify()). */
final class AccessTokenClaims
{
    /**
     * @param list<string> $aud
     * @param list<string> $scopes
     * @param list<string> $capabilities
     * @param array<string, mixed>|null $act
     * @param array<string, mixed>|null $cnf
     * @param array<string, mixed> $claims every claim of the token
     * @param array<string, mixed> $header the JWS header
     */
    public function __construct(
        public readonly string $sub,
        public readonly string $iss,
        public readonly array $aud,
        public readonly int $exp,
        public readonly array $scopes,
        public readonly bool $isAgent,
        public readonly array $capabilities,
        public readonly ?string $jti = null,
        public readonly ?int $nbf = null,
        public readonly ?int $iat = null,
        public readonly ?string $clientId = null,
        public readonly ?array $act = null,
        public readonly ?array $cnf = null,
        public readonly ?string $tokenUse = null,
        public readonly array $claims = [],
        public readonly array $header = [],
    ) {
    }

    /** The `scope` claim as LumoAuth sent it (space separated). */
    public function scope(): string
    {
        return implode(' ', $this->scopes);
    }

    /** Whether the scope was granted. Scopes compare exactly (RFC 6749 section 3.3). */
    public function hasScope(string $scope): bool
    {
        return in_array($scope, $this->scopes, true);
    }

    /** @param list<string> $scopes @return list<string> the ones that were not granted */
    public function missingScopes(array $scopes): array
    {
        return array_values(array_filter($scopes, fn (string $s): bool => !$this->hasScope($s)));
    }

    /** Whether the agent's `capabilities` claim covers $capability, matched as the server does. */
    public function hasCapability(string $capability): bool
    {
        return Capabilities::anyCovers($this->capabilities, $capability);
    }

    /** `agt_…` for an agent token (`sub` is `agent_agt_…`), else null. */
    public function agentId(): ?string
    {
        return $this->isAgent && str_starts_with($this->sub, 'agent_') ? substr($this->sub, 6) : null;
    }

    /** @return list<string> the `roles` claim, empty when the token carries none */
    public function roles(): array
    {
        $roles = $this->claims['roles'] ?? null;

        return is_array($roles) ? array_values(array_filter($roles, 'is_string')) : [];
    }

    /** True when the token carries `act`: somebody acts for `sub`. */
    public function isDelegated(): bool
    {
        return $this->act !== null;
    }

    /** The `sub` of the immediate actor of a delegated token. */
    public function actor(): ?string
    {
        return is_string($this->act['sub'] ?? null) ? $this->act['sub'] : null;
    }

    /**
     * The RFC 9396 `authorization_details` that the token grants (the top-level claim,
     * RFC 9396 section 9.1; also `permissions.authorization_details`, where LumoAuth puts
     * JIT approvals): objects with a string `type`, every other member kept. Empty when
     * the token grants none.
     *
     * @return list<array<string, mixed>>
     */
    public function authorizationDetails(): array
    {
        $entries = AuthorizationDetails::of($this->claims);
        if (is_array($this->claims['permissions'] ?? null)) {
            $entries = array_merge($entries, AuthorizationDetails::entries($this->claims['permissions']['authorization_details'] ?? null));
        }

        return $entries;
    }

    /** `cnf.jkt` of a DPoP-bound token, else null. */
    public function dpopThumbprint(): ?string
    {
        return is_string($this->cnf['jkt'] ?? null) ? $this->cnf['jkt'] : null;
    }

    public function isDpopBound(): bool
    {
        return $this->dpopThumbprint() !== null;
    }
}
