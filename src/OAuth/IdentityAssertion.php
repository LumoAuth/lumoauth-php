<?php

declare(strict_types=1);

namespace LumoAuth\OAuth;

/**
 * The answer of Auth::requestIdentityAssertion(): an identity assertion (ID-JAG,
 * draft-ietf-oauth-identity-assertion-authz-grant).
 *
 * `$assertion` is a signed JWT with `typ` `oauth-id-jag+jwt` that names the user at
 * one other authorization server. It is a grant and not an access token: present it
 * with Auth::redeemIdentityAssertion() of a client that is configured for that server.
 * It lasts five minutes and works once, so do not store it and do not log it.
 * `$scope` is what LumoAuth asserted, and `$audience` is the server that it was
 * requested for.
 */
final class IdentityAssertion
{
    public function __construct(
        #[\SensitiveParameter]
        public readonly string $assertion,
        public readonly ?int $expiresIn = null,
        public readonly ?string $scope = null,
        public readonly string $audience = '',
    ) {
    }

    /**
     * The assertion is a credential: var_dump() and debuggers show the other members only.
     *
     * @return array{expiresIn: ?int, scope: ?string, audience: string}
     */
    public function __debugInfo(): array
    {
        return ['expiresIn' => $this->expiresIn, 'scope' => $this->scope, 'audience' => $this->audience];
    }
}
