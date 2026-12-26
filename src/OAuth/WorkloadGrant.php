<?php

declare(strict_types=1);

namespace LumoAuth\OAuth;

use LumoAuth\HidesSecrets;

/**
 * The answer of Auth::requestWorkloadGrant(): a Workload Authorization Grant
 * (draft-carleton-workload-authz-grant-02).
 *
 * `$grant` is the signed statement (a JWT with `typ` `oauth-wag+jwt`) that names the
 * agent at one authorization server. It is not an access token: present it at that
 * server's token endpoint with Auth::redeemWorkloadGrant(). It is valid for minutes and
 * can be used once, so do not store it and do not log it. `$scope` is what LumoAuth
 * asserted in it, when the organization lists scopes for that server. `$audience` is
 * the authorization server that it was requested for.
 *
 * @property-read string $grant
 */
final class WorkloadGrant
{
    use HidesSecrets;

    private const HIDDEN = ['grant'];

    public function __construct(
        #[\SensitiveParameter]
        string $grant,
        public readonly ?int $expiresIn = null,
        public readonly ?string $scope = null,
        public readonly string $audience = '',
    ) {
        $this->hide(['grant' => $grant]);
    }

    /**
     * The grant is a credential: var_dump() and debuggers show the other members only.
     *
     * @return array{expiresIn: ?int, scope: ?string, audience: string}
     */
    public function __debugInfo(): array
    {
        return ['expiresIn' => $this->expiresIn, 'scope' => $this->scope, 'audience' => $this->audience];
    }
}
