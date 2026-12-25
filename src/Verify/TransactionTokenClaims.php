<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

/**
 * The claims of a verified transaction token (TransactionTokenVerifier::verify()).
 *
 * `$txn` identifies the transaction in every service of the call chain. `$sub` is the
 * user or the workload that the first request named. `$purpose` (`purp`) says why the
 * call chain runs. `$azd` holds the authorization details, with the scope in
 * `scope`. `$requestContext` (`req_ctx`) names the workload that asked for the token
 * in `req_wl` and, when LumoAuth knows it, the address of the first request in `req_ip`.
 */
final class TransactionTokenClaims
{
    public readonly ?string $txn;
    public readonly ?string $sub;
    public readonly ?string $purpose;
    /** @var array<string, mixed> */
    public readonly array $azd;
    /** @var array<string, mixed> */
    public readonly array $requestContext;
    public readonly int $issuedAt;
    public readonly int $expiresAt;

    /** @param array<string, mixed> $claims every claim of the token */
    public function __construct(public readonly array $claims)
    {
        $string = static fn (mixed $value): ?string => is_string($value) && $value !== '' ? $value : null;
        $this->txn = $string($claims['txn'] ?? null);
        $this->sub = $string($claims['sub'] ?? null);
        $this->purpose = $string($claims['purp'] ?? null);
        $this->azd = is_array($claims['azd'] ?? null) ? $claims['azd'] : [];
        $this->requestContext = is_array($claims['req_ctx'] ?? null) ? $claims['req_ctx'] : [];
        $this->issuedAt = (int) ($claims['iat'] ?? 0);
        $this->expiresAt = (int) ($claims['exp'] ?? 0);
    }

    /** @return list<string> the scope values of `azd.scope` */
    public function scopes(): array
    {
        $scope = $this->azd['scope'] ?? null;

        return is_string($scope) ? array_values(array_filter(explode(' ', $scope), static fn (string $s): bool => $s !== '')) : [];
    }

    public function hasScope(string $scope): bool
    {
        return in_array($scope, $this->scopes(), true);
    }

    /** The workload that asked for the token (`req_ctx.req_wl`). */
    public function requestingWorkload(): ?string
    {
        $workload = $this->requestContext['req_wl'] ?? null;

        return is_string($workload) && $workload !== '' ? $workload : null;
    }
}
