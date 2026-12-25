<?php

declare(strict_types=1);

namespace LumoAuth\Enrollment;

use LumoAuth\OAuth\ClientAssertionSigner;

/**
 * An enrollment that is stored on this machine: the public values of `<profile>.json`
 * and the signer of the stored key. The key itself is never shown: var_dump() and
 * debuggers print the public values and the two paths.
 */
final class StoredEnrollment
{
    public readonly string $agentId;
    public readonly string $issuer;
    public readonly string $tokenEndpoint;
    public readonly string $keyId;
    public readonly string $baseUrl;
    public readonly ?string $orgId;
    public readonly ?string $customDomain;

    /** @param array<string, mixed> $record the object of `<profile>.json` */
    public function __construct(
        public readonly array $record,
        public readonly ClientAssertionSigner $signer,
        public readonly string $jsonPath,
        public readonly string $keyPath,
    ) {
        $this->agentId = (string) $record['agent_id'];
        $this->issuer = (string) $record['issuer'];
        $this->tokenEndpoint = (string) $record['token_endpoint'];
        $this->keyId = (string) $record['key_id'];
        $this->baseUrl = (string) $record['base_url'];
        $this->orgId = is_string($record['org_id'] ?? null) && $record['org_id'] !== '' ? $record['org_id'] : null;
        $this->customDomain = is_string($record['custom_domain'] ?? null) && $record['custom_domain'] !== '' ? $record['custom_domain'] : null;
    }

    /** @return list<string> the capabilities that the approver granted at enrollment (for display) */
    public function capabilities(): array
    {
        $capabilities = $this->record['capabilities'] ?? null;

        return is_array($capabilities) ? array_values(array_filter($capabilities, 'is_string')) : [];
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return ['record' => $this->record, 'jsonPath' => $this->jsonPath, 'keyPath' => $this->keyPath];
    }
}
