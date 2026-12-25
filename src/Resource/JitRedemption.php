<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

/**
 * One counted use of a just-in-time grant: the answer of Jit::redeem()
 * (sdk-contract/vectors/jit-redeem.json). The object exists only when LumoAuth
 * answered 200 with `redeemed` as the boolean true, so holding one means that the
 * use is counted and the action may run.
 */
final class JitRedemption
{
    /**
     * @param string|null               $grantId              the grant that was used
     * @param int|null                  $use                  the number of this use, from 1
     * @param int|null                  $maxUses              how often the grant can be used
     * @param int|null                  $usesRemaining        the uses that are left after this one
     * @param string|null               $expiresAt            when the grant ends (RFC 3339)
     * @param array<string, mixed>|null $authorizationDetails the facts of the grant, as LumoAuth stored them
     * @param array<string, mixed>      $raw                  the whole answer
     */
    public function __construct(
        public readonly ?string $grantId = null,
        public readonly ?string $agentId = null,
        public readonly ?string $taskId = null,
        public readonly ?array $authorizationDetails = null,
        public readonly ?string $callSha256 = null,
        public readonly ?string $amount = null,
        public readonly ?string $currency = null,
        public readonly ?int $use = null,
        public readonly ?int $maxUses = null,
        public readonly ?int $usesRemaining = null,
        public readonly ?string $expiresAt = null,
        public readonly array $raw = [],
    ) {
    }

    /** @param array<string, mixed> $answer */
    public static function fromArray(array $answer): self
    {
        $text = static fn (string $key): ?string => is_string($answer[$key] ?? null) && $answer[$key] !== '' ? $answer[$key] : null;
        $int = static fn (string $key): ?int => is_int($answer[$key] ?? null) ? $answer[$key] : null;
        $details = $answer['authorization_details'] ?? null;

        return new self(
            grantId: $text('grant_id'),
            agentId: $text('agent_id'),
            taskId: $text('task_id'),
            authorizationDetails: is_array($details) && $details !== [] && !array_is_list($details) ? $details : null,
            callSha256: $text('call_sha256'),
            amount: $text('amount'),
            currency: $text('currency'),
            use: $int('use'),
            maxUses: $int('max_uses'),
            usesRemaining: $int('uses_remaining'),
            expiresAt: $text('expires_at'),
            raw: $answer,
        );
    }
}
