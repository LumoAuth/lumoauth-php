<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

/**
 * One recorded use of an approved request: the answer of Approvals::redeem(). An
 * object of this class exists only when LumoAuth answered 200 with `redeemed` as the
 * boolean true.
 */
final class ApprovalRedemption
{
    /**
     * @param array<string, mixed>|null $authorizationDetails the facts of the approval
     * @param array<string, mixed> $raw the whole answer
     */
    public function __construct(
        /** The number of this use, starting at 1. */
        public readonly ?int $use = null,
        public readonly ?int $maxUses = null,
        public readonly ?int $usesRemaining = null,
        /** The time at which the approval can no longer be redeemed (RFC 3339). */
        public readonly ?string $expiresAt = null,
        public readonly ?array $authorizationDetails = null,
        public readonly ?string $callSha256 = null,
        public readonly ?string $amount = null,
        public readonly ?string $currency = null,
        public readonly ?string $agentId = null,
        public readonly ?string $taskId = null,
        public readonly array $raw = [],
    ) {
    }

    /**
     * @param array<string, mixed> $answer
     *
     * @internal Approvals::redeem() checks `redeemed` before it calls this.
     */
    public static function fromArray(array $answer): self
    {
        $text = static fn (string $key): ?string => is_string($answer[$key] ?? null) && $answer[$key] !== '' ? $answer[$key] : null;
        $int = static fn (string $key): ?int => is_int($answer[$key] ?? null) ? $answer[$key] : null;
        $details = $answer['authorization_details'] ?? null;

        return new self(
            use: $int('use'),
            maxUses: $int('max_uses'),
            usesRemaining: $int('uses_remaining'),
            expiresAt: $text('expires_at'),
            authorizationDetails: is_array($details) && $details !== [] && !array_is_list($details) ? $details : null,
            callSha256: $text('call_sha256'),
            amount: $text('amount'),
            currency: $text('currency'),
            agentId: $text('agent_id'),
            taskId: $text('task_id'),
            raw: $answer,
        );
    }
}
