<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\HidesSecrets;

/**
 * The outcome of an approval request.
 *
 * Approvals::require() returns one only for the status `approved`. Approvals::requestAndWait()
 * returns one for `approved`, `denied`, `expired` and `pending` (the wait ended first):
 * check isApproved() before you act. The approval errors carry one as `$e->approval`.
 *
 * @property-read string $token
 */
final class ApprovalResult
{
    use HidesSecrets;

    private const HIDDEN = ['token'];

    public const APPROVED = 'approved';
    public const DENIED = 'denied';
    public const EXPIRED = 'expired';
    public const PENDING = 'pending';
    /** The statuses that requestAndWait() returns as a value. */
    public const STATUSES = [self::APPROVED, self::DENIED, self::EXPIRED, self::PENDING];

    /**
     * @param list<string> $delivery where LumoAuth sent the request, such as `inbox` and `push` (from the create answer)
     * @param array<string, mixed>|null $authorizationDetails the facts of the action as LumoAuth stored them
     */
    public function __construct(
        public readonly string $status,
        /** The approval token: pass it to Approvals::redeem() and Approvals::status(). */
        #[\SensitiveParameter]
        string $token,
        public readonly string $taskId,
        public readonly ?string $impact = null,
        public readonly ?string $reason = null,
        public readonly ?string $respondedAt = null,
        /** LumoAuth user ID of the approver (`approved_by.user_id`), null unless approved. */
        public readonly ?string $approvedBy = null,
        public readonly array $delivery = [],
        /** The page where the agent's owner answers, when the request went to the owner. */
        public readonly ?string $approvalUrl = null,
        /** How many times the approval can be redeemed. */
        public readonly ?int $maxUses = null,
        public readonly ?int $usesRemaining = null,
        /** The time until which the approval can be redeemed (RFC 3339). */
        public readonly ?string $redeemableUntil = null,
        public readonly ?array $authorizationDetails = null,
        /** The digest of the call that the request is bound to (`call_sha256`), or null. Pass it to Approvals::redeem(). */
        public readonly ?string $callSha256 = null,
        /**
         * The use that Approvals::require() redeemed before it returned: `use`, `maxUses`,
         * `usesRemaining`, `expiresAt`. Null from requestAndWait() and with `redeem: false`.
         */
        public readonly ?ApprovalRedemption $redemption = null,
    ) {
        $this->hide(['token' => $token]);
    }

    /** True only for the exact status `approved`. */
    public function isApproved(): bool
    {
        return $this->status === self::APPROVED;
    }

    /**
     * The approval token is a credential: var_dump() and debuggers show the other members only.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return array_diff_key(get_object_vars($this), ['hidden' => true]);
    }
}
