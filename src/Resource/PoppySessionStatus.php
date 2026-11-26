<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\Error\LumoAuthError;

/** Outcome of Poppy::getSessionStatus(). */
final class PoppySessionStatus
{
    public function __construct(
        /** `active`, `ended`, or `unknown` when no Session has that `sid`. */
        public readonly string $status,
        public readonly ?string $userId,
        public readonly ?string $agentId,
        /** The ID of the account that the Session used, or null. */
        public readonly ?string $account,
        /**
         * True while the Session is active, it used an account, and the personal agent
         * still holds a valid refresh token for that account.
         */
        public readonly bool $signedIn,
        /** When the Session was last used, as an ISO 8601 date and time. */
        public readonly ?string $lastSeenAt,
    ) {
    }

    public function isActive(): bool
    {
        return $this->status === 'active';
    }

    /** @throws LumoAuthError when the answer has no status */
    public static function fromArray(mixed $answer): self
    {
        if (!is_array($answer) || !is_string($answer['status'] ?? null) || $answer['status'] === '') {
            throw new LumoAuthError('LumoAuth sent an answer that the SDK does not understand: "status" is missing.');
        }
        $text = static fn (string $key): ?string => is_string($answer[$key] ?? null) && $answer[$key] !== '' ? $answer[$key] : null;

        return new self(
            $answer['status'],
            $text('user_id'),
            $text('agent_id'),
            $text('account'),
            ($answer['signed_in'] ?? false) === true,
            $text('last_seen_at'),
        );
    }
}
