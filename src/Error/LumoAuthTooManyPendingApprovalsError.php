<?php

declare(strict_types=1);

namespace LumoAuth\Error;

/**
 * An answer whose body code is `too_many_pending_approvals`: too many approval
 * requests already wait for a person (sdk-contract/errors.json, `body_code_map`).
 * LumoAuth sends it with 429 when an approval is requested.
 *
 * The message is LumoAuth's own text. `$scope` says what the count is for (`agent`,
 * for example), `$maxPending` is the most that may wait and `$pending` is the number
 * that waits now. `$retryAfter` is the number of seconds after which a new request
 * can succeed, when LumoAuth names one.
 *
 * It extends LumoAuthRateLimitError, so a `catch (LumoAuthRateLimitError $e)` catches
 * it too. The SDK never repeats the request by itself: a person must answer the
 * requests that wait, or they must expire.
 */
class LumoAuthTooManyPendingApprovalsError extends LumoAuthRateLimitError
{
    public function __construct(
        string $message = 'Too many approval requests wait for a person.',
        public readonly ?string $scope = null,
        public readonly ?int $maxPending = null,
        public readonly ?int $pending = null,
        ?float $retryAfter = null,
        mixed $body = null,
        string $errorCode = 'TOO_MANY_PENDING_APPROVALS',
        int $statusCode = 429,
    ) {
        parent::__construct($message, $errorCode, $statusCode, $body, $retryAfter);
    }
}
