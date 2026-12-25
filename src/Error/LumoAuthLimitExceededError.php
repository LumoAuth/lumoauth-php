<?php

declare(strict_types=1);

namespace LumoAuth\Error;

/**
 * An answer whose body code is `limit_exceeded`: a limit rule of the organization
 * refused the use (sdk-contract/errors.json, `body_code_map`). LumoAuth sends it with
 * 429 when an approval is requested or redeemed and when a JIT grant is redeemed.
 *
 * The message is LumoAuth's own text, such as "Limit reached: No more than 500.00 USD
 * of refunds:create per day." `$limit` is the limit object of the answer, unchanged
 * (`limit_id`, `reason`, `window`, `max_amount`, `used_amount`, `currency`, …).
 * `$retryAfter` is the number of seconds until the window has room again. It is null
 * for a limit per task, which never has room again.
 *
 * It extends LumoAuthRateLimitError, so a `catch (LumoAuthRateLimitError $e)` catches
 * it too. The SDK never repeats the request by itself. Do not run the action.
 */
class LumoAuthLimitExceededError extends LumoAuthRateLimitError
{
    /** @param array<string, mixed>|null $limit */
    public function __construct(
        string $message = 'A limit of the organization is reached.',
        public readonly ?array $limit = null,
        ?float $retryAfter = null,
        mixed $body = null,
        string $errorCode = 'LIMIT_EXCEEDED',
        int $statusCode = 429,
    ) {
        parent::__construct($message, $errorCode, $statusCode, $body, $retryAfter);
    }

    /** The ID of the limit rule (`lim_…`), when the answer names it. */
    public function limitId(): ?string
    {
        $id = $this->limit['limit_id'] ?? $this->limit['id'] ?? null;

        return is_string($id) && $id !== '' ? $id : null;
    }
}
