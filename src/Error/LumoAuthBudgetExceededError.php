<?php

declare(strict_types=1);

namespace LumoAuth\Error;

/**
 * A 429 whose body code is `budget_exceeded`: a limit of the agent's budget is
 * reached (sdk-contract/errors.json, `body_code_map`). LumoAuth answers every
 * metered call of an agent this way (Ask, token, JIT, attestation).
 *
 * It extends LumoAuthRateLimitError, so a `catch (LumoAuthRateLimitError $e)`
 * catches it too. `$retryAfter` is the number of seconds until the spent window
 * starts again. `errorCode` is the body code (`budget_exceeded`) for an answer of
 * the server, and `BUDGET_EXCEEDED` otherwise.
 */
class LumoAuthBudgetExceededError extends LumoAuthRateLimitError
{
    public function __construct(
        string $message = 'Budget exceeded.',
        public readonly mixed $budget = null,
        ?float $retryAfter = null,
        mixed $body = null,
        string $errorCode = 'BUDGET_EXCEEDED',
    ) {
        parent::__construct($message, $errorCode, 429, $body, $retryAfter);
    }
}
