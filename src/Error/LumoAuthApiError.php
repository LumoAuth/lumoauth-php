<?php

declare(strict_types=1);

namespace LumoAuth\Error;

/** Any non-2xx HTTP response. `$body` is the decoded JSON body (or raw text). */
class LumoAuthApiError extends LumoAuthError
{
    /** @internal seconds of the `Retry-After` header of a 5xx answer; a 429 has `LumoAuthRateLimitError::$retryAfter` */
    public ?float $unavailableFor = null;

    public function __construct(
        string $message,
        string $errorCode = 'API_ERROR',
        ?int $statusCode = null,
        public readonly mixed $body = null,
    ) {
        parent::__construct($message, $errorCode, $statusCode);
    }
}
