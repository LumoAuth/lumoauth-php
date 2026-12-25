<?php

declare(strict_types=1);

namespace LumoAuth\Http;

use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthError;
use LumoAuth\Error\LumoAuthNetworkError;
use LumoAuth\Error\LumoAuthNotFoundError;
use LumoAuth\Error\LumoAuthRateLimitError;

/**
 * What the caller of your application gets when a guard asked LumoAuth and got no
 * decision (sdk-contract/vectors/upstream-failure.json). The request never passes,
 * and the caller never gets LumoAuth's own status as if it were the caller's:
 *
 * - LumoAuth could not answer (no connection, a timeout, a status 5xx or 429): 503
 *   with the code `temporarily_unavailable`, and `Retry-After` when LumoAuth sent a
 *   whole number of seconds.
 * - LumoAuth refused the application's own credential or request (401, 403, another
 *   4xx), or its answer could not be read: 502 with the code `server_error`. The
 *   application is at fault here, and the caller cannot repair it.
 *
 * The answer to the caller holds a fixed text. It never holds LumoAuth's message,
 * body or status. reason() is the line for the application's log.
 *
 * This class is for a check that runs with the application's credential about a
 * named subject, as the Symfony voter and the Laravel `lumoauth.permission`
 * middleware make it.
 */
final class UpstreamFailure
{
    public const UNAVAILABLE = 503;
    public const REFUSED = 502;

    private function __construct(
        /** 503 or 502 */
        public readonly int $status,
        /** Seconds for the `Retry-After` header of the answer, or null */
        public readonly ?int $retryAfter,
        private readonly string $reason,
    ) {
    }

    /**
     * The failure that $error stands for, or null when the error is a decision: LumoAuth
     * does not know the named subject (404), which is a denial.
     *
     * @throws LumoAuthConfigError a configuration error of the SDK is the application's
     *                             fault and is not turned into an answer: it is thrown again
     */
    public static function fromError(LumoAuthError $error): ?self
    {
        if ($error instanceof LumoAuthConfigError) {
            throw $error;
        }
        if ($error instanceof LumoAuthNotFoundError) {
            return null;
        }
        $status = $error instanceof LumoAuthApiError ? $error->statusCode : null;
        $reason = sprintf('%s (%s%s): %s', (new \ReflectionClass($error))->getShortName(), $error->errorCode, $status === null ? '' : ', HTTP ' . $status, $error->getMessage());
        if ($error instanceof LumoAuthNetworkError || $error instanceof LumoAuthRateLimitError || $status === 429 || ($status !== null && $status >= 500)) {
            $after = $error instanceof LumoAuthRateLimitError ? $error->retryAfter : ($error instanceof LumoAuthApiError ? $error->unavailableFor : null);
            // Only a whole number of seconds is passed on.
            $seconds = $after !== null && $after >= 0 && floor($after) === $after && $after <= 86400 ? (int) $after : null;

            return new self(self::UNAVAILABLE, $seconds, $reason);
        }

        return new self(self::REFUSED, null, $reason);
    }

    /** A 2xx answer that holds no decision: neither `allowed: true` nor `allowed: false`. */
    public static function unreadableAnswer(): self
    {
        return new self(self::REFUSED, null, 'LumoAuth answered without a decision: the answer has no boolean member "allowed".');
    }

    /** `temporarily_unavailable` or `server_error` */
    public function errorCode(): string
    {
        return $this->status === self::UNAVAILABLE ? 'temporarily_unavailable' : 'server_error';
    }

    /** The fixed text for the caller. */
    public function description(): string
    {
        return $this->status === self::UNAVAILABLE
            ? 'The permission check is not available at the moment. Try again later.'
            : 'The permission check could not be completed.';
    }

    /** @return array{error: string, error_description: string} the JSON body of the answer */
    public function body(): array
    {
        return ['error' => $this->errorCode(), 'error_description' => $this->description()];
    }

    /** @return array<string, string> the headers of the answer */
    public function headers(): array
    {
        $headers = ['Cache-Control' => 'no-store'];
        if ($this->retryAfter !== null) {
            $headers['Retry-After'] = (string) $this->retryAfter;
        }

        return $headers;
    }

    /** The cause, for the application's log. It holds no credential, and it is never sent to the caller. */
    public function reason(): string
    {
        return $this->reason;
    }
}
