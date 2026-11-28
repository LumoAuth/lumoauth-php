<?php

declare(strict_types=1);

namespace LumoAuth\OAuth;

use LumoAuth\Error\LumoAuthValidationError;

/**
 * The answer of the backchannel authentication endpoint (OpenID CIBA Core section
 * 7.3): the `auth_req_id` to poll the token endpoint with, its lifetime and the
 * polling interval. Poll with Auth::pollBackchannelToken().
 */
final class BackchannelAuthorization
{
    /** @param array<string, mixed> $raw */
    public function __construct(
        public readonly string $authReqId,
        public readonly int $expiresIn,
        public readonly int $interval,
        public readonly array $raw,
    ) {
    }

    public static function fromArray(mixed $answer): self
    {
        if (!is_array($answer) || !is_string($answer['auth_req_id'] ?? null) || $answer['auth_req_id'] === '') {
            throw new LumoAuthValidationError('Unexpected backchannel authentication response: auth_req_id is missing.');
        }

        return new self(
            $answer['auth_req_id'],
            is_numeric($answer['expires_in'] ?? null) ? (int) $answer['expires_in'] : 120,
            is_numeric($answer['interval'] ?? null) && (int) $answer['interval'] > 0 ? (int) $answer['interval'] : 5,
            $answer,
        );
    }
}
