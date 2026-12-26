<?php

declare(strict_types=1);

namespace LumoAuth\OAuth;

use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\HidesSecrets;

/**
 * The answer of the backchannel authentication endpoint (OpenID CIBA Core section
 * 7.3): the `auth_req_id` to poll the token endpoint with, its lifetime and the
 * polling interval. Poll with Auth::pollBackchannelToken().
 *
 * @property-read string $authReqId
 * @property-read array<string, mixed> $raw
 */
final class BackchannelAuthorization
{
    use HidesSecrets;

    private const HIDDEN = ['authReqId', 'raw'];

    /** @param array<string, mixed> $raw */
    public function __construct(
        #[\SensitiveParameter]
        string $authReqId,
        public readonly int $expiresIn,
        public readonly int $interval,
        #[\SensitiveParameter]
        array $raw,
    ) {
        $this->hide(['authReqId' => $authReqId, 'raw' => $raw]);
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

    /**
     * `auth_req_id` is a credential: var_dump() and debuggers show the other members only.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['expiresIn' => $this->expiresIn, 'interval' => $this->interval];
    }
}
