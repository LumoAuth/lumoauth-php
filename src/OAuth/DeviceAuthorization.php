<?php

declare(strict_types=1);

namespace LumoAuth\OAuth;

use LumoAuth\Error\LumoAuthValidationError;

/**
 * The answer of the device authorization endpoint (RFC 8628 section 3.2). Show
 * `$userCode` and `$verificationUri` (or a QR code of `$verificationUriComplete`) to
 * the person, then poll with Auth::pollDeviceToken(). `$raw` is the answer as LumoAuth
 * sent it.
 */
final class DeviceAuthorization
{
    /** @param array<string, mixed> $raw */
    public function __construct(
        public readonly string $deviceCode,
        public readonly string $userCode,
        public readonly string $verificationUri,
        public readonly ?string $verificationUriComplete,
        public readonly int $expiresIn,
        public readonly int $interval,
        public readonly array $raw,
    ) {
    }

    /** @param mixed $answer the decoded answer */
    public static function fromArray(mixed $answer): self
    {
        if (!is_array($answer) || !is_string($answer['device_code'] ?? null) || !is_string($answer['user_code'] ?? null) || !is_string($answer['verification_uri'] ?? null)) {
            throw new LumoAuthValidationError('Unexpected device authorization response: device_code, user_code or verification_uri is missing.');
        }

        return new self(
            $answer['device_code'],
            $answer['user_code'],
            $answer['verification_uri'],
            is_string($answer['verification_uri_complete'] ?? null) ? $answer['verification_uri_complete'] : null,
            is_numeric($answer['expires_in'] ?? null) ? (int) $answer['expires_in'] : 600,
            is_numeric($answer['interval'] ?? null) && (int) $answer['interval'] > 0 ? (int) $answer['interval'] : 5,
            $answer,
        );
    }
}
