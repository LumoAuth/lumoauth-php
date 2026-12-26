<?php

declare(strict_types=1);

namespace LumoAuth\OAuth;

use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\HidesSecrets;

/**
 * The answer of the device authorization endpoint (RFC 8628 section 3.2). Show
 * `$userCode` and `$verificationUri` (or a QR code of `$verificationUriComplete`) to
 * the person, then poll with Auth::pollDeviceToken(). `$raw` is the answer as LumoAuth
 * sent it.
 *
 * @property-read string $deviceCode
 * @property-read string $userCode
 * @property-read string|null $verificationUriComplete
 * @property-read array<string, mixed> $raw
 */
final class DeviceAuthorization
{
    use HidesSecrets;

    private const HIDDEN = ['deviceCode', 'userCode', 'verificationUriComplete', 'raw'];

    /** @param array<string, mixed> $raw */
    public function __construct(
        #[\SensitiveParameter]
        string $deviceCode,
        #[\SensitiveParameter]
        string $userCode,
        public readonly string $verificationUri,
        #[\SensitiveParameter]
        ?string $verificationUriComplete,
        public readonly int $expiresIn,
        public readonly int $interval,
        #[\SensitiveParameter]
        array $raw,
    ) {
        $this->hide(['deviceCode' => $deviceCode, 'userCode' => $userCode, 'verificationUriComplete' => $verificationUriComplete, 'raw' => $raw]);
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

    /**
     * The two codes are credentials until the person answers: var_dump() and debuggers show the other members only.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['verificationUri' => $this->verificationUri, 'expiresIn' => $this->expiresIn, 'interval' => $this->interval];
    }
}
