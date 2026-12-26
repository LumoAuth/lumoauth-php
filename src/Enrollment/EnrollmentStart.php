<?php

declare(strict_types=1);

namespace LumoAuth\Enrollment;

use LumoAuth\Secret;

/**
 * The answer to the start of an enrollment (Agents::startEnrollment()). Show
 * `$verificationUri`, `$userCode` and `$keyFingerprint` to the person who approves.
 * The person should approve only when the page shows the same fingerprint.
 *
 * The enrollment code is the secret of the flow. Pass this object to
 * Agents::pollEnrollment(), which reads the code. The code is left out of var_dump(),
 * print_r(), serialization and shown(), and it must never be printed, logged or stored.
 */
final class EnrollmentStart
{
    private readonly Secret $enrollmentCode;

    public function __construct(
        #[\SensitiveParameter]
        string $enrollmentCode,
        #[\SensitiveParameter]
        public readonly string $userCode,
        public readonly string $verificationUri,
        public readonly string $verificationUriComplete,
        public readonly string $keyFingerprint,
        public readonly int $expiresIn,
        public readonly int $interval,
        public readonly ?int $preTicked = null,
    ) {
        $this->enrollmentCode = Secret::of($enrollmentCode);
    }

    /** The secret of the flow, for the poll request and nothing else. */
    public function enrollmentCode(): string
    {
        return $this->enrollmentCode->reveal();
    }

    /**
     * What a person needs to see: the values that the `onCode` callback of
     * LumoAuthAgent::enroll() receives.
     *
     * @return array{user_code: string, verification_uri: string, verification_uri_complete: string, key_fingerprint: string, expires_in: int}
     */
    public function shown(): array
    {
        return [
            'user_code' => $this->userCode,
            'verification_uri' => $this->verificationUri,
            'verification_uri_complete' => $this->verificationUriComplete,
            'key_fingerprint' => $this->keyFingerprint,
            'expires_in' => $this->expiresIn,
        ];
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return $this->shown() + ['interval' => $this->interval, 'pre_ticked' => $this->preTicked];
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \LogicException('An EnrollmentStart holds the enrollment code and cannot be serialized.');
    }
}
