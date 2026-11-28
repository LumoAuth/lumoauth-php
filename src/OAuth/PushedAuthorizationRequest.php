<?php

declare(strict_types=1);

namespace LumoAuth\OAuth;

use LumoAuth\Error\LumoAuthValidationError;

/**
 * The answer of the pushed authorization request endpoint (RFC 9126 section 2.2):
 * the `request_uri` that stands for the stored request, valid for `$expiresIn`
 * seconds and once. Build the browser address with Auth::authorizationUrlForPushedRequest().
 */
final class PushedAuthorizationRequest
{
    /** @param array<string, mixed> $raw */
    public function __construct(
        public readonly string $requestUri,
        public readonly int $expiresIn,
        public readonly array $raw,
    ) {
    }

    public static function fromArray(mixed $answer): self
    {
        if (!is_array($answer) || !is_string($answer['request_uri'] ?? null) || $answer['request_uri'] === '') {
            throw new LumoAuthValidationError('Unexpected pushed authorization response: request_uri is missing.');
        }

        return new self($answer['request_uri'], is_numeric($answer['expires_in'] ?? null) ? (int) $answer['expires_in'] : 60, $answer);
    }
}
