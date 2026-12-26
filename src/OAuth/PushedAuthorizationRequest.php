<?php

declare(strict_types=1);

namespace LumoAuth\OAuth;

use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\HidesSecrets;

/**
 * The answer of the pushed authorization request endpoint (RFC 9126 section 2.2):
 * the `request_uri` that stands for the stored request, valid for `$expiresIn`
 * seconds and once. Build the browser address with Auth::authorizationUrlForPushedRequest().
 *
 * @property-read string $requestUri
 * @property-read array<string, mixed> $raw
 */
final class PushedAuthorizationRequest
{
    use HidesSecrets;

    private const HIDDEN = ['requestUri', 'raw'];

    /** @param array<string, mixed> $raw */
    public function __construct(
        #[\SensitiveParameter]
        string $requestUri,
        public readonly int $expiresIn,
        #[\SensitiveParameter]
        array $raw,
    ) {
        $this->hide(['requestUri' => $requestUri, 'raw' => $raw]);
    }

    public static function fromArray(mixed $answer): self
    {
        if (!is_array($answer) || !is_string($answer['request_uri'] ?? null) || $answer['request_uri'] === '') {
            throw new LumoAuthValidationError('Unexpected pushed authorization response: request_uri is missing.');
        }

        return new self($answer['request_uri'], is_numeric($answer['expires_in'] ?? null) ? (int) $answer['expires_in'] : 60, $answer);
    }
}
