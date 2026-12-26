<?php

declare(strict_types=1);

namespace LumoAuth\Jose;

use LumoAuth\Error\LumoAuthValidationError;

/** Compact JWS (RFC 7515 section 7.1) with JSON header and payload. */
final class Jws
{
    /**
     * Sign $claims with $key. The header gets `alg` (the key's) and `kid` (when the key
     * has one) unless $header sets them.
     *
     * @param array<string, mixed> $header
     * @param array<string, mixed> $claims
     */
    public static function sign(array $header, array $claims, SigningKey $key): string
    {
        $header = ['alg' => $key->alg] + $header;
        if ($key->kid !== null && $key->kid !== '' && !array_key_exists('kid', $header)) {
            $header['kid'] = $key->kid;
        }
        if ($header['alg'] !== $key->alg) {
            throw new LumoAuthValidationError(sprintf('The header names "%s" but the key signs with "%s".', (string) $header['alg'], $key->alg));
        }
        $input = self::part($header) . '.' . self::part($claims);

        return $input . '.' . Base64Url::encode($key->sign($input));
    }

    /**
     * Split a compact JWS without checking anything but its form.
     *
     * @return array{header: array<string, mixed>, payload: array<string, mixed>, signingInput: string, signature: string}
     *
     * @throws LumoAuthValidationError when it is not three base64url parts with a JSON object header and payload
     */
    public static function split(#[\SensitiveParameter] string $token): array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3 || $parts[0] === '' || $parts[1] === '' || $parts[2] === '') {
            throw new LumoAuthValidationError('Not a compact JWS: it needs three non-empty parts.');
        }

        return [
            'header' => self::object(Base64Url::decode($parts[0]), 'header'),
            'payload' => self::object(Base64Url::decode($parts[1]), 'payload'),
            'signingInput' => $parts[0] . '.' . $parts[1],
            'signature' => Base64Url::decode($parts[2]),
        ];
    }

    /** @param array<string, mixed> $value */
    private static function part(array $value): string
    {
        return Base64Url::encode(json_encode($value === [] ? new \stdClass() : $value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    /** @return array<string, mixed> */
    private static function object(string $json, string $what): array
    {
        $trimmed = ltrim($json);
        if (!str_starts_with($trimmed, '{')) {
            throw new LumoAuthValidationError(sprintf('The JWS %s is not a JSON object.', $what));
        }
        try {
            $value = json_decode($json, true, 64, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new LumoAuthValidationError(sprintf('The JWS %s is not valid JSON.', $what));
        }
        if (!is_array($value)) {
            throw new LumoAuthValidationError(sprintf('The JWS %s is not a JSON object.', $what));
        }

        return $value;
    }
}
