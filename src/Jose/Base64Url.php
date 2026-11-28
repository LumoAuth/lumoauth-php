<?php

declare(strict_types=1);

namespace LumoAuth\Jose;

use LumoAuth\Error\LumoAuthValidationError;

/** Base64url without padding (RFC 7515 section 2). */
final class Base64Url
{
    public static function encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /**
     * Decode a base64url value. Padding, whitespace and characters outside the
     * base64url alphabet are refused, so one value has one spelling.
     *
     * @throws LumoAuthValidationError
     */
    public static function decode(string $text): string
    {
        if (preg_match('/\A[A-Za-z0-9_-]*\z/', $text) !== 1 || strlen($text) % 4 === 1) {
            throw new LumoAuthValidationError('Invalid base64url value.');
        }
        $bytes = base64_decode(strtr($text, '-_', '+/') . str_repeat('=', (4 - strlen($text) % 4) % 4), true);
        if ($bytes === false) {
            throw new LumoAuthValidationError('Invalid base64url value.');
        }

        return $bytes;
    }
}
