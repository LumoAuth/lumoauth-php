<?php

declare(strict_types=1);

namespace LumoAuth;

use LumoAuth\Error\LumoAuthValidationError;

/**
 * The digest of one exact call (`call_sha256`): what an approval or a JIT grant is
 * bound to, and what you send when you redeem one
 * (sdk-contract/vectors/call-digest.json).
 *
 *     call_sha256 = lower-case hex( SHA-256( UTF-8( JCS( {"arguments": A, "name": N} ) ) ) )
 *
 * N is the name of the tool or action, exactly as you receive it. A is the arguments of
 * the call, a JSON object. JCS is the JSON Canonicalization Scheme of RFC 8785, so
 * LumoAuth and every LumoAuth SDK compute the same digest for the same call.
 *
 *     $digest = CallDigest::of('create_refund', ['order_id' => 'order_8841', 'amount' => '50.00', 'currency' => 'USD']);
 *
 * How PHP values are read:
 *
 * - No arguments (null, or an empty array at the top) are the empty object `{}`.
 * - An array whose keys are 0, 1, 2, … is a JSON array. Every other array, a
 *   `stdClass` and an object with public properties are a JSON object. Inside the
 *   arguments an empty array is `[]`: write an empty object as `new \stdClass()`.
 * - When the arguments arrive as JSON text, decode them with `json_decode($json)`
 *   (objects, not arrays). `json_decode($json, true)` turns `{}` into `[]` and
 *   `{"0": "a"}` into a list, and the digest then differs.
 * - A number is a double, as in JavaScript: `3.0` is `3`. Write every amount of money
 *   and every integer outside ±(2^53 − 1) as a string.
 * - NaN, an infinity, text that is not UTF-8, a resource and a closure have no
 *   canonical form: LumoAuthValidationError.
 */
final class CallDigest
{
    /** The form of a digest: 64 lower-case hexadecimal characters. */
    public const PATTERN = '/\A[0-9a-f]{64}\z/';

    private const MAX_DEPTH = 256;
    private const MAX_SAFE_INTEGER = 9007199254740992; // 2^53

    private function __construct()
    {
    }

    /**
     * The digest of the call ($name, $arguments).
     *
     * @param mixed $arguments a JSON object: an array that is not a list, a `stdClass`, or null for a call without arguments
     *
     * @throws LumoAuthValidationError for arguments that are not a JSON object, and for a value without a canonical form
     */
    public static function of(string $name, mixed $arguments = null): string
    {
        return hash('sha256', self::canonical($name, $arguments));
    }

    /**
     * The canonical text that of() hashes. Compare it with the text of another
     * implementation to find a difference.
     *
     * @throws LumoAuthValidationError
     */
    public static function canonical(string $name, mixed $arguments = null): string
    {
        if ($arguments instanceof \JsonSerializable) {
            $arguments = $arguments->jsonSerialize();
        }
        if ($arguments === null || $arguments === []) {
            $arguments = new \stdClass();
        }
        $isObject = is_array($arguments) ? !array_is_list($arguments) : (is_object($arguments) && !$arguments instanceof \Closure && !$arguments instanceof \UnitEnum);
        if (!$isObject) {
            throw new LumoAuthValidationError('The arguments of a call are a JSON object: an array with string keys, a stdClass, or null for a call without arguments.');
        }

        return self::canonicalJson(['arguments' => $arguments, 'name' => $name]);
    }

    /**
     * The RFC 8785 form of a value: no white space, the members of every object sorted
     * by their names as UTF-16 code units, strings and numbers as ECMAScript's
     * JSON.stringify writes them.
     *
     * @throws LumoAuthValidationError for a value without a canonical form
     */
    public static function canonicalJson(mixed $value): string
    {
        return self::write($value, 0);
    }

    /**
     * The name and the digest of a call that a caller wrote as
     * `['name' => 'create_refund', 'arguments' => [...]]`. `arguments` may be left out.
     *
     * @internal the form of the `call` argument of Approvals::require() and Jit::redeem()
     *
     * @param array<array-key, mixed> $call
     * @param int|null $maxNameCharacters the most characters that the place allows for the name
     * @return array{0: string, 1: string} the name and the digest
     *
     * @throws LumoAuthValidationError before any request
     */
    public static function ofCall(array $call, ?int $maxNameCharacters = null): array
    {
        if (array_diff(array_keys($call), ['name', 'arguments']) !== []) {
            throw new LumoAuthValidationError("call has two members: 'name' and 'arguments'.");
        }
        $name = $call['name'] ?? null;
        if (!is_string($name) || $name === '') {
            throw new LumoAuthValidationError("call needs 'name': the name of the tool or action, as text.");
        }
        $length = preg_match_all('/./us', $name);
        if ($length === false) {
            throw new LumoAuthValidationError('The name of a call must be valid UTF-8.');
        }
        if ($maxNameCharacters !== null && $length > $maxNameCharacters) {
            throw new LumoAuthValidationError(sprintf('The name of a call has at most %d characters.', $maxNameCharacters));
        }

        return [$name, self::of($name, $call['arguments'] ?? null)];
    }

    /** Whether $value has the form of a digest: 64 lower-case hexadecimal characters. */
    public static function isDigest(mixed $value): bool
    {
        return is_string($value) && preg_match(self::PATTERN, $value) === 1;
    }

    private static function write(mixed $value, int $depth): string
    {
        if ($depth > self::MAX_DEPTH) {
            throw new LumoAuthValidationError('The value is nested too deeply, or it contains itself.');
        }
        if ($value === null) {
            return 'null';
        }
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }
        if (is_int($value)) {
            // An integer outside ±2^53 is read as a double, as JavaScript reads it.
            return abs($value) <= self::MAX_SAFE_INTEGER ? (string) $value : self::number((float) $value);
        }
        if (is_float($value)) {
            return self::number($value);
        }
        if (is_string($value)) {
            return self::text($value);
        }
        if ($value instanceof \JsonSerializable) {
            return self::write($value->jsonSerialize(), $depth + 1);
        }
        if (is_array($value) && array_is_list($value)) {
            $items = [];
            foreach ($value as $item) {
                $items[] = self::write($item, $depth + 1);
            }

            return '[' . implode(',', $items) . ']';
        }
        if (is_array($value) || (is_object($value) && !$value instanceof \Closure && !$value instanceof \UnitEnum)) {
            $members = [];
            foreach (is_array($value) ? $value : get_object_vars($value) as $key => $member) {
                // PHP turns the key "10" into the integer 10: a member name is always text.
                $members[(string) $key] = $member;
            }
            $names = array_map('strval', array_keys($members));
            usort($names, static fn (string $a, string $b): int => self::compareUtf16($a, $b));
            $parts = [];
            foreach ($names as $name) {
                $parts[] = self::text($name) . ':' . self::write($members[$name], $depth + 1);
            }

            return '{' . implode(',', $parts) . '}';
        }

        throw new LumoAuthValidationError('Only JSON values have a canonical form: null, a boolean, a number, text, an array or an object.');
    }

    /** Text as JSON.stringify writes it: only `"`, `\` and the characters below U+0020 are escaped. */
    private static function text(string $value): string
    {
        try {
            return json_encode($value, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_LINE_TERMINATORS | JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            // The text itself is not shown: it can be a secret.
            throw new LumoAuthValidationError('Text in a canonical form must be valid UTF-8.');
        }
    }

    /** A number as ECMAScript's Number::toString writes the double. */
    private static function number(float $value): string
    {
        if (!is_finite($value)) {
            throw new LumoAuthValidationError('NaN and the infinities have no canonical form.');
        }
        if ($value == 0.0) {
            return '0';
        }
        // The shortest digits that read back as the same number.
        $text = '';
        for ($precision = 0; $precision <= 16; $precision++) {
            $text = sprintf('%.' . $precision . 'e', $value);
            if ((float) $text === $value) {
                break;
            }
        }
        [$mantissa, $exponent] = explode('e', $text);
        $negative = $mantissa[0] === '-';
        $digits = rtrim(str_replace(['-', '.'], '', $mantissa), '0');
        $digits = $digits === '' ? '0' : $digits;
        $count = strlen($digits);
        $point = (int) $exponent + 1; // the value is 0.<digits> × 10^point
        if ($count <= $point && $point <= 21) {
            $out = $digits . str_repeat('0', $point - $count);
        } elseif ($point > 0 && $point <= 21) {
            $out = substr($digits, 0, $point) . '.' . substr($digits, $point);
        } elseif ($point > -6 && $point <= 0) {
            $out = '0.' . str_repeat('0', -$point) . $digits;
        } else {
            $e = $point - 1;
            $out = $digits[0] . ($count > 1 ? '.' . substr($digits, 1) : '') . 'e' . ($e < 0 ? '-' : '+') . abs($e);
        }

        return ($negative ? '-' : '') . $out;
    }

    /** Compare two UTF-8 strings by their UTF-16 code units. */
    private static function compareUtf16(string $a, string $b): int
    {
        // Without a character outside the Basic Multilingual Plane, the byte order of UTF-8 is the order of UTF-16.
        if (preg_match('/[\xF0-\xF7]/', $a . $b) !== 1) {
            return strcmp($a, $b);
        }

        return strcmp(self::utf16($a), self::utf16($b));
    }

    private static function utf16(string $text): string
    {
        $chars = preg_split('//u', $text, -1, PREG_SPLIT_NO_EMPTY);
        if ($chars === false) {
            throw new LumoAuthValidationError('Text in a canonical form must be valid UTF-8.');
        }
        $out = '';
        foreach ($chars as $char) {
            $bytes = array_values((array) unpack('C*', $char));
            $code = match (count($bytes)) {
                1 => $bytes[0],
                2 => (($bytes[0] & 0x1F) << 6) | ($bytes[1] & 0x3F),
                3 => (($bytes[0] & 0x0F) << 12) | (($bytes[1] & 0x3F) << 6) | ($bytes[2] & 0x3F),
                default => (($bytes[0] & 0x07) << 18) | (($bytes[1] & 0x3F) << 12) | (($bytes[2] & 0x3F) << 6) | ($bytes[3] & 0x3F),
            };
            if ($code >= 0x10000) {
                $code -= 0x10000;
                $out .= pack('nn', 0xD800 | ($code >> 10), 0xDC00 | ($code & 0x3FF));
            } else {
                $out .= pack('n', $code);
            }
        }

        return $out;
    }
}
