<?php

declare(strict_types=1);

namespace LumoAuth\Jose;

use LumoAuth\Error\LumoAuthValidationError;

/**
 * @internal The few DER structures that JOSE needs with ext-openssl: public keys
 * (SubjectPublicKeyInfo) built from JWK members, and ECDSA signatures converted
 * between DER (what OpenSSL produces) and the raw `r || s` form of JWS (RFC 7518
 * section 3.4).
 */
final class Der
{
    /** OID 1.2.840.113549.1.1.1 (rsaEncryption) followed by NULL. */
    private const RSA_ALGORITHM = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
    /** OID 1.2.840.10045.2.1 (id-ecPublicKey). */
    private const EC_PUBLIC_KEY = "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01";
    /** @var array<string, string> curve OIDs: prime256v1, secp384r1, secp521r1 */
    private const CURVE_OIDS = [
        'P-256' => "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07",
        'P-384' => "\x06\x05\x2b\x81\x04\x00\x22",
        'P-521' => "\x06\x05\x2b\x81\x04\x00\x23",
    ];
    /** @var array<string, int> coordinate size in bytes */
    public const CURVE_SIZES = ['P-256' => 32, 'P-384' => 48, 'P-521' => 66];

    /** PEM of an RSA public key from the big-endian modulus and exponent. */
    public static function rsaPublicKeyPem(string $n, string $e): string
    {
        $key = self::sequence(self::integer($n) . self::integer($e));

        return self::pem(self::sequence(self::RSA_ALGORITHM . self::bitString($key)));
    }

    /** PEM of an EC public key from its curve and coordinates. */
    public static function ecPublicKeyPem(string $crv, string $x, string $y): string
    {
        $size = self::CURVE_SIZES[$crv] ?? null;
        if ($size === null) {
            throw new LumoAuthValidationError(sprintf('Unsupported EC curve "%s".', $crv));
        }
        if (strlen($x) !== $size || strlen($y) !== $size) {
            throw new LumoAuthValidationError(sprintf('The coordinates of a %s key must be %d bytes long.', $crv, $size));
        }
        $algorithm = self::sequence(self::EC_PUBLIC_KEY . self::CURVE_OIDS[$crv]);

        return self::pem(self::sequence($algorithm . self::bitString("\x04" . $x . $y)));
    }

    /** ECDSA signature: DER `SEQUENCE { r, s }` to raw `r || s` of `$size` bytes each. */
    public static function ecdsaDerToRaw(string $der, int $size): string
    {
        $offset = 0;
        $sequence = self::read($der, $offset, 0x30);
        if ($offset !== strlen($der)) {
            throw new LumoAuthValidationError('Malformed ECDSA signature.');
        }
        $inner = 0;
        $r = self::read($sequence, $inner, 0x02);
        $s = self::read($sequence, $inner, 0x02);
        if ($inner !== strlen($sequence)) {
            throw new LumoAuthValidationError('Malformed ECDSA signature.');
        }

        return self::fixed($r, $size) . self::fixed($s, $size);
    }

    /** ECDSA signature: raw `r || s` to DER, for openssl_verify(). */
    public static function ecdsaRawToDer(string $raw): string
    {
        $half = intdiv(strlen($raw), 2);

        return self::sequence(self::integer(substr($raw, 0, $half)) . self::integer(substr($raw, $half)));
    }

    private static function fixed(string $integer, int $size): string
    {
        $value = ltrim($integer, "\x00");
        if (strlen($value) > $size) {
            throw new LumoAuthValidationError('Malformed ECDSA signature.');
        }

        return str_pad($value, $size, "\x00", STR_PAD_LEFT);
    }

    private static function read(string $der, int &$offset, int $tag): string
    {
        if (!isset($der[$offset + 1]) || ord($der[$offset]) !== $tag) {
            throw new LumoAuthValidationError('Malformed DER value.');
        }
        $length = ord($der[$offset + 1]);
        $offset += 2;
        if ($length & 0x80) {
            $bytes = $length & 0x7f;
            if ($bytes < 1 || $bytes > 2 || !isset($der[$offset + $bytes - 1])) {
                throw new LumoAuthValidationError('Malformed DER value.');
            }
            $length = 0;
            for ($i = 0; $i < $bytes; $i++) {
                $length = ($length << 8) | ord($der[$offset + $i]);
            }
            $offset += $bytes;
        }
        if ($offset + $length > strlen($der)) {
            throw new LumoAuthValidationError('Malformed DER value.');
        }
        $value = substr($der, $offset, $length);
        $offset += $length;

        return $value;
    }

    private static function integer(string $bigEndian): string
    {
        $value = ltrim($bigEndian, "\x00");
        if ($value === '' || (ord($value[0]) & 0x80)) {
            $value = "\x00" . $value;
        }

        return "\x02" . self::length(strlen($value)) . $value;
    }

    private static function sequence(string $content): string
    {
        return "\x30" . self::length(strlen($content)) . $content;
    }

    private static function bitString(string $content): string
    {
        return "\x03" . self::length(strlen($content) + 1) . "\x00" . $content;
    }

    private static function length(int $length): string
    {
        if ($length < 0x80) {
            return chr($length);
        }
        $bytes = ltrim(pack('N', $length), "\x00");

        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    private static function pem(string $der): string
    {
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }
}
