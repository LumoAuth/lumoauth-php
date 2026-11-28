<?php

declare(strict_types=1);

namespace LumoAuth\Jose;

/**
 * @internal RSASSA-PSS (RFC 8017 section 8.1) for PS256, PS384 and PS512 (RFC 7518
 * section 3.5: MGF1 with the same hash, salt length = hash length). ext-openssl has
 * no PSS padding for openssl_sign(), so the encoding is done here and the RSA
 * operation itself by OpenSSL without padding.
 */
final class Pss
{
    public static function sign(\OpenSSLAsymmetricKey $privateKey, int $modulusBits, string $hash, string $message): string
    {
        $hLen = strlen(hash($hash, '', true));
        $emBits = $modulusBits - 1;
        $emLen = intdiv($emBits + 7, 8);
        $k = intdiv($modulusBits + 7, 8);
        if ($emLen < 2 * $hLen + 2) {
            throw new \LogicException('The RSA key is too short for ' . $hash . '.');
        }
        $mHash = hash($hash, $message, true);
        $salt = random_bytes($hLen);
        $h = hash($hash, str_repeat("\x00", 8) . $mHash . $salt, true);
        $db = str_repeat("\x00", $emLen - 2 * $hLen - 2) . "\x01" . $salt;
        $maskedDb = $db ^ self::mgf1($hash, $h, $emLen - $hLen - 1);
        $maskedDb[0] = chr(ord($maskedDb[0]) & (0xff >> (8 * $emLen - $emBits)));
        $em = str_pad($maskedDb . $h . "\xbc", $k, "\x00", STR_PAD_LEFT);

        if (!openssl_private_encrypt($em, $signature, $privateKey, OPENSSL_NO_PADDING)) {
            throw new \RuntimeException('RSA signing failed: ' . (string) openssl_error_string());
        }

        return $signature;
    }

    public static function verify(\OpenSSLAsymmetricKey $publicKey, int $modulusBits, string $hash, string $message, string $signature): bool
    {
        $hLen = strlen(hash($hash, '', true));
        $emBits = $modulusBits - 1;
        $emLen = intdiv($emBits + 7, 8);
        $k = intdiv($modulusBits + 7, 8);
        if (strlen($signature) !== $k || $emLen < 2 * $hLen + 2) {
            return false;
        }
        if (!openssl_public_decrypt($signature, $decrypted, $publicKey, OPENSSL_NO_PADDING)) {
            while (openssl_error_string() !== false) {
                // drain the OpenSSL error queue
            }

            return false;
        }
        $decrypted = str_pad($decrypted, $k, "\x00", STR_PAD_LEFT);
        if ($k > $emLen) {
            if ($decrypted[0] !== "\x00") {
                return false;
            }
            $decrypted = substr($decrypted, $k - $emLen);
        }
        if ($decrypted[$emLen - 1] !== "\xbc") {
            return false;
        }
        $maskedDb = substr($decrypted, 0, $emLen - $hLen - 1);
        $h = substr($decrypted, $emLen - $hLen - 1, $hLen);
        $topBits = 8 * $emLen - $emBits;
        if ((ord($maskedDb[0]) & ~(0xff >> $topBits) & 0xff) !== 0) {
            return false;
        }
        $db = $maskedDb ^ self::mgf1($hash, $h, $emLen - $hLen - 1);
        $db[0] = chr(ord($db[0]) & (0xff >> $topBits));
        $padLength = $emLen - 2 * $hLen - 2;
        if (substr($db, 0, $padLength) !== str_repeat("\x00", $padLength) || $db[$padLength] !== "\x01") {
            return false;
        }
        $salt = substr($db, $padLength + 1);
        $expected = hash($hash, str_repeat("\x00", 8) . hash($hash, $message, true) . $salt, true);

        return hash_equals($expected, $h);
    }

    private static function mgf1(string $hash, string $seed, int $length): string
    {
        $mask = '';
        for ($counter = 0; strlen($mask) < $length; $counter++) {
            $mask .= hash($hash, $seed . pack('N', $counter), true);
        }

        return substr($mask, 0, $length);
    }
}
