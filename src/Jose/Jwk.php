<?php

declare(strict_types=1);

namespace LumoAuth\Jose;

use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthValidationError;

/**
 * Public JWKs (RFC 7517): RFC 7638 thumbprints, and signature checks for the
 * asymmetric JWS algorithms (ES256/384/512, RS256/384/512, PS256/384/512, EdDSA).
 * `none` and the HMAC algorithms are never accepted.
 */
final class Jwk
{
    /** Algorithms that a signature check accepts. */
    public const ASYMMETRIC_ALGS = ['ES256', 'ES384', 'ES512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'EdDSA'];

    public const RSA_MIN_BITS = 2048;
    /** A check with a longer key costs much time. */
    public const RSA_MAX_BITS = 8192;

    /** Members that never appear in a public JWK (RFC 7518 section 6). */
    private const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];
    /** @var array<string, string> */
    private const CURVE_ALGS = ['P-256' => 'ES256', 'P-384' => 'ES384', 'P-521' => 'ES512'];

    /**
     * The RFC 7638 SHA-256 thumbprint, base64url: the required members in
     * lexicographic order without whitespace (EC: crv, kty, x, y; OKP: crv, kty, x;
     * RSA: e, kty, n).
     *
     * @param array<string, mixed> $jwk
     *
     * @throws LumoAuthValidationError
     */
    public static function thumbprint(array $jwk): string
    {
        $members = match ($jwk['kty'] ?? null) {
            'EC' => ['crv', 'kty', 'x', 'y'],
            'OKP' => ['crv', 'kty', 'x'],
            'RSA' => ['e', 'kty', 'n'],
            default => throw new LumoAuthValidationError('Cannot compute the thumbprint of this JWK: unknown kty.'),
        };
        $canonical = [];
        foreach ($members as $member) {
            if (!is_string($jwk[$member] ?? null) || $jwk[$member] === '') {
                throw new LumoAuthValidationError(sprintf('The JWK has no "%s" member.', $member));
            }
            $canonical[$member] = $jwk[$member];
        }

        return Base64Url::encode(hash('sha256', json_encode($canonical, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), true));
    }

    /**
     * Whether $signature is a valid $alg signature of $data under the public $jwk.
     * A JWK that does not fit $alg (wrong kty or curve, an `alg` member that names
     * another algorithm, an RSA key outside 2048 to 8192 bits) or that carries a private member
     * is refused with an exception, not with false.
     *
     * @param array<string, mixed> $jwk
     *
     * @throws LumoAuthValidationError when the key is unusable for $alg
     */
    public static function verify(array $jwk, string $alg, string $data, string $signature): bool
    {
        if (!in_array($alg, self::ASYMMETRIC_ALGS, true)) {
            throw new LumoAuthValidationError(sprintf('The JWS algorithm "%s" is not accepted.', $alg));
        }
        foreach (self::PRIVATE_MEMBERS as $member) {
            if (array_key_exists($member, $jwk)) {
                throw new LumoAuthValidationError(sprintf('The JWK carries the private member "%s".', $member));
            }
        }
        if (isset($jwk['alg']) && $jwk['alg'] !== $alg) {
            throw new LumoAuthValidationError(sprintf('The key is for "%s", not "%s".', is_string($jwk['alg']) ? $jwk['alg'] : '?', $alg));
        }
        $kty = $jwk['kty'] ?? null;
        if ($alg === 'EdDSA') {
            if ($kty !== 'OKP' || ($jwk['crv'] ?? null) !== 'Ed25519' || !is_string($jwk['x'] ?? null)) {
                throw new LumoAuthValidationError('EdDSA needs an Ed25519 key.');
            }
            if (!function_exists('sodium_crypto_sign_verify_detached')) {
                throw new LumoAuthConfigError('EdDSA signatures need ext-sodium.');
            }
            $public = Base64Url::decode($jwk['x']);
            if (strlen($public) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES) {
                return false;
            }

            return sodium_crypto_sign_verify_detached($signature, $data, $public);
        }
        if (!function_exists('openssl_verify')) {
            throw new LumoAuthConfigError('EC and RSA signatures need ext-openssl.');
        }
        $hash = 'sha' . substr($alg, 2);
        if (str_starts_with($alg, 'ES')) {
            $crv = $jwk['crv'] ?? null;
            if ($kty !== 'EC' || !is_string($crv) || (self::CURVE_ALGS[$crv] ?? null) !== $alg || !is_string($jwk['x'] ?? null) || !is_string($jwk['y'] ?? null)) {
                throw new LumoAuthValidationError(sprintf('%s needs an EC key on %s.', $alg, (string) array_search($alg, self::CURVE_ALGS, true)));
            }
            $size = Der::CURVE_SIZES[$crv];
            if (strlen($signature) !== 2 * $size) {
                return false;
            }
            $key = self::openssl(Der::ecPublicKeyPem($crv, Base64Url::decode($jwk['x']), Base64Url::decode($jwk['y'])));

            return openssl_verify($data, Der::ecdsaRawToDer($signature), $key, SigningKey::opensslAlgo($hash)) === 1;
        }
        if ($kty !== 'RSA' || !is_string($jwk['n'] ?? null) || !is_string($jwk['e'] ?? null)) {
            throw new LumoAuthValidationError(sprintf('%s needs an RSA key.', $alg));
        }
        $n = ltrim(Base64Url::decode($jwk['n']), "\x00");
        $bits = strlen($n) * 8 - (8 - strlen(decbin(ord($n[0] ?? "\x00"))));
        if ($bits < self::RSA_MIN_BITS || $bits > self::RSA_MAX_BITS) {
            throw new LumoAuthValidationError('RSA keys must have 2048 to 8192 bits.');
        }
        $key = self::openssl(Der::rsaPublicKeyPem($n, Base64Url::decode($jwk['e'])));
        if (str_starts_with($alg, 'PS')) {
            return Pss::verify($key, $bits, $hash, $data, $signature);
        }
        $result = openssl_verify($data, $signature, $key, SigningKey::opensslAlgo($hash));
        if ($result !== 1) {
            while (openssl_error_string() !== false) {
                // drain the OpenSSL error queue
            }
        }

        return $result === 1;
    }

    private static function openssl(#[\SensitiveParameter] string $pem): \OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_get_public($pem);
        if ($key === false) {
            while (openssl_error_string() !== false) {
                // drain the OpenSSL error queue
            }
            throw new LumoAuthValidationError('The JWK is not a valid public key.');
        }

        return $key;
    }
}
