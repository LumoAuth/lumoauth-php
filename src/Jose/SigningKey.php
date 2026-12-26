<?php

declare(strict_types=1);

namespace LumoAuth\Jose;

use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Secret;

/**
 * A private key that signs JWS (RFC 7515) with one algorithm: EC P-256, P-384 or
 * P-521 (ES256, ES384, ES512), RSA of 2048 to 8192 bits (RS256 to RS512, PS256 to
 * PS512) or Ed25519 (EdDSA). EC and RSA keys use ext-openssl, Ed25519 keys
 * ext-sodium. The signers of the SDK (client assertions, DPoP proofs, request
 * objects, attestation proofs) take one.
 *
 *     $key = SigningKey::generate('ES256', kid: 'agent-2026-11');
 *     file_put_contents('agent.pem', $key->toPem());   // keep it secret
 *     $jwks = $key->jwks();                              // register the public part
 *     $key = SigningKey::fromPem(file_get_contents('agent.pem'), kid: 'agent-2026-11');
 */
final class SigningKey
{
    /** Every JWS algorithm this class signs with. */
    public const ALGORITHMS = ['ES256', 'ES384', 'ES512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'EdDSA'];

    /** @var array<string, string> OpenSSL curve name => JWK crv */
    private const OPENSSL_CURVES = ['prime256v1' => 'P-256', 'secp384r1' => 'P-384', 'secp521r1' => 'P-521'];
    /** @var array<string, string> JWK crv => ES algorithm */
    private const CURVE_ALGS = ['P-256' => 'ES256', 'P-384' => 'ES384', 'P-521' => 'ES512'];
    /** PKCS#8 DER prefix of an Ed25519 private key (RFC 8410): the 32-byte seed follows. */
    private const PKCS8_ED25519_PREFIX = "\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20";

    /**
     * @param array<string, string> $members the public JWK members (kty, crv, x, y / n, e)
     */
    private function __construct(
        public readonly string $alg,
        public readonly ?string $kid,
        private readonly array $members,
        private readonly ?\OpenSSLAsymmetricKey $openssl,
        /** Holds the secret key of an Ed25519 key. */
        private readonly ?Secret $sodiumSecretKey,
        private readonly int $bits,
    ) {
    }

    /**
     * Load a PEM private key: PKCS#8 (`BEGIN PRIVATE KEY`, also Ed25519 and encrypted
     * PKCS#8), SEC 1 (`BEGIN EC PRIVATE KEY`) or PKCS#1 (`BEGIN RSA PRIVATE KEY`).
     *
     * @param string|null $alg the algorithm; defaults to the key's natural one (ES256 for
     *                         P-256, ES384, ES512, RS256 for RSA, EdDSA). An RSA key also
     *                         takes RS384, RS512, PS256, PS384 or PS512.
     *
     * @throws LumoAuthValidationError for a key that cannot be read or does not fit $alg
     * @throws LumoAuthConfigError when ext-openssl (EC, RSA) or ext-sodium (Ed25519) is missing
     */
    public static function fromPem(#[\SensitiveParameter] string $pem, ?string $alg = null, ?string $kid = null, #[\SensitiveParameter] ?string $passphrase = null): self
    {
        if (str_contains($pem, 'BEGIN PRIVATE KEY')) {
            $der = base64_decode((string) preg_replace('/-----[^-]+-----|\s+/', '', $pem), true);
            if (is_string($der) && strlen($der) === 48 && str_starts_with($der, self::PKCS8_ED25519_PREFIX)) {
                return self::fromEd25519Seed(substr($der, 16, 32), $kid, $alg);
            }
        }
        self::requireOpenssl();
        $key = openssl_pkey_get_private($pem, $passphrase);
        if ($key === false) {
            self::drainOpensslErrors();
            throw new LumoAuthValidationError('Cannot read the private key: use an EC (P-256, P-384, P-521), RSA or Ed25519 key in PEM form.');
        }

        return self::fromOpensslKey($key, $alg, $kid);
    }

    /**
     * Generate a new key for $alg: ES256 (default), ES384, ES512, EdDSA, or an RSA
     * algorithm (a 2048-bit key).
     */
    public static function generate(string $alg = 'ES256', ?string $kid = null): self
    {
        if ($alg === 'EdDSA') {
            self::requireSodium();
            $pair = sodium_crypto_sign_keypair();

            return self::fromEd25519Seed(substr(sodium_crypto_sign_secretkey($pair), 0, 32), $kid);
        }
        self::requireOpenssl();
        $curve = array_search($alg, self::CURVE_ALGS, true);
        if (is_string($curve)) {
            $options = ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => (string) array_search($curve, self::OPENSSL_CURVES, true)];
        } elseif (in_array($alg, ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'], true)) {
            $options = ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048];
        } else {
            throw new LumoAuthValidationError(sprintf('Unsupported algorithm "%s": use one of %s.', $alg, implode(', ', self::ALGORITHMS)));
        }
        $key = openssl_pkey_new($options);
        if ($key === false) {
            throw new LumoAuthConfigError('OpenSSL could not generate a key: ' . (string) openssl_error_string());
        }

        return self::fromOpensslKey($key, $alg, $kid);
    }

    /** An Ed25519 key from its 32-byte seed (the private key of RFC 8032). */
    public static function fromEd25519Seed(#[\SensitiveParameter] string $seed, ?string $kid = null, ?string $alg = null): self
    {
        self::requireSodium();
        if (strlen($seed) !== 32) {
            throw new LumoAuthValidationError('An Ed25519 seed is 32 bytes long.');
        }
        if ($alg !== null && $alg !== 'EdDSA') {
            throw new LumoAuthValidationError(sprintf('"%s" does not fit an Ed25519 key; it signs with EdDSA.', $alg));
        }
        $pair = sodium_crypto_sign_seed_keypair($seed);

        return new self('EdDSA', $kid, [
            'kty' => 'OKP',
            'crv' => 'Ed25519',
            'x' => Base64Url::encode(sodium_crypto_sign_publickey($pair)),
        ], null, Secret::of(sodium_crypto_sign_secretkey($pair)), 256);
    }

    /** The same key with another `kid`. */
    public function withKid(?string $kid): self
    {
        return new self($this->alg, $kid, $this->members, $this->openssl, $this->sodiumSecretKey, $this->bits);
    }

    /** The same key with another algorithm that fits it (an RSA key: RS256 … PS512). */
    public function withAlg(string $alg): self
    {
        self::assertAlgFits($this->members, $alg, $this->bits);

        return new self($alg, $this->kid, $this->members, $this->openssl, $this->sodiumSecretKey, $this->bits);
    }

    /** `EC`, `RSA` or `OKP`. */
    public function keyType(): string
    {
        return $this->members['kty'];
    }

    /**
     * The public key as a bare JWK: only the members that define it (`kty`, `crv`,
     * `x`, `y` or `kty`, `n`, `e`). This is the `jwk` header of a DPoP proof.
     *
     * @return array<string, string>
     */
    public function jwkMembers(): array
    {
        return $this->members;
    }

    /**
     * The public key as a JWK to register: the members, `kid` (when set), `alg`
     * and `use: sig`. Never a private member.
     *
     * @return array<string, string>
     */
    public function publicJwk(): array
    {
        $jwk = $this->members;
        if ($this->kid !== null && $this->kid !== '') {
            $jwk['kid'] = $this->kid;
        }
        $jwk['alg'] = $this->alg;
        $jwk['use'] = 'sig';

        return $jwk;
    }

    /** @return array{keys: list<array<string, string>>} the JWKS document to register */
    public function jwks(): array
    {
        return ['keys' => [$this->publicJwk()]];
    }

    /** The RFC 7638 SHA-256 thumbprint of the public key (what `cnf.jkt` holds). */
    public function thumbprint(): string
    {
        return Jwk::thumbprint($this->members);
    }

    /** The private key as unencrypted PKCS#8 PEM, for your secret store. */
    public function toPem(): string
    {
        if ($this->sodiumSecretKey !== null) {
            $seed = substr($this->sodiumSecretKey->reveal(), 0, 32);

            return "-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode(self::PKCS8_ED25519_PREFIX . $seed), 64, "\n") . "-----END PRIVATE KEY-----\n";
        }
        if ($this->openssl === null || !openssl_pkey_export($this->openssl, $pem)) {
            throw new LumoAuthConfigError('OpenSSL could not export the key: ' . (string) openssl_error_string());
        }

        return $pem;
    }

    /** The raw JWS signature of $data (`r || s` for ES algorithms). */
    public function sign(string $data): string
    {
        if ($this->alg === 'EdDSA') {
            return sodium_crypto_sign_detached($data, (string) $this->sodiumSecretKey?->reveal());
        }
        $key = $this->openssl ?? throw new LumoAuthConfigError('The key has no OpenSSL handle.');
        $hash = 'sha' . substr($this->alg, 2);
        if (str_starts_with($this->alg, 'PS')) {
            return Pss::sign($key, $this->bits, $hash, $data);
        }
        if (!openssl_sign($data, $signature, $key, self::opensslAlgo($hash))) {
            throw new LumoAuthConfigError('OpenSSL could not sign: ' . (string) openssl_error_string());
        }
        if (str_starts_with($this->alg, 'ES')) {
            return Der::ecdsaDerToRaw($signature, Der::CURVE_SIZES[$this->members['crv']]);
        }

        return $signature;
    }

    public function __debugInfo(): array
    {
        return ['alg' => $this->alg, 'kid' => $this->kid, 'thumbprint' => $this->thumbprint()];
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \LogicException('A SigningKey holds a private key and cannot be serialized.');
    }

    /** @internal */
    public static function opensslAlgo(string $hash): int
    {
        return match ($hash) {
            'sha256' => OPENSSL_ALGO_SHA256,
            'sha384' => OPENSSL_ALGO_SHA384,
            'sha512' => OPENSSL_ALGO_SHA512,
            default => throw new LumoAuthValidationError('Unsupported hash ' . $hash . '.'),
        };
    }

    /**
     * @param array<string, string> $members
     *
     * @throws LumoAuthValidationError
     */
    private static function assertAlgFits(array $members, string $alg, int $bits): void
    {
        $fits = match ($members['kty']) {
            'EC' => (self::CURVE_ALGS[$members['crv']] ?? null) === $alg,
            'RSA' => in_array($alg, ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'], true),
            'OKP' => $alg === 'EdDSA',
            default => false,
        };
        if (!$fits) {
            throw new LumoAuthValidationError(sprintf('"%s" does not fit this %s key.', $alg, $members['kty'] === 'EC' ? $members['crv'] : $members['kty']));
        }
        if ($members['kty'] === 'RSA' && ($bits < Jwk::RSA_MIN_BITS || $bits > Jwk::RSA_MAX_BITS)) {
            throw new LumoAuthValidationError('RSA keys must have 2048 to 8192 bits.');
        }
    }

    private static function fromOpensslKey(\OpenSSLAsymmetricKey $key, ?string $alg, ?string $kid): self
    {
        $details = openssl_pkey_get_details($key);
        if ($details === false) {
            throw new LumoAuthValidationError('Cannot read the private key.');
        }
        $bits = (int) ($details['bits'] ?? 0);
        if (($details['type'] ?? null) === OPENSSL_KEYTYPE_EC && isset($details['ec'])) {
            $crv = self::OPENSSL_CURVES[$details['ec']['curve_name'] ?? ''] ?? null;
            if ($crv === null) {
                throw new LumoAuthValidationError(sprintf('Unsupported EC curve "%s": use P-256, P-384 or P-521.', (string) ($details['ec']['curve_name'] ?? '?')));
            }
            $size = Der::CURVE_SIZES[$crv];
            $members = [
                'kty' => 'EC',
                'crv' => $crv,
                'x' => Base64Url::encode(str_pad((string) $details['ec']['x'], $size, "\x00", STR_PAD_LEFT)),
                'y' => Base64Url::encode(str_pad((string) $details['ec']['y'], $size, "\x00", STR_PAD_LEFT)),
            ];
            $natural = self::CURVE_ALGS[$crv];
        } elseif (($details['type'] ?? null) === OPENSSL_KEYTYPE_RSA && isset($details['rsa'])) {
            $members = [
                'kty' => 'RSA',
                'n' => Base64Url::encode(ltrim((string) $details['rsa']['n'], "\x00")),
                'e' => Base64Url::encode(ltrim((string) $details['rsa']['e'], "\x00")),
            ];
            $natural = 'RS256';
        } else {
            throw new LumoAuthValidationError('Unsupported key type: use an EC (P-256, P-384, P-521), RSA or Ed25519 key.');
        }
        $alg ??= $natural;
        self::assertAlgFits($members, $alg, $bits);

        return new self($alg, $kid, $members, $key, null, $bits);
    }

    private static function requireOpenssl(): void
    {
        if (!function_exists('openssl_sign')) {
            throw new LumoAuthConfigError('EC and RSA keys need ext-openssl.');
        }
    }

    private static function requireSodium(): void
    {
        if (!function_exists('sodium_crypto_sign_detached')) {
            throw new LumoAuthConfigError('Ed25519 keys need ext-sodium.');
        }
    }

    private static function drainOpensslErrors(): void
    {
        while (openssl_error_string() !== false) {
            // drain the OpenSSL error queue
        }
    }
}
