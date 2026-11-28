<?php

declare(strict_types=1);

namespace LumoAuth\OAuth;

use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Jose\Base64Url;
use LumoAuth\Jose\Jws;
use LumoAuth\Jose\SigningKey;

/**
 * Client assertions for `private_key_jwt` (RFC 7523 section 2.2, OpenID Connect Core
 * section 9). An agent or application registered with a public key signs a short JWT
 * for every token request instead of sending a secret:
 *
 *     $signer = ClientAssertionSigner::fromPem(file_get_contents('agent.pem'), kid: 'agent-2026-11');
 *     $assertion = $signer->create('agt_0123456789abcdef', $lumo->issuer());
 *
 * Register `$signer->jwks()` (the public key only) on the agent or the application.
 *
 * What LumoAuth checks, and what create() produces: header `alg` (ES256, ES384, ES512,
 * EdDSA, RS256 to RS512 or PS256 to PS512), `kid` and `typ: client-authentication+jwt`;
 * `iss` = `sub` = the client ID; `aud` = the organization's issuer identifier as the
 * only value (not the token endpoint URL); `iat` now, `exp` at most 10 minutes later
 * (60 seconds by default); a random `jti`, because every assertion is single-use.
 */
final class ClientAssertionSigner
{
    public const CLIENT_ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
    public const TYP = 'client-authentication+jwt';
    /** The longest validity that LumoAuth accepts for an assertion, in seconds. */
    public const MAX_LIFETIME = 600;

    /** @var \Closure(): int */
    private readonly \Closure $clock;

    /** @param (callable(): int)|null $clock seconds since the epoch, for tests */
    public function __construct(public readonly SigningKey $key, public readonly int $lifetime = 60, ?callable $clock = null)
    {
        if ($lifetime < 1 || $lifetime > self::MAX_LIFETIME) {
            throw new LumoAuthValidationError(sprintf('The lifetime of a client assertion is 1 to %d seconds.', self::MAX_LIFETIME));
        }
        $this->clock = $clock === null ? static fn (): int => time() : \Closure::fromCallable($clock);
    }

    /**
     * Load the PEM private key that belongs to the registered public key.
     *
     * @param string|null $kid the `kid` of the registered key; LumoAuth needs it when the client has several keys
     * @param string|null $alg defaults to the key's natural algorithm (ES256/ES384/ES512, EdDSA, RS256)
     */
    public static function fromPem(#[\SensitiveParameter] string $pem, ?string $kid = null, ?string $alg = null, #[\SensitiveParameter] ?string $passphrase = null, int $lifetime = 60): self
    {
        return new self(SigningKey::fromPem($pem, $alg, $kid, $passphrase), $lifetime);
    }

    /** A signer with a new key: ES256 (default), ES384, ES512, EdDSA, RS256 … PS512. */
    public static function generate(string $alg = 'ES256', ?string $kid = null): self
    {
        return new self(SigningKey::generate($alg, $kid));
    }

    /** Sign one assertion for $clientId (the agent or application ID) and $audience (the issuer). */
    public function create(string $clientId, string $audience): string
    {
        if ($clientId === '' || $audience === '') {
            throw new LumoAuthValidationError('A client assertion needs the client ID and the audience (the issuer).');
        }
        $now = ($this->clock)();

        return Jws::sign(['typ' => self::TYP], [
            'iss' => $clientId,
            'sub' => $clientId,
            'aud' => $audience,
            'iat' => $now,
            'exp' => $now + $this->lifetime,
            'jti' => Base64Url::encode(random_bytes(24)),
        ], $this->key);
    }

    /** @return array<string, string> the public JWK with `kid` (when set), `alg` and `use: sig` */
    public function publicJwk(): array
    {
        return $this->key->publicJwk();
    }

    /** @return array{keys: list<array<string, string>>} what to register on the agent or application */
    public function jwks(): array
    {
        return $this->key->jwks();
    }

    /** The private key as unencrypted PKCS#8 PEM, for your secret store. */
    public function toPem(): string
    {
        return $this->key->toPem();
    }
}
