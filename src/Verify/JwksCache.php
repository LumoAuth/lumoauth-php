<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthError;
use LumoAuth\Error\LumoAuthNetworkError;
use LumoAuth\Error\LumoAuthTokenError;

/**
 * The signing keys of one issuer: found through its discovery document
 * (`{metadata base}/.well-known/openid-configuration` → `jwks_uri`), kept for an hour,
 * and fetched again once for an unknown `kid` (at most every 30 seconds). On the
 * platform host the metadata base is the issuer; on a custom domain it is
 * `https://<domain>/api/v1`.
 *
 * The keys live as long as the object, and in a KeySetStore when one is given: under
 * PHP-FPM, where every request builds its verifier anew, pass a store (Psr16KeySetStore,
 * Psr6KeySetStore) so that the keys are not fetched for every request.
 */
final class JwksCache
{
    public const DEFAULT_TTL = 3600;
    private const MIN_REFETCH_INTERVAL = 30;

    /** @var array<string, array<string, mixed>> */
    private array $keys = [];
    private float $fetchedAt = 0.0;
    private readonly bool $static;
    /** @var \Closure(string): mixed */
    private readonly \Closure $fetch;
    private ?string $jwksUri;
    /** Where the discovery document and the default key set are read. */
    public readonly string $metadataBase;

    /**
     * @param callable(string): mixed $fetch GET a URL and return the decoded JSON
     * @param array<string, mixed>|null $jwks a key set to use instead of fetching (tests, pinning)
     */
    public function __construct(
        public readonly string $issuer,
        callable $fetch,
        ?string $metadataBase = null,
        ?array $jwks = null,
        ?string $jwksUri = null,
        private readonly int $ttl = self::DEFAULT_TTL,
        private readonly ?KeySetStore $store = null,
    ) {
        $this->fetch = \Closure::fromCallable($fetch);
        $this->metadataBase = rtrim($metadataBase ?? $issuer, '/');
        $this->jwksUri = $jwksUri;
        $this->static = $jwks !== null;
        if ($jwks !== null) {
            $this->load($jwks);
        }
    }

    /**
     * The key with $kid (or the only key when $kid is null and the set has one).
     *
     * @return array<string, mixed>
     *
     * @throws LumoAuthTokenError TOKEN_UNKNOWN_KEY or TOKEN_KEYS_UNAVAILABLE
     */
    public function keyFor(?string $kid, ?float $now = null): array
    {
        $now ??= microtime(true);
        if (!$this->static && ($this->keys === [] || $now - $this->fetchedAt > $this->ttl)) {
            $this->loadStored($now) || $this->refresh($now);
        }
        $key = $this->lookup($kid);
        if ($key === null && !$this->static && $now - $this->fetchedAt >= self::MIN_REFETCH_INTERVAL) {
            $this->refresh($now);
            $key = $this->lookup($kid);
        }
        if ($key === null) {
            throw new LumoAuthTokenError(sprintf('No signing key with kid "%s" in the key set of the issuer.', (string) $kid), 'TOKEN_UNKNOWN_KEY');
        }

        return $key;
    }

    /** @return array<string, mixed>|null */
    private function lookup(?string $kid): ?array
    {
        if ($kid !== null) {
            return $this->keys[$kid] ?? null;
        }

        return count($this->keys) === 1 ? reset($this->keys) : null;
    }

    /** @param mixed $jwks */
    private function load(mixed $jwks): void
    {
        if (!is_array($jwks) || !is_array($jwks['keys'] ?? null)) {
            throw new LumoAuthConfigError('The key set has no "keys" list.');
        }
        $loaded = [];
        foreach (array_values($jwks['keys']) as $index => $key) {
            if (!is_array($key) || !in_array($key['use'] ?? 'sig', ['sig'], true)) {
                continue;
            }
            $loaded[is_string($key['kid'] ?? null) ? $key['kid'] : '#' . $index] = $key;
        }
        $this->keys = $loaded;
    }

    private function refresh(float $now): bool
    {
        $this->fetchedAt = $now;
        try {
            $this->jwksUri ??= $this->discover();
            $document = ($this->fetch)($this->jwksUri);
            $this->load($document);
        } catch (LumoAuthApiError|LumoAuthNetworkError|LumoAuthConfigError $e) {
            throw new LumoAuthTokenError('Cannot read the signing keys of the issuer: ' . $e->getMessage(), 'TOKEN_KEYS_UNAVAILABLE', previous: $e);
        }
        $this->store?->set($this->storeKey(), ['jwks' => $document, 'jwks_uri' => $this->jwksUri, 'fetched_at' => $now], $this->ttl);

        return true;
    }

    /** The key set that another process stored, while it is fresh. */
    private function loadStored(float $now): bool
    {
        $stored = $this->store?->get($this->storeKey());
        if (!is_array($stored) || !is_numeric($stored['fetched_at'] ?? null) || $now - (float) $stored['fetched_at'] > $this->ttl) {
            return false;
        }
        try {
            $this->load($stored['jwks'] ?? null);
        } catch (LumoAuthConfigError) {
            return false;
        }
        $this->fetchedAt = (float) $stored['fetched_at'];
        $this->jwksUri ??= is_string($stored['jwks_uri'] ?? null) ? $stored['jwks_uri'] : null;

        return true;
    }

    private function storeKey(): string
    {
        // PSR-6 and PSR-16 keys allow A-Z a-z 0-9 _ . only.
        return 'lumoauth.jwks.' . hash('sha256', $this->issuer . '|' . $this->metadataBase);
    }

    private function discover(): string
    {
        $fallback = $this->metadataBase . '/.well-known/jwks.json';
        try {
            $document = ($this->fetch)($this->metadataBase . '/.well-known/openid-configuration');
        } catch (LumoAuthError) {
            return $fallback;
        }
        if (!is_array($document)) {
            return $fallback;
        }
        if (is_string($document['issuer'] ?? null) && rtrim($document['issuer'], '/') !== rtrim($this->issuer, '/')) {
            throw new LumoAuthConfigError(sprintf('The discovery document names the issuer "%s", not "%s".', $document['issuer'], $this->issuer));
        }

        return is_string($document['jwks_uri'] ?? null) && $document['jwks_uri'] !== '' ? $document['jwks_uri'] : $fallback;
    }
}
