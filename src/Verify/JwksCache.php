<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthError;
use LumoAuth\Error\LumoAuthTokenError;

/**
 * The signing keys of one issuer: found through its discovery document
 * (`{metadata base}/.well-known/openid-configuration` → `jwks_uri`), kept for ten
 * minutes, and fetched again once for an unknown `kid` (at most every 30 seconds). On
 * the platform host the metadata base is the issuer; on a custom domain it is
 * `https://<domain>/api/v1`.
 *
 * When the keys cannot be fetched again, the old ones stay usable until one hour after
 * the last fetch that worked. After that every lookup throws TOKEN_KEYS_UNAVAILABLE.
 * After a failed fetch the next one waits for 30 seconds.
 *
 * The keys live as long as the object, and in a KeySetStore when one is given: under
 * PHP-FPM, where every request builds its verifier anew, pass a store (Psr16KeySetStore,
 * Psr6KeySetStore) so that the keys are not fetched for every request.
 */
final class JwksCache
{
    /** Seconds that a key set is used without a new fetch, at most. */
    public const DEFAULT_TTL = 600;
    /** Seconds after the last fetch that worked until the keys are not used any more. */
    public const MAX_AGE = 3600;
    /** Seconds between two fetches for an unknown `kid`, and after a fetch that failed. */
    private const MIN_REFETCH_INTERVAL = 30;

    /** @var array<string, array<string, mixed>> */
    private array $keys = [];
    /** When the keys were fetched, or null without keys. */
    private ?float $fetchedAt = null;
    /** When the last fetch failed, or null when it worked. */
    private ?float $failedAt = null;
    private ?\Throwable $failure = null;
    private readonly int $ttl;
    private readonly bool $static;
    /** @var \Closure(string): mixed */
    private readonly \Closure $fetch;
    private ?string $jwksUri;
    /** Where the discovery document and the default key set are read. */
    public readonly string $metadataBase;

    /**
     * @param callable(string): mixed $fetch GET a URL and return the decoded JSON
     * @param array<string, mixed>|null $jwks a key set to use instead of fetching (tests, pinning)
     * @param int $ttl seconds until the keys are fetched again: 600 by default and at most
     */
    public function __construct(
        public readonly string $issuer,
        callable $fetch,
        ?string $metadataBase = null,
        ?array $jwks = null,
        ?string $jwksUri = null,
        int $ttl = self::DEFAULT_TTL,
        private readonly ?KeySetStore $store = null,
    ) {
        $this->fetch = \Closure::fromCallable($fetch);
        $this->metadataBase = rtrim($metadataBase ?? $issuer, '/');
        $this->jwksUri = $jwksUri;
        $this->ttl = min($ttl, self::DEFAULT_TTL);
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
        if (!$this->static && !$this->isFresh($now)) {
            $this->loadStored($now);
            if (!$this->isFresh($now)) {
                $this->refresh($now);
            }
            if ($this->fetchedAt === null || $now - $this->fetchedAt > self::MAX_AGE) {
                throw $this->unavailable();
            }
        }
        $key = $this->lookup($kid);
        if ($key === null && !$this->static) {
            $this->loadStored($now);
            $key = $this->lookup($kid);
        }
        if ($key === null && !$this->static) {
            if ($now - (float) $this->fetchedAt >= self::MIN_REFETCH_INTERVAL) {
                $this->refresh($now);
                $key = $this->lookup($kid);
            }
            if ($key === null && $this->failedAt !== null) {
                // The key may be new: without the current key set nobody can tell.
                throw $this->unavailable();
            }
        }
        if ($key === null) {
            throw new LumoAuthTokenError(sprintf('No signing key with kid "%s" in the key set of the issuer.', (string) $kid), 'TOKEN_UNKNOWN_KEY');
        }

        return $key;
    }

    private function isFresh(float $now): bool
    {
        return $this->fetchedAt !== null && $now - $this->fetchedAt <= $this->ttl;
    }

    private function unavailable(): LumoAuthTokenError
    {
        return new LumoAuthTokenError('Cannot read the signing keys of the issuer: ' . ($this->failure?->getMessage() ?? 'the last attempt failed.'), 'TOKEN_KEYS_UNAVAILABLE', previous: $this->failure);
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

    /**
     * Fetch the keys. A failure leaves the old keys as they are and is remembered, in the
     * store too: a process that starts now does not try again at once.
     */
    private function refresh(float $now): void
    {
        if ($this->failedAt !== null && $now - $this->failedAt < self::MIN_REFETCH_INTERVAL) {
            return;
        }
        try {
            $jwksUri = $this->jwksUri ?? $this->discover();
            $document = ($this->fetch)($jwksUri);
            $this->load($document);
        } catch (\Exception $e) {
            $this->failedAt = $now;
            $this->failure = $e;
            $this->store?->set($this->storeKey() . '.failed', ['failed_at' => $now], self::MIN_REFETCH_INTERVAL);

            return;
        }
        $this->jwksUri = $jwksUri;
        $this->fetchedAt = $now;
        $this->failedAt = $this->failure = null;
        $this->store?->set($this->storeKey(), ['jwks' => $document, 'jwks_uri' => $jwksUri, 'fetched_at' => $now], self::MAX_AGE);
    }

    /** Take over the key set, or the failed attempt, of another process when it is newer. */
    private function loadStored(float $now): void
    {
        $failed = $this->store?->get($this->storeKey() . '.failed')['failed_at'] ?? null;
        if (is_numeric($failed) && $failed <= $now) {
            $this->failedAt = max((float) $failed, $this->failedAt ?? 0.0);
        }
        $stored = $this->store?->get($this->storeKey());
        $fetchedAt = is_numeric($stored['fetched_at'] ?? null) ? (float) $stored['fetched_at'] : null;
        if ($fetchedAt === null || $fetchedAt > $now || $now - $fetchedAt > self::MAX_AGE || $fetchedAt <= ($this->fetchedAt ?? 0.0)) {
            return;
        }
        try {
            $this->load($stored['jwks'] ?? null);
        } catch (LumoAuthConfigError) {
            return;
        }
        $this->fetchedAt = $fetchedAt;
        $this->jwksUri ??= is_string($stored['jwks_uri'] ?? null) ? $stored['jwks_uri'] : null;
        if ($this->failedAt !== null && $this->failedAt < $fetchedAt) {
            $this->failedAt = null;
        }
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
