<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

use Psr\SimpleCache\CacheInterface;

/** A KeySetStore over a PSR-16 cache (needs psr/simple-cache, which Laravel has). */
final class Psr16KeySetStore implements KeySetStore
{
    public function __construct(private readonly CacheInterface $cache)
    {
    }

    public function get(string $key): ?array
    {
        try {
            $value = $this->cache->get($key);
        } catch (\Throwable) {
            return null;
        }

        return is_array($value) ? $value : null;
    }

    public function set(string $key, array $value, int $ttl): void
    {
        try {
            $this->cache->set($key, $value, $ttl);
        } catch (\Throwable) {
            // A cache that cannot be written only costs a fetch.
        }
    }
}
