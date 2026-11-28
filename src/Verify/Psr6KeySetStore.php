<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

use Psr\Cache\CacheItemPoolInterface;

/** A KeySetStore over a PSR-6 pool (needs psr/cache; Symfony's `cache.app` is one). */
final class Psr6KeySetStore implements KeySetStore
{
    public function __construct(private readonly CacheItemPoolInterface $pool)
    {
    }

    public function get(string $key): ?array
    {
        try {
            $item = $this->pool->getItem($key);
        } catch (\Throwable) {
            return null;
        }
        $value = $item->isHit() ? $item->get() : null;

        return is_array($value) ? $value : null;
    }

    public function set(string $key, array $value, int $ttl): void
    {
        try {
            $this->pool->save($this->pool->getItem($key)->set($value)->expiresAfter($ttl));
        } catch (\Throwable) {
            // A cache that cannot be written only costs a fetch.
        }
    }
}
