<?php

declare(strict_types=1);

namespace LumoAuth\Tests\Support;

use Psr\Cache\CacheItemInterface;
use Psr\Cache\CacheItemPoolInterface;

/** A PSR-6 pool whose store is down: every read and write throws. */
final class BrokenCachePool implements CacheItemPoolInterface
{
    public function getItem(string $key): CacheItemInterface
    {
        throw new \RuntimeException('the cache store is down');
    }

    public function getItems(array $keys = []): iterable
    {
        throw new \RuntimeException('the cache store is down');
    }

    public function hasItem(string $key): bool
    {
        throw new \RuntimeException('the cache store is down');
    }

    public function clear(): bool
    {
        return false;
    }

    public function deleteItem(string $key): bool
    {
        return false;
    }

    public function deleteItems(array $keys): bool
    {
        return false;
    }

    public function save(CacheItemInterface $item): bool
    {
        return false;
    }

    public function saveDeferred(CacheItemInterface $item): bool
    {
        return false;
    }

    public function commit(): bool
    {
        return false;
    }
}
