<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

use LumoAuth\Error\LumoAuthTokenError;
use Psr\Cache\CacheItemPoolInterface;

/**
 * A ReplayCache in a PSR-6 pool (Symfony's `cache.app`), so that every PHP process of
 * the application refuses a DPoP proof that another process has seen. An entry lives
 * as long as a proof is accepted, so the number of entries stays bounded.
 *
 * PSR-6 has no "set if absent". Two requests with the same proof that arrive within
 * the same instant can both pass. Use a store with an atomic operation where that matters.
 *
 * A pool that cannot be read or written refuses the request (503): an unknown proof is
 * never accepted as new.
 */
final class Psr6ReplayCache implements ReplayCache
{
    public function __construct(private readonly CacheItemPoolInterface $pool, private readonly string $prefix = 'lumoauth.dpop.')
    {
    }

    public function checkAndAdd(string $key, float $ttl): bool
    {
        try {
            $item = $this->pool->getItem($this->prefix . hash('sha256', $key));
            if ($item->isHit()) {
                return true;
            }
            $saved = $this->pool->save($item->set(1)->expiresAfter(max(1, (int) ceil($ttl))));
        } catch (\Throwable $e) {
            throw new LumoAuthTokenError('The store of used DPoP proofs cannot be read.', 'DPOP_REPLAY_CACHE_UNAVAILABLE', 'DPoP', 'invalid_token', $e);
        }
        if (!$saved) {
            throw new LumoAuthTokenError('The store of used DPoP proofs cannot be written.', 'DPOP_REPLAY_CACHE_UNAVAILABLE', 'DPoP');
        }

        return false;
    }
}
