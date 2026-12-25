<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

use LumoAuth\Error\LumoAuthTokenError;
use Psr\SimpleCache\CacheInterface;

/**
 * A ReplayCache in a PSR-16 cache, so that every PHP process of the application
 * refuses a DPoP proof that another process has seen. An entry lives as long as a
 * proof is accepted, so the number of entries stays bounded.
 *
 * $add is an atomic "set if absent" of the store (Laravel's `Cache::add`), with the
 * signature `(string $key, int $ttl): bool`: true when the key was absent. Without it
 * the cache is read and then written, and two requests with the same proof that
 * arrive within the same instant can both pass.
 *
 * A cache that cannot be read or written refuses the request (503): an unknown proof
 * is never accepted as new.
 */
final class Psr16ReplayCache implements ReplayCache
{
    /** @var (\Closure(string, int): bool)|null */
    private readonly ?\Closure $add;

    /** @param (callable(string, int): bool)|null $add */
    public function __construct(private readonly CacheInterface $cache, ?callable $add = null, private readonly string $prefix = 'lumoauth.dpop.')
    {
        $this->add = $add === null ? null : \Closure::fromCallable($add);
    }

    public function checkAndAdd(string $key, float $ttl): bool
    {
        $name = $this->prefix . hash('sha256', $key);
        $seconds = max(1, (int) ceil($ttl));
        try {
            if ($this->add !== null) {
                return ($this->add)($name, $seconds) !== true;
            }
            if ($this->cache->get($name) !== null) {
                return true;
            }
            $saved = $this->cache->set($name, 1, $seconds);
        } catch (\Throwable $e) {
            throw new LumoAuthTokenError('The store of used DPoP proofs cannot be read.', 'DPOP_REPLAY_CACHE_UNAVAILABLE', 'DPoP', 'invalid_token', $e);
        }
        if (!$saved) {
            throw new LumoAuthTokenError('The store of used DPoP proofs cannot be written.', 'DPOP_REPLAY_CACHE_UNAVAILABLE', 'DPoP');
        }

        return false;
    }
}
