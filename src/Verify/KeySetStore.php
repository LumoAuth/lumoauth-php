<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

/**
 * Where JwksCache keeps an issuer's key set between PHP processes, so that a PHP-FPM
 * worker does not fetch the discovery document and the keys for every request. Use
 * Psr16KeySetStore (Laravel's cache, any PSR-16 cache) or Psr6KeySetStore (Symfony's
 * `cache.app`, any PSR-6 pool), or implement these two methods over APCu or Redis.
 */
interface KeySetStore
{
    /** @return array<string, mixed>|null what set() stored under $key, or null */
    public function get(string $key): ?array;

    /** @param array<string, mixed> $value */
    public function set(string $key, array $value, int $ttl): void;
}
