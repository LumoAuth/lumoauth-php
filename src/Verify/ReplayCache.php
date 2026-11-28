<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

/**
 * Remembers the `jti` values of DPoP proofs so that a proof is used once. The default
 * InMemoryReplayCache lives in one PHP process: with several workers (PHP-FPM, several
 * hosts) plug in a shared store such as Redis, with an atomic "set if absent".
 */
interface ReplayCache
{
    /** True when $key was seen already; otherwise remember it for $ttl seconds and return false. */
    public function checkAndAdd(string $key, float $ttl): bool;
}
