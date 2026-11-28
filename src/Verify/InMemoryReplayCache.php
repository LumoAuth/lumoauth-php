<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

/** A ReplayCache for one process, with lazy expiry. */
final class InMemoryReplayCache implements ReplayCache
{
    /** @var array<string, float> key => expiry */
    private array $entries = [];
    /** @var \Closure(): float */
    private readonly \Closure $clock;

    /** @param (callable(): float)|null $clock */
    public function __construct(private readonly int $maxEntries = 100_000, ?callable $clock = null)
    {
        $this->clock = $clock === null ? static fn (): float => microtime(true) : \Closure::fromCallable($clock);
    }

    public function checkAndAdd(string $key, float $ttl): bool
    {
        $now = ($this->clock)();
        if (isset($this->entries[$key]) && $this->entries[$key] > $now) {
            return true;
        }
        if (count($this->entries) >= $this->maxEntries) {
            $this->entries = array_filter($this->entries, static fn (float $expiry): bool => $expiry > $now);
            if (count($this->entries) >= $this->maxEntries) {
                asort($this->entries);
                $this->entries = array_slice($this->entries, intdiv($this->maxEntries, 2), null, true);
            }
        }
        $this->entries[$key] = $now + $ttl;

        return false;
    }
}
