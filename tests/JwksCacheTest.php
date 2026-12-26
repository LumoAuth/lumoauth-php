<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Error\LumoAuthNetworkError;
use LumoAuth\Error\LumoAuthTokenError;
use LumoAuth\Tests\Support\ArrayCachePool;
use LumoAuth\Verify\JwksCache;
use LumoAuth\Verify\Psr6KeySetStore;

/** How long signing keys are used, and how often they are fetched. */
final class JwksCacheTest extends TestCase
{
    private const ISSUER = 'https://app.lumoauth.dev/orgs/acme/api/v1';
    private const T0 = 1_800_000_000.0;

    /** @var list<string> */
    private array $kids = ['k1'];
    private bool $down = false;
    private int $fetches = 0;

    private function cache(?Psr6KeySetStore $store = null, int $ttl = JwksCache::DEFAULT_TTL): JwksCache
    {
        return new JwksCache(self::ISSUER, function (string $url): array {
            if (str_ends_with($url, 'openid-configuration')) {
                return ['issuer' => self::ISSUER, 'jwks_uri' => self::ISSUER . '/jwks'];
            }
            $this->fetches++;
            if ($this->down) {
                throw new LumoAuthNetworkError('no connection');
            }

            return ['keys' => array_map(static fn (string $kid): array => ['kid' => $kid, 'kty' => 'EC'], $this->kids)];
        }, ttl: $ttl, store: $store);
    }

    private static function codeOf(JwksCache $cache, string $kid, float $now): string
    {
        try {
            $cache->keyFor($kid, $now);

            return 'found';
        } catch (LumoAuthTokenError $e) {
            return $e->errorCode;
        }
    }

    public function testTheKeysAreFetchedAgainAfterTenMinutes(): void
    {
        foreach ([JwksCache::DEFAULT_TTL, 86_400] as $ttl) {
            $this->fetches = 0;
            $cache = $this->cache(ttl: $ttl);
            $cache->keyFor('k1', self::T0);
            $cache->keyFor('k1', self::T0 + 600);
            self::assertSame(1, $this->fetches);
            $cache->keyFor('k1', self::T0 + 601);
            self::assertSame(2, $this->fetches, "ttl $ttl");
        }
    }

    public function testARemovedKeyStopsWorkingAfterTenMinutes(): void
    {
        $cache = $this->cache();
        self::assertSame('found', self::codeOf($cache, 'k1', self::T0));
        $this->kids = ['k2'];
        self::assertSame('TOKEN_UNKNOWN_KEY', self::codeOf($cache, 'k1', self::T0 + 601));
        self::assertSame('found', self::codeOf($cache, 'k2', self::T0 + 602));
    }

    public function testOldKeysStayUsableForOneHourWhenTheyCannotBeFetched(): void
    {
        $cache = $this->cache();
        $cache->keyFor('k1', self::T0);
        $this->down = true;
        self::assertSame('found', self::codeOf($cache, 'k1', self::T0 + 700));
        self::assertSame(2, $this->fetches);
        // A failed fetch is remembered for 30 seconds.
        self::assertSame('found', self::codeOf($cache, 'k1', self::T0 + 729));
        self::assertSame(2, $this->fetches);
        self::assertSame('found', self::codeOf($cache, 'k1', self::T0 + 731));
        self::assertSame(3, $this->fetches);
        self::assertSame('found', self::codeOf($cache, 'k1', self::T0 + 3600));
        self::assertSame('TOKEN_KEYS_UNAVAILABLE', self::codeOf($cache, 'k1', self::T0 + 3601));
        $this->down = false;
        self::assertSame('found', self::codeOf($cache, 'k1', self::T0 + 3640));
    }

    public function testWithoutKeysAFailedFetchIsRememberedFor30Seconds(): void
    {
        $this->down = true;
        $cache = $this->cache();
        foreach ([0, 1, 29] as $seconds) {
            self::assertSame('TOKEN_KEYS_UNAVAILABLE', self::codeOf($cache, 'k1', self::T0 + $seconds));
        }
        self::assertSame(1, $this->fetches);
        $this->down = false;
        self::assertSame('found', self::codeOf($cache, 'k1', self::T0 + 30));
    }

    public function testAnUnknownKidFetchesAtMostEvery30Seconds(): void
    {
        $cache = $this->cache();
        $cache->keyFor('k1', self::T0);
        for ($i = 0; $i < 30; $i++) {
            self::assertSame('TOKEN_UNKNOWN_KEY', self::codeOf($cache, 'x' . $i, self::T0 + $i));
        }
        self::assertSame(1, $this->fetches);
        $this->kids[] = 'k2';
        self::assertSame('found', self::codeOf($cache, 'k2', self::T0 + 30));
        self::assertSame(2, $this->fetches);

        // When the current key set cannot be read, an unknown kid is no verdict, and a known one still works.
        $this->down = true;
        self::assertSame('TOKEN_KEYS_UNAVAILABLE', self::codeOf($cache, 'k3', self::T0 + 61));
        self::assertSame('TOKEN_KEYS_UNAVAILABLE', self::codeOf($cache, 'k3', self::T0 + 62));
        self::assertSame(3, $this->fetches);
        self::assertSame('found', self::codeOf($cache, 'k1', self::T0 + 62));
    }

    public function testProcessesShareTheKeysAndTheFailedFetch(): void
    {
        $store = new Psr6KeySetStore(new ArrayCachePool());
        $this->cache($store)->keyFor('k1', self::T0);
        self::assertSame('found', self::codeOf($this->cache($store), 'k1', self::T0 + 60));
        self::assertSame(1, $this->fetches);

        // Every PHP-FPM request builds its cache anew: only the first one tries.
        $this->down = true;
        for ($i = 0; $i < 5; $i++) {
            self::assertSame('found', self::codeOf($this->cache($store), 'k1', self::T0 + 700 + $i));
        }
        self::assertSame(2, $this->fetches);
        self::assertSame('TOKEN_KEYS_UNAVAILABLE', self::codeOf($this->cache($store), 'k1', self::T0 + 3700));
    }
}
