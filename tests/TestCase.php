<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\LumoAuth;
use LumoAuth\Tests\Support\FakeHttpClient;
use Nyholm\Psr7\Factory\Psr17Factory;

abstract class TestCase extends \PHPUnit\Framework\TestCase
{
    protected FakeHttpClient $fake;

    #[\Override]
    protected function setUp(): void
    {
        $this->fake = new FakeHttpClient();
    }

    /** @param (callable(): ?string)|null $tokenProvider */
    protected function client(?string $apiKey = 'lk_test', ?string $orgId = 'acme-corp', ?callable $tokenProvider = null, string $baseUrl = 'https://auth.acme.test', ?string $clientId = null, ?string $clientSecret = null, ?string $customDomain = null, ?callable $traceparentProvider = null, ?callable $sleep = null, ?callable $clock = null): LumoAuth
    {
        $factory = new Psr17Factory();

        return new LumoAuth(apiKey: $apiKey, baseUrl: $baseUrl, orgId: $orgId, tokenProvider: $tokenProvider, httpClient: $this->fake, requestFactory: $factory, streamFactory: $factory, clientId: $clientId, clientSecret: $clientSecret, customDomain: $customDomain, traceparentProvider: $traceparentProvider, sleep: $sleep, clock: $clock);
    }

    /** For a test that needs a real Laravel: skipped on PHP 8.1, which no supported Laravel runs on. */
    protected function needLaravel(): void
    {
        if (class_exists(\Illuminate\Foundation\Application::class) && class_exists(\Illuminate\Routing\Router::class)) {
            return;
        }
        if (PHP_VERSION_ID < 80200) {
            self::markTestSkipped('Laravel cannot be installed on PHP ' . PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . ': the supported versions, Laravel 12 and 13, need PHP 8.2 or later.');
        }
        self::fail('laravel/framework is not installed. Run composer install.');
    }
}
