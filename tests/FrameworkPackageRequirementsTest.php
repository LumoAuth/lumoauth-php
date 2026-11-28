<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

/**
 * The framework packages must install what the core needs at run time: a PSR-18
 * client and PSR-17 factories. Without them `new LumoAuth()` fails with "No PSR-18
 * clients found" in a new application (php-http/discovery finds nothing to use).
 */
final class FrameworkPackageRequirementsTest extends \PHPUnit\Framework\TestCase
{
    /** Packages that php-http/discovery finds as a PSR-18 client. */
    private const PSR18_CLIENTS = ['symfony/http-client', 'guzzlehttp/guzzle', 'php-http/curl-client', 'php-http/guzzle7-adapter'];

    /** Packages that php-http/discovery finds as PSR-17 factories. */
    private const PSR17_FACTORIES = ['nyholm/psr7', 'guzzlehttp/psr7', 'laminas/laminas-diactoros', 'slim/psr7'];

    /** @return array<string, mixed> */
    private static function manifest(string $package): array
    {
        $file = dirname(__DIR__, 2) . "/$package/composer.json";
        self::assertFileExists($file);

        return json_decode((string) file_get_contents($file), true, 512, JSON_THROW_ON_ERROR);
    }

    public function testTheSymfonyBundleInstallsAClientAndFactories(): void
    {
        $require = array_keys(self::manifest('symfony-bundle')['require']);
        self::assertNotSame([], array_intersect(self::PSR18_CLIENTS, $require), 'lumoauth/symfony-bundle must require a PSR-18 client');
        self::assertNotSame([], array_intersect(self::PSR17_FACTORIES, $require), 'lumoauth/symfony-bundle must require PSR-17 factories');
    }

    public function testTheLaravelPackageReliesOnTheGuzzleOfLaravel(): void
    {
        // Every Laravel application has guzzlehttp/guzzle (a requirement of laravel/framework),
        // which is a PSR-18 client with PSR-17 factories. The package requires only illuminate
        // components, so its README must say so.
        $readme = (string) file_get_contents(dirname(__DIR__, 2) . '/laravel/README.md');
        self::assertStringContainsString('guzzlehttp/guzzle', $readme);
    }
}
