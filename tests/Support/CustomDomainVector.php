<?php

declare(strict_types=1);

namespace LumoAuth\Tests\Support;

/** sdk-contract/vectors/custom-domain.json, for the tests of the framework packages. */
final class CustomDomainVector
{
    public const FILE = 'vectors/custom-domain.json';

    public static function available(): bool
    {
        $dir = ContractFiles::dir();

        return $dir !== null && is_file($dir . '/' . self::FILE);
    }

    /** The custom domain of the vector, as `https://host`. */
    public static function domain(): string
    {
        return ContractFiles::load(self::FILE)['custom_domain']['custom_domain'];
    }

    /** The organization ID of the vector's platform form. */
    public static function orgId(): string
    {
        return ContractFiles::load(self::FILE)['platform']['org_id'];
    }

    /** The URL of a route without path parameters on the custom domain. */
    public static function url(string $route): string
    {
        return array_column(ContractFiles::load(self::FILE)['routes'], 'custom_domain_url', 'route')[$route];
    }
}
