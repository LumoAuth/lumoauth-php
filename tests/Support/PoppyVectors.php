<?php

declare(strict_types=1);

namespace LumoAuth\Tests\Support;

/**
 * sdk-contract/vectors/poppy-verification.json, found the way ContractFiles finds
 * the contract. Each case is decoded twice: as arrays for the expectations, and as
 * the exact JSON text of the members whose `{}` must stay a JSON object.
 */
final class PoppyVectors
{
    public const FILE = 'vectors/poppy-verification.json';

    public static function available(): bool
    {
        $dir = ContractFiles::dir();

        return $dir !== null && is_file($dir . '/' . self::FILE);
    }

    /** @return list<array<string, mixed>> the cases of one group, each with `name` */
    public static function cases(string $group): array
    {
        return array_values(ContractFiles::load(self::FILE)[$group]);
    }

    /** The JSON text of `<group>[<index>].<path…>`, with `{}` and `[]` as the vector has them. */
    public static function json(string $group, int $index, string ...$path): string
    {
        $node = json_decode((string) file_get_contents(ContractFiles::dir() . '/' . self::FILE), false, 512, JSON_THROW_ON_ERROR)->{$group}[$index];
        foreach ($path as $key) {
            $node = $node->{$key};
        }

        return json_encode($node, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }

    /** @return list<string> */
    public static function forwardedHeaders(): array
    {
        return ContractFiles::load(self::FILE)['forwarded_headers'];
    }
}
