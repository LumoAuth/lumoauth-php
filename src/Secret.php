<?php

declare(strict_types=1);

namespace LumoAuth;

/**
 * Holds a credential for a private property. The object itself does not hold the value, so nothing shows
 * the value: not var_dump(), not print_r(), not var_export(), and not Symfony's dump() and
 * Laravel's dd(), which list private properties even when a class has __debugInfo().
 *
 * @internal
 */
final class Secret
{
    /** @var \WeakMap<self, mixed>|null */
    private static ?\WeakMap $values = null;

    private static ?string $salt = null;

    /** @param string $id is equal for equal values of this process, so that `==` works; the value cannot be read from it */
    private function __construct(private readonly string $id)
    {
    }

    /** @return ($value is null ? null : self) */
    public static function of(#[\SensitiveParameter] mixed $value): ?self
    {
        if ($value === null) {
            return null;
        }
        self::$values ??= new \WeakMap();
        self::$salt ??= random_bytes(32);
        $text = is_string($value) || is_array($value) ? serialize($value) : 'object ' . spl_object_id($value);
        $secret = new self(substr(hash_hmac('sha256', $text, self::$salt), 0, 16));
        self::$values[$secret] = $value;

        return $secret;
    }

    public function reveal(): mixed
    {
        return self::$values[$this];
    }

    private function __clone()
    {
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \LogicException('A credential cannot be serialized.');
    }
}
