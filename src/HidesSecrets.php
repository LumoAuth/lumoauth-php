<?php

declare(strict_types=1);

namespace LumoAuth;

/**
 * Read-only members that hold a credential, for an answer object. `$answer->token` reads
 * as before, and var_dump(), print_r(), var_export(), json_encode(), dump() and dd() do not
 * show the value: it lives in a Secret and not in a property.
 *
 * serialize() keeps the values, because a web application keeps such an answer in its
 * session between two requests.
 *
 * The class names the members in the constant HIDDEN and calls hide() in its constructor.
 *
 * @internal
 */
trait HidesSecrets
{
    private readonly Secret $hidden;

    /** @param array<string, mixed> $members */
    private function hide(#[\SensitiveParameter] array $members): void
    {
        $this->hidden = Secret::of($members);
    }

    public function __get(string $name): mixed
    {
        if (!in_array($name, self::HIDDEN, true)) {
            trigger_error(sprintf('Undefined property: %s::$%s', self::class, $name), E_USER_WARNING);

            return null;
        }

        return $this->hidden->reveal()[$name];
    }

    public function __isset(string $name): bool
    {
        return in_array($name, self::HIDDEN, true) && $this->hidden->reveal()[$name] !== null;
    }

    public function __set(string $name, #[\SensitiveParameter] mixed $value): void
    {
        throw new \Error(sprintf('Cannot modify readonly property %s::$%s', self::class, $name));
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        $members = get_object_vars($this);
        unset($members['hidden']);

        return $members + $this->hidden->reveal();
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(#[\SensitiveParameter] array $data): void
    {
        $this->hide(array_intersect_key($data, array_flip(self::HIDDEN)) + array_fill_keys(self::HIDDEN, null));
        foreach (array_diff_key($data, array_flip(self::HIDDEN)) as $name => $value) {
            $this->{$name} = $value;
        }
    }
}
