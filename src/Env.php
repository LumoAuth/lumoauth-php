<?php

declare(strict_types=1);

namespace LumoAuth;

/**
 * The one place where the SDK reads an environment value (sdk-contract/env.json).
 *
 * Every value has one name that starts with `LUMOAUTH_`. A name that an earlier release
 * read is listed in LEGACY: it is read only when the standard name is unset or empty,
 * so that an existing deployment keeps working. When both are set, the standard name
 * wins. When their values differ, one warning goes to PHP's error log (once for each
 * process or web request). It gives the two names and never a value. The SDK never
 * writes an environment value.
 *
 *     Env::get('LUMOAUTH_AGENT_CLIENT_ID');   // also reads AGENT_CLIENT_ID
 */
final class Env
{
    /**
     * Standard name => the earlier names, in the order in which they are read: the
     * legacy names of sdk-contract/env.json for the values that this SDK reads. A
     * general name of another product, such as SECRET_KEY, is never in this list.
     *
     * @var array<string, list<string>>
     */
    public const LEGACY = [
        'LUMOAUTH_ORG_ID' => ['LUMO_ORG_ID'],
        'LUMOAUTH_CLIENT_ID' => ['LUMO_CLIENT_ID'],
        'LUMOAUTH_CLIENT_SECRET' => ['LUMO_CLIENT_SECRET'],
        'LUMOAUTH_AGENT_CLIENT_ID' => ['AGENT_CLIENT_ID'],
        'LUMOAUTH_AGENT_CLIENT_SECRET' => ['AGENT_CLIENT_SECRET'],
        'LUMOAUTH_AGENT_PRIVATE_KEY' => ['AGENT_PRIVATE_KEY'],
        'LUMOAUTH_AGENT_KEY_ID' => ['AGENT_KEY_ID'],
    ];

    /** @var array<string, true> the pairs of names that this process has warned about */
    private static array $conflictsLogged = [];

    /**
     * The value of $name, or of its first legacy name that has a value. Null when none
     * is set or all are empty.
     */
    public static function get(string $name): ?string
    {
        $value = self::read($name);
        foreach (self::LEGACY[$name] ?? [] as $legacy) {
            $old = self::read($legacy);
            if ($old === null) {
                continue;
            }
            if ($value === null) {
                return $old;
            }
            if ($old !== $value && !isset(self::$conflictsLogged[$name . ' ' . $legacy])) {
                self::$conflictsLogged[$name . ' ' . $legacy] = true;
                // error_log(), not trigger_error(): a framework may turn a PHP warning into an exception.
                error_log(sprintf('LumoAuth: %1$s and %2$s are both set, with different values. %1$s is used: remove %2$s.', $name, $legacy));
            }
        }

        return $value;
    }

    /**
     * A switch: true only for the values `1`, `true`, `TRUE` and `True`. Every other
     * value, and no value, is false.
     */
    public static function flag(string $name): bool
    {
        return in_array(self::get($name), ['1', 'true', 'TRUE', 'True'], true);
    }

    private static function read(string $name): ?string
    {
        $value = getenv($name);
        if ($value === false || $value === '') {
            $value = $_ENV[$name] ?? $_SERVER[$name] ?? null;
        }

        return is_string($value) && $value !== '' ? $value : null;
    }
}
