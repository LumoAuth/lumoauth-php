<?php

declare(strict_types=1);

namespace LumoAuth;

/**
 * Agent capability matching, exactly as the LumoAuth server does it
 * (sdk-contract/vectors/agent-capabilities.json).
 *
 * An agent capability is one of the agent's OAuth scope values, written
 * `<resource>:<action>` (`invoices:read`). Compare capabilities with these functions,
 * never with `===` or in_array(): the server compares a canonical form (trimmed,
 * ASCII letters lower-cased, `.` turned into `:`, runs of `:` collapsed and trimmed;
 * a `-` is part of a name) and honours two wildcards: `*` covers every action, and a
 * name that ends in `:*` covers every action below that prefix (not the prefix itself).
 *
 *     Capabilities::covers('invoices:*', 'Invoices.Read');   // true
 *     Capabilities::anyCovers($agentCapabilities, 'refunds:issue');
 */
final class Capabilities
{
    public static function normalize(string $capability): string
    {
        $normalized = strtr(trim($capability, " \t\n\r\0\x0B"), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz');
        $normalized = (string) preg_replace('/:{2,}/', ':', str_replace('.', ':', $normalized));

        return trim($normalized, ':');
    }

    public static function covers(string $capability, string $action): bool
    {
        $capability = self::normalize($capability);
        $action = self::normalize($action);
        if ($capability === '' || $action === '') {
            return false;
        }
        if ($capability === '*' || $capability === $action) {
            return true;
        }

        return str_ends_with($capability, ':*') && str_starts_with($action, substr($capability, 0, -1));
    }

    /** @param iterable<mixed> $capabilities non-strings are ignored */
    public static function anyCovers(iterable $capabilities, string $action): bool
    {
        foreach ($capabilities as $capability) {
            if (is_string($capability) && self::covers($capability, $action)) {
                return true;
            }
        }

        return false;
    }
}
