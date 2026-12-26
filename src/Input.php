<?php

declare(strict_types=1);

namespace LumoAuth;

use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthValidationError;

/**
 * The checks of values that a caller gives explicitly. No message holds the value.
 *
 * @internal
 */
final class Input
{
    /**
     * A credential goes into a request header, so it is one line of printable ASCII. A
     * key that was read from a file often ends with a line break.
     *
     * @throws LumoAuthConfigError when $value has a control character or a character outside ASCII
     */
    public static function credential(#[\SensitiveParameter] ?string $value, string $name): ?string
    {
        if ($value !== null && preg_match('/[^\x20-\x7e]/', $value) === 1) {
            throw new LumoAuthConfigError(sprintf('%s holds a line break, another control character or a character outside ASCII. Remove it: a value that was read from a file often ends with a line break.', $name));
        }

        return $value;
    }

    /**
     * An option that names a subject or carries a token. Null means "not given" and keeps
     * the default of the call. An empty or blank value is an error: it must not turn into
     * a call for somebody else.
     *
     * @throws LumoAuthValidationError when $value is empty or blank
     */
    public static function given(#[\SensitiveParameter] ?string $value, string $name): ?string
    {
        if ($value !== null && trim($value) === '') {
            throw new LumoAuthValidationError(sprintf('%s is empty. Pass a value, or leave it out.', $name));
        }

        return $value;
    }

    /**
     * A value of a path parameter. A URL parser removes the segments `.` and `..`, so the
     * request would reach another route.
     *
     * @throws LumoAuthValidationError when $value is `.` or `..`
     */
    public static function pathSegment(string|int $value, string $name): string
    {
        if ($value === '.' || $value === '..') {
            throw new LumoAuthValidationError(sprintf('The path parameter "%s" must not be "." or "..".', $name));
        }

        return (string) $value;
    }
}
