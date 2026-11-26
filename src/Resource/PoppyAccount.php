<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

/**
 * Whose account the access token of a verified request is for
 * ({@see PoppyVerification::$account}).
 */
final class PoppyAccount
{
    /**
     * @param list<string> $scopes
     * @param list<string> $aud
     */
    public function __construct(
        /** The ID of the user in your LumoAuth organization. Use it to find account data. */
        public readonly string $sub,
        /** The scopes of the access token, separated by spaces. */
        public readonly string $scope,
        /** The same scopes as a list. */
        public readonly array $scopes,
        /** The audiences of the access token. */
        public readonly array $aud,
        /** When the access token expires, in seconds since the Unix epoch. Null when LumoAuth sent none. */
        public readonly ?int $exp,
        /** `Bearer` or `DPoP`. */
        public readonly string $tokenType,
    ) {
    }

    /** @param array<array-key, mixed> $account the `account` member of the answer; `sub` is already checked */
    public static function fromArray(array $account): self
    {
        $scope = is_string($account['scope'] ?? null) ? $account['scope'] : '';
        $aud = $account['aud'] ?? [];

        return new self(
            (string) $account['sub'],
            $scope,
            preg_split('/ +/', $scope, -1, PREG_SPLIT_NO_EMPTY) ?: [],
            array_values(array_filter(is_array($aud) ? $aud : [$aud], 'is_string')),
            is_int($account['exp'] ?? null) ? $account['exp'] : null,
            is_string($account['token_type'] ?? null) ? $account['token_type'] : '',
        );
    }
}
