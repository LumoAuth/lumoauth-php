<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\Error\LumoAuthError;

/**
 * Outcome of Poppy::verifyRequest().
 *
 * When $active is true, the request is verified: $clientId, $userId and $session are
 * set, and $account is set when the request carried a valid access token.
 *
 * When $active is false, LumoAuth refused the request: $error and $response are set.
 * Relay $response to the personal agent unchanged.
 */
final class PoppyVerification
{
    /**
     * @param array<string, string> $extensions the extensions that the request declares, as name and version
     */
    public function __construct(
        public readonly bool $active,
        /** The personal agent: the `client_id` that LumoAuth checked. */
        public readonly ?string $clientId = null,
        /** The name that the personal agent claims for itself. */
        public readonly ?string $clientName = null,
        /** The agent's stable name for its user at your company. It is not an account. */
        public readonly ?string $userId = null,
        /** Set when the personal agent runs several agents for one user. */
        public readonly ?string $agentId = null,
        public readonly ?PoppySession $session = null,
        /** True when the request carried a valid access token. */
        public readonly bool $signedIn = false,
        /** Whose account the access token is for. Null for a signed-out request. */
        public readonly ?PoppyAccount $account = null,
        /** The `Poppy-Version` of the request. */
        public readonly ?string $version = null,
        public readonly array $extensions = [],
        /** The protocol's error for a refused request, such as `invalid_session`. */
        public readonly ?string $error = null,
        public readonly ?string $errorDescription = null,
        /** The scopes that the operation needs, for `account_required` and `insufficient_scope`. */
        public readonly ?string $scope = null,
        /** The response that the personal agent must get for a refused request. */
        public readonly ?PoppyResponse $response = null,
    ) {
    }

    /**
     * Build the result from LumoAuth's 200 answer. The method fails closed: an
     * answer that is neither a verified result nor a well-formed refusal throws,
     * and it is never returned as verified.
     *
     * @throws LumoAuthError
     */
    public static function fromArray(mixed $answer): self
    {
        if (!is_array($answer) || !is_bool($answer['active'] ?? null)) {
            throw self::malformed('"active" is not a boolean');
        }

        return $answer['active'] ? self::verified($answer) : self::refused($answer);
    }

    /** @internal */
    public static function malformed(string $what): LumoAuthError
    {
        return new LumoAuthError('LumoAuth sent a verification answer that the SDK does not understand: ' . $what . '.');
    }

    /** @param array<array-key, mixed> $answer */
    private static function verified(array $answer): self
    {
        $session = $answer['session'] ?? null;
        if (!is_array($session) || !is_int($session['id'] ?? null) || !self::filled($session['sid'] ?? null)) {
            throw self::malformed('a verified answer has no "session"');
        }
        if (!self::filled($answer['client_id'] ?? null) || !self::filled($answer['user_id'] ?? null)) {
            throw self::malformed('a verified answer has no "client_id" or no "user_id"');
        }
        $account = $answer['account'] ?? null;
        if ($account !== null) {
            if (!is_array($account) || !self::filled($account['sub'] ?? null)) {
                throw self::malformed('"account" has no "sub"');
            }
            $account = PoppyAccount::fromArray($account);
        }
        $signedIn = $answer['signed_in'] ?? ($account !== null);
        if ($signedIn !== ($account !== null)) {
            throw self::malformed('"signed_in" and "account" disagree');
        }
        $extensions = [];
        foreach (is_array($answer['extensions'] ?? null) ? $answer['extensions'] : [] as $name => $version) {
            if (is_string($version)) {
                $extensions[(string) $name] = $version;
            }
        }

        return new self(
            active: true,
            clientId: $answer['client_id'],
            clientName: is_string($answer['client_name'] ?? null) ? $answer['client_name'] : '',
            userId: $answer['user_id'],
            agentId: self::filled($answer['agent_id'] ?? null) ? $answer['agent_id'] : null,
            session: new PoppySession(
                $session['id'],
                $session['sid'],
                ($session['new'] ?? false) === true,
                is_string($session['started_at'] ?? null) ? $session['started_at'] : '',
            ),
            signedIn: $signedIn,
            account: $account,
            version: is_string($answer['version'] ?? null) ? $answer['version'] : '',
            extensions: $extensions,
        );
    }

    /** @param array<array-key, mixed> $answer */
    private static function refused(array $answer): self
    {
        if (!self::filled($answer['error'] ?? null)) {
            throw self::malformed('a refusal has no "error"');
        }
        if (!is_array($answer['response'] ?? null)) {
            throw self::malformed('a refusal has no "response" to relay');
        }

        return new self(
            active: false,
            error: $answer['error'],
            errorDescription: is_string($answer['error_description'] ?? null) ? $answer['error_description'] : null,
            scope: self::filled($answer['scope'] ?? null) ? $answer['scope'] : null,
            response: PoppyResponse::fromArray($answer['response']),
        );
    }

    private static function filled(mixed $value): bool
    {
        return is_string($value) && $value !== '';
    }
}
