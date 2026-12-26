<?php

declare(strict_types=1);

namespace LumoAuth\OAuth;

use LumoAuth\HidesSecrets;

/**
 * The answer of Auth::requestTransactionToken(): a transaction token
 * (draft-ietf-oauth-transaction-tokens).
 *
 * `$token` is a signed JWT with `typ` `txn_token+jwt`. It carries the user, the scope
 * and the purpose of one request to the services behind the entry service. It is not
 * an access token: send it in the `Txn-Token` header, never in `Authorization`. It
 * lasts 300 seconds, so do not store it and do not log it.
 *
 * @property-read string $token
 */
final class TransactionToken
{
    use HidesSecrets;

    private const HIDDEN = ['token'];

    public function __construct(
        #[\SensitiveParameter]
        string $token,
        public readonly ?int $expiresIn = null,
        public readonly string $issuedTokenType = 'urn:ietf:params:oauth:token-type:txn_token',
    ) {
        $this->hide(['token' => $token]);
    }

    /**
     * The token is a credential: var_dump() and debuggers show the other members only.
     *
     * @return array{expiresIn: ?int, issuedTokenType: string}
     */
    public function __debugInfo(): array
    {
        return ['expiresIn' => $this->expiresIn, 'issuedTokenType' => $this->issuedTokenType];
    }
}
