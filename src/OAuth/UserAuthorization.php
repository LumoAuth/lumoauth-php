<?php

declare(strict_types=1);

namespace LumoAuth\OAuth;

use LumoAuth\HidesSecrets;

/**
 * The answer to one poll of a user authorization that an agent started
 * (LumoAuthAgent::pollUserAuthorization()), and the result of
 * LumoAuthAgent::requireUserAuthorization().
 *
 * While nobody has answered, `$pending` is true and there is no token. `$slowDown`
 * is true when LumoAuth asked for a longer interval, and `$description` says whether
 * the request waits for the user or for a reviewer. After the approval `$pending` is
 * false and `$accessToken` holds the token for the approved action. It is valid for
 * minutes and there is no refresh token, so do not store it and do not log it.
 *
 * @property-read string|null $accessToken
 * @property-read array<string, mixed> $raw
 */
final class UserAuthorization
{
    use HidesSecrets;

    private const HIDDEN = ['accessToken', 'raw'];

    /**
     * @param list<array<string, mixed>> $authorizationDetails the approved details (RFC 9396)
     * @param array<string, mixed> $raw the token response; empty while pending
     */
    public function __construct(
        public readonly bool $pending,
        public readonly bool $slowDown = false,
        public readonly ?string $description = null,
        #[\SensitiveParameter]
        ?string $accessToken = null,
        public readonly ?string $tokenType = null,
        public readonly ?int $expiresIn = null,
        public readonly array $authorizationDetails = [],
        public readonly ?string $jitRequestId = null,
        public readonly ?string $taskId = null,
        #[\SensitiveParameter]
        array $raw = [],
    ) {
        $this->hide(['accessToken' => $accessToken, 'raw' => $raw]);
    }

    /** True only when the request was approved and a token was issued. */
    public function isApproved(): bool
    {
        return !$this->pending && $this->accessToken !== null && $this->accessToken !== '';
    }

    /**
     * The token is a credential: var_dump() and debuggers show the other members only.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'pending' => $this->pending,
            'slowDown' => $this->slowDown,
            'description' => $this->description,
            'tokenType' => $this->tokenType,
            'expiresIn' => $this->expiresIn,
            'authorizationDetails' => $this->authorizationDetails,
            'jitRequestId' => $this->jitRequestId,
            'taskId' => $this->taskId,
        ];
    }
}
