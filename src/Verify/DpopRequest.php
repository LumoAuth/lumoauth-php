<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

use LumoAuth\HidesSecrets;

/**
 * What a resource server saw on the incoming request, for the DPoP check of a bound
 * access token.
 *
 * @param string      $method the request's HTTP method
 * @param string      $url    the URL as the client addressed it (the query is ignored); behind a proxy, rebuild the public URL
 * @param string|null $proof  the `DPoP` header, null when absent
 * @param string      $scheme the scheme of the `Authorization` header: `DPoP` or `Bearer`
 * @param string|null $nonce  the nonce that this resource server expects, if it issues nonces
 *
 * @property-read string|null $proof
 */
final class DpopRequest
{
    use HidesSecrets;

    private const HIDDEN = ['proof'];

    public function __construct(
        public readonly string $method,
        public readonly string $url,
        #[\SensitiveParameter]
        ?string $proof,
        public readonly string $scheme = 'DPoP',
        public readonly ?string $nonce = null,
    ) {
        $this->hide(['proof' => $proof]);
    }
}
