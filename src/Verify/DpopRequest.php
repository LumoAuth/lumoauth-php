<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

/**
 * What a resource server saw on the incoming request, for the DPoP check of a bound
 * access token.
 *
 * @param string      $method the request's HTTP method
 * @param string      $url    the URL as the client addressed it (the query is ignored); behind a proxy, rebuild the public URL
 * @param string|null $proof  the `DPoP` header, null when absent
 * @param string      $scheme the scheme of the `Authorization` header: `DPoP` or `Bearer`
 * @param string|null $nonce  the nonce that this resource server expects, if it issues nonces
 */
final class DpopRequest
{
    public function __construct(
        public readonly string $method,
        public readonly string $url,
        public readonly ?string $proof,
        public readonly string $scheme = 'DPoP',
        public readonly ?string $nonce = null,
    ) {
    }
}
