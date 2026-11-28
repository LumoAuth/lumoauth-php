<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthValidationError;
use Psr\Http\Message\RequestInterface;

/**
 * Verifies the requests that personal agents send to one public origin. The
 * Symfony bundle and the Laravel package are built on this class, and it has no
 * framework code of its own: use it in any other framework.
 *
 *     $guard = $lumo->poppy->guard('https://shop.example.com');
 *     $who = $guard->verify($_SERVER['REQUEST_METHOD'], $_SERVER['REQUEST_URI'], getallheaders(), 'orders:read');
 *     if (!$who->active) {
 *         $who->response->send();   // the response that the personal agent must get
 *         exit;
 *     }
 *
 * The guard builds the URL from the configured public origin and the raw path of
 * the request. It never uses the `Host` or `X-Forwarded-*` headers, and it never
 * reads the request body.
 *
 * verify() throws when LumoAuth cannot be reached, when the protocol is switched off
 * for the organization (404), or when it rejects your own application (401, 403, 429).
 * Never relay that error. Answer the personal agent with UNAVAILABLE_STATUS and
 * UNAVAILABLE_BODY (503 `temporarily_unavailable`, `Cache-Control: no-store`), as the
 * Symfony and Laravel helpers do, and log the cause.
 */
final class PoppyGuard
{
    /** The request attribute under which the framework helpers store the PoppyVerification. */
    public const REQUEST_ATTRIBUTE = 'lumoauth.poppy';

    /** The status for a request that could not be verified at all (the same in every SDK). */
    public const UNAVAILABLE_STATUS = 503;

    /** The body for a request that could not be verified at all. Nothing of the cause is in it. */
    public const UNAVAILABLE_BODY = [
        'error' => 'temporarily_unavailable',
        'error_description' => 'Requests from personal agents cannot be verified right now.',
    ];

    /** The public origin, without trailing slashes. */
    public readonly string $publicOrigin;

    /**
     * @param string|null $publicOrigin the address that personal agents call, e.g. `https://shop.example.com`; it may carry a base path
     *
     * @throws LumoAuthConfigError when $publicOrigin is missing or malformed
     */
    public function __construct(private readonly Poppy $poppy, ?string $publicOrigin)
    {
        $this->publicOrigin = self::publicOrigin($publicOrigin);
    }

    /**
     * Check a configured public origin without creating a guard.
     *
     * @throws LumoAuthConfigError when $publicOrigin is missing or malformed
     */
    public static function publicOrigin(?string $publicOrigin): string
    {
        if ($publicOrigin === null || trim($publicOrigin) === '') {
            throw new LumoAuthConfigError('The public origin is not configured. Set it to the address that personal agents call, such as https://shop.example.com.');
        }
        try {
            return Poppy::normalizePublicOrigin($publicOrigin);
        } catch (LumoAuthValidationError $e) {
            throw new LumoAuthConfigError($e->getMessage());
        }
    }

    /**
     * Verify one incoming request.
     *
     * @param string $method the method of the request as the client sent it
     * @param string $target the full original request target as the client sent it (path and query), not a path
     *                       relative to a mount point or a router prefix
     * @param iterable<array-key, mixed> $headers the headers of the request; only the protocol's headers are sent to LumoAuth
     * @param string|list<string>|null $requiredScope the scopes that the operation needs
     * @param string|null $resource the resource identifier of your service, when it takes only tokens issued for it
     * @param bool $allowReplay true accepts a Session JWT that was verified before
     *
     * @throws \LumoAuth\Error\LumoAuthError when the request could not be verified at all; never relay it
     */
    public function verify(string $method, string $target, iterable $headers, string|array|null $requiredScope = null, ?string $resource = null, bool $allowReplay = false): PoppyVerification
    {
        $body = Poppy::buildVerifyBody($this->publicOrigin, $method, $target, $headers, $requiredScope, $resource, $allowReplay);

        return $this->poppy->verifyRequest($body['method'], $body['url'], $body['headers'], $requiredScope, $resource, $allowReplay);
    }

    /**
     * verify() for a PSR-7 request.
     *
     * @param string|list<string>|null $requiredScope
     *
     * @throws \LumoAuth\Error\LumoAuthError
     */
    public function verifyPsrRequest(RequestInterface $request, string|array|null $requiredScope = null, ?string $resource = null, bool $allowReplay = false): PoppyVerification
    {
        return $this->poppy->verifyPsrRequest($request, $this->publicOrigin, $requiredScope, $resource, $allowReplay);
    }
}
