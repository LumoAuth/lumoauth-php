<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Http\HttpClient;
use LumoAuth\Input;
use LumoAuth\Routes;
use LumoAuth\Secret;
use Psr\Http\Message\RequestInterface;

/**
 * Personal Agent Protocol (Poppy 1.0): Session verification for your own API.
 *
 * A personal agent sends the `Poppy-Session` header to your API, not to LumoAuth.
 * Your API forwards the method, the public URL and the protocol headers of that
 * request with {@see self::verifyRequest()}. LumoAuth answers who the request is
 * from, or it answers with the exact response that the personal agent must get.
 *
 * These calls authenticate with HTTP Basic: the client ID and client secret of a
 * confidential application of your organization whose allowed scopes include
 * `poppy:verify`. They never send the client's bearer token or API key.
 */
final class Poppy
{
    /** The scope that the calling application needs among its allowed scopes. */
    public const VERIFY_SCOPE = 'poppy:verify';

    /**
     * The request headers that LumoAuth reads, in lower case. No other header of
     * the incoming request is ever sent to LumoAuth.
     *
     * @var list<string>
     */
    public const FORWARDED_HEADERS = ['poppy-session', 'poppy-version', 'poppy-extensions', 'authorization', 'dpop'];

    private readonly ?Secret $clientSecret;

    public function __construct(
        private readonly HttpClient $http,
        private readonly ?string $clientId = null,
        #[\SensitiveParameter]
        ?string $clientSecret = null,
    ) {
        $this->clientSecret = Secret::of(Input::given($clientSecret, 'clientSecret'));
    }

    /**
     * Ask LumoAuth who a request from a personal agent is from.
     *
     * The result has `active` true for a verified request. For a refused request
     * `active` is false, and `response` holds the status, headers and body that the
     * personal agent must get: relay it unchanged, for example with
     * `$result->response->send()`.
     *
     * Any answer other than status 200 is about your own application (its credentials,
     * its scope, its rate limit) and throws the usual API error. Never relay that error
     * to the personal agent. A 200 answer that is neither a verified result nor a
     * well-formed refusal throws LumoAuthError.
     *
     * @param string $method the method of the request that you received
     * @param string $url the address that the personal agent called: your configured public origin and the
     *                    path of the request. Never build it from the Host header. A query or a fragment is dropped.
     * @param iterable<array-key, mixed> $headers the headers of the request, as a map of name to value (or to a
     *                                            list of values) or as a list of [name, value] pairs. Pass all of them:
     *                                            only the headers in FORWARDED_HEADERS are sent.
     * @param string|list<string>|null $requiredScope the scopes that the operation needs
     * @param string|null $resource the resource identifier of your service, when it takes only tokens issued for it
     * @param bool $allowReplay true accepts a Session JWT that was verified before
     *
     * @throws LumoAuthValidationError before any request when an argument is invalid
     * @throws LumoAuthConfigError before any request when the client ID or the client secret is missing
     */
    public function verifyRequest(string $method, string $url, iterable $headers, string|array|null $requiredScope = null, ?string $resource = null, bool $allowReplay = false): PoppyVerification
    {
        $body = self::body($method, self::requestUrl($url), $headers, $requiredScope, $resource, $allowReplay);
        // An empty PHP array would be sent as a JSON list, and "headers" is a JSON object.
        $body['headers'] = (object) $body['headers'];

        return PoppyVerification::fromArray($this->post(Routes::POPPY_VERIFY_REQUEST, $body));
    }

    /**
     * verifyRequest() for a PSR-7 request. The URL is built from $publicOrigin and
     * the request target. The host of the request's URI is never used, because
     * behind a proxy it is not the address that the personal agent called.
     *
     * @param string $publicOrigin the address that personal agents call, from your configuration (e.g. `https://shop.example.com`)
     * @param string|list<string>|null $requiredScope
     *
     * @throws LumoAuthValidationError
     * @throws LumoAuthConfigError
     */
    public function verifyPsrRequest(RequestInterface $request, string $publicOrigin, string|array|null $requiredScope = null, ?string $resource = null, bool $allowReplay = false): PoppyVerification
    {
        $headers = [];
        foreach (self::FORWARDED_HEADERS as $name) {
            $headers[$name] = $request->getHeader($name);
        }
        $body = self::buildVerifyBody($publicOrigin, $request->getMethod(), $request->getRequestTarget(), $headers, $requiredScope, $resource, $allowReplay);

        return $this->verifyRequest($body['method'], $body['url'], $body['headers'], $requiredScope, $resource, $allowReplay);
    }

    /**
     * A PoppyGuard for one public origin: the helper that the Symfony bundle and the
     * Laravel package are built on. Use it in any other framework.
     *
     * @throws LumoAuthConfigError when $publicOrigin is missing or malformed
     */
    public function guard(?string $publicOrigin): PoppyGuard
    {
        return new PoppyGuard($this, $publicOrigin);
    }

    /**
     * Look up a Session when the personal agent sent no request, for example for a
     * browser that joined the Session. An unknown Session is a result with the status
     * `unknown`, not an error.
     *
     * @param string $personalAgent the `clientId` of the personal agent, as the verification result gave it
     * @param string $sid the Session ID (`session->sid` of the verification result)
     *
     * @throws LumoAuthValidationError before any request when an argument is empty
     * @throws LumoAuthConfigError before any request when the client ID or the client secret is missing
     */
    public function getSessionStatus(string $personalAgent, string $sid): PoppySessionStatus
    {
        return PoppySessionStatus::fromArray($this->post(Routes::POPPY_GET_SESSION_STATUS, self::sessionBody($personalAgent, $sid)));
    }

    /**
     * End a Session. Later requests with its `sid` are refused with `session_ended`,
     * and the personal agent starts a new Session. The user stays signed in.
     *
     * @return bool true when this call ended the Session, false when it had ended before
     *
     * @throws \LumoAuth\Error\LumoAuthNotFoundError for an unknown Session
     * @throws LumoAuthValidationError before any request when an argument is empty
     * @throws LumoAuthConfigError before any request when the client ID or the client secret is missing
     */
    public function endSession(string $personalAgent, string $sid): bool
    {
        $answer = $this->post(Routes::POPPY_END_SESSION, self::sessionBody($personalAgent, $sid));
        if (!is_array($answer) || !is_bool($answer['ended'] ?? null)) {
            throw new LumoAuthError('LumoAuth sent an answer that the SDK does not understand: "ended" is not a boolean.');
        }

        return $answer['ended'];
    }

    /**
     * Build the JSON body of the verification call. This function does no I/O.
     *
     * - `method` is upper-cased.
     * - `url` is $publicOrigin without trailing slashes, followed by the raw path of
     *   $target. The query and the fragment are dropped, and an empty path is `/`.
     * - `headers` holds only the headers in FORWARDED_HEADERS, under their lower-case
     *   names. A repeated header is joined with `, `. An empty header is left out.
     * - `required_scope` is a space-separated string, `resource` is sent only when
     *   given, and `allow_replay` only when true.
     *
     * `headers` is a PHP array here. Send it as a JSON object, also when it is empty.
     *
     * @param string $publicOrigin the address that personal agents call, e.g. `https://shop.example.com`; it may carry a base path
     * @param string $target the raw request target as the client sent it, e.g. `$_SERVER['REQUEST_URI']`
     * @param iterable<array-key, mixed> $headers a map of name to value (or to a list of values), or a list of [name, value] pairs
     * @param string|list<string>|null $requiredScope
     *
     * @return array{method: string, url: string, headers: array<string, string>, required_scope?: string, resource?: string, allow_replay?: true}
     *
     * @throws LumoAuthValidationError when the public origin or the method is invalid
     */
    public static function buildVerifyBody(string $publicOrigin, string $method, string $target, iterable $headers, string|array|null $requiredScope = null, ?string $resource = null, bool $allowReplay = false): array
    {
        return self::body($method, self::normalizePublicOrigin($publicOrigin) . self::rawPath($target), $headers, $requiredScope, $resource, $allowReplay);
    }

    /**
     * Check a public origin and remove its trailing slashes.
     *
     * @throws LumoAuthValidationError when it is not an absolute http(s) URL, or when it has a query, a fragment or credentials
     */
    public static function normalizePublicOrigin(string $publicOrigin): string
    {
        $origin = rtrim(trim($publicOrigin), '/');
        if (preg_match('#^https?://([^/?\#]+)([^?\#]*)\z#i', $origin, $m) !== 1 || str_contains($m[1], '@') || preg_match('/[\s\x00-\x1f\x7f]/', $origin) === 1) {
            throw new LumoAuthValidationError('The public origin must be the address that personal agents call, such as https://shop.example.com, without a query or a fragment.');
        }

        return $origin;
    }

    /**
     * @param iterable<array-key, mixed> $headers
     * @param string|list<string>|null $requiredScope
     *
     * @return array{method: string, url: string, headers: array<string, string>, required_scope?: string, resource?: string, allow_replay?: true}
     */
    private static function body(string $method, string $url, iterable $headers, string|array|null $requiredScope, ?string $resource, bool $allowReplay): array
    {
        $method = self::upper(trim($method));
        if ($method === '') {
            throw new LumoAuthValidationError('The request method must not be empty.');
        }
        $body = ['method' => $method, 'url' => $url, 'headers' => self::forwardedHeaders($headers)];
        $scope = self::scopeString($requiredScope);
        if ($scope !== '') {
            $body['required_scope'] = $scope;
        }
        if ($resource !== null && $resource !== '') {
            $body['resource'] = $resource;
        }
        if ($allowReplay) {
            $body['allow_replay'] = true;
        }

        return $body;
    }

    /** The URL of verifyRequest(): absolute, without query and fragment, with `/` for an empty path. */
    private static function requestUrl(string $url): string
    {
        if (preg_match('#^(https?://[^/?\#]+)([^?\#]*)#i', $url, $m) !== 1 || str_contains($m[1], '@')) {
            throw new LumoAuthValidationError('The URL must be the public address that the personal agent called, such as https://shop.example.com/api/orders.');
        }

        return $m[1] . ($m[2] === '' ? '/' : $m[2]);
    }

    /** The path of a request target, exactly as received: no decoding and no normalization. */
    private static function rawPath(string $target): string
    {
        // A proxy request carries the absolute form. Its scheme and host are not used.
        if (preg_match('#^[A-Za-z][A-Za-z0-9+.\-]*://[^/?\#]*#', $target, $m) === 1) {
            $target = substr($target, strlen($m[0]));
        }
        $path = substr($target, 0, strcspn($target, '?#'));
        if ($path === '') {
            return '/';
        }

        return $path[0] === '/' ? $path : '/' . $path;
    }

    /**
     * @param iterable<array-key, mixed> $headers
     *
     * @return array<string, string>
     */
    private static function forwardedHeaders(iterable $headers): array
    {
        $found = [];
        foreach ($headers as $key => $value) {
            if (is_int($key) && is_array($value) && array_is_list($value) && count($value) === 2 && is_string($value[0])) {
                [$name, $values] = $value;
            } else {
                [$name, $values] = [(string) $key, $value];
            }
            $name = self::lower($name);
            if (!in_array($name, self::FORWARDED_HEADERS, true)) {
                continue;
            }
            foreach (is_array($values) ? $values : [$values] as $one) {
                if (is_string($one) && $one !== '') {
                    $found[$name][] = $one;
                }
            }
        }
        $forwarded = [];
        foreach (self::FORWARDED_HEADERS as $name) {
            if (isset($found[$name])) {
                $forwarded[$name] = implode(', ', $found[$name]);
            }
        }

        return $forwarded;
    }

    /** @param string|list<string>|null $requiredScope */
    private static function scopeString(string|array|null $requiredScope): string
    {
        $scopes = [];
        foreach ((array) $requiredScope as $scope) {
            if (!is_string($scope)) {
                throw new LumoAuthValidationError('The required scope must be a string or a list of strings.');
            }
            foreach (preg_split('/\s+/', $scope, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $one) {
                $scopes[] = $one;
            }
        }

        return implode(' ', $scopes);
    }

    /** @return array{personal_agent: string, sid: string} */
    private static function sessionBody(string $personalAgent, string $sid): array
    {
        if ($personalAgent === '') {
            throw new LumoAuthValidationError('The personal agent must not be empty: pass the clientId of the verification result.');
        }
        if ($sid === '') {
            throw new LumoAuthValidationError('The Session ID (sid) must not be empty.');
        }

        return ['personal_agent' => $personalAgent, 'sid' => $sid];
    }

    /** @param array<string, mixed> $json */
    private function post(string $route, #[\SensitiveParameter] array $json): mixed
    {
        // The explicit Authorization header and auth: false keep the client's bearer token and API key off this call.
        return $this->http->call($route, json: $json, headers: ['Authorization' => $this->basicCredentials()], auth: false);
    }

    private function basicCredentials(): string
    {
        if ($this->clientId === null || $this->clientId === '' || $this->clientSecret === null) {
            throw new LumoAuthConfigError(
                'The Personal Agent Protocol calls need the client ID and the client secret of a confidential application whose allowed scopes include '
                . self::VERIFY_SCOPE . '. Pass clientId and clientSecret to the client constructor, or set LUMOAUTH_CLIENT_ID and LUMOAUTH_CLIENT_SECRET.',
            );
        }
        if (str_contains($this->clientId, ':')) {
            throw new LumoAuthConfigError('The client ID must not contain a colon, because HTTP Basic cannot carry it.');
        }

        // The raw values: the server does not percent-decode them.
        return 'Basic ' . base64_encode($this->clientId . ':' . $this->clientSecret->reveal());
    }

    private static function upper(string $value): string
    {
        return strtr($value, 'abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ');
    }

    private static function lower(string $value): string
    {
        return strtr($value, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz');
    }

    /** @return array<string, mixed> the members without the credentials */
    public function __debugInfo(): array
    {
        return ['http' => $this->http, 'clientId' => $this->clientId, 'hasClientSecret' => $this->clientSecret !== null];
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \LogicException('A Poppy namespace holds credentials and cannot be serialized.');
    }
}
