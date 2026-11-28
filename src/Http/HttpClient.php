<?php

declare(strict_types=1);

namespace LumoAuth\Http;

use Http\Discovery\Psr17FactoryDiscovery;
use Http\Discovery\Psr18ClientDiscovery;
use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthAuthenticationError;
use LumoAuth\Error\LumoAuthBudgetExceededError;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthNetworkError;
use LumoAuth\Error\LumoAuthNotFoundError;
use LumoAuth\Error\LumoAuthPermissionDeniedError;
use LumoAuth\Error\LumoAuthRateLimitError;
use LumoAuth\Routes;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;

/**
 * Internal PSR-18 HTTP client used by every resource.
 *
 * - Injects credentials on each request: a token provider yields a bearer
 *   token (`Authorization: Bearer …`); an API key is sent as `X-API-Key`.
 *   Explicit `Authorization` / `X-API-Key` headers passed per request win.
 * - Maps error statuses to the typed errors in LumoAuth\Error, reading
 *   `error_description` / `message` / `detail` / `error` and `code` from JSON
 *   bodies (sdk-contract/errors.json). A 429 with the body code
 *   `budget_exceeded` throws LumoAuthBudgetExceededError, which is a
 *   LumoAuthRateLimitError (`body_code_map`).
 * - Wraps transport exceptions in LumoAuthNetworkError.
 * - Returns decoded JSON (array|scalar) or null for 204 / empty bodies.
 * - Holds the one address rule of the SDK ({@see self::route()}): on the platform
 *   host an organization's routes carry `/orgs/{orgId}`; on the organization's
 *   custom domain no path carries that segment, and the domain is the base URL.
 */
final class HttpClient
{
    /** @var array<int, class-string<LumoAuthApiError>> */
    private const STATUS_ERRORS = [
        401 => LumoAuthAuthenticationError::class,
        403 => LumoAuthPermissionDeniedError::class,
        404 => LumoAuthNotFoundError::class,
        429 => LumoAuthRateLimitError::class,
    ];

    /** The path segment that names the organization on the platform host. A custom domain has none. */
    private const ORG_SEGMENT = '/orgs/{orgId}';

    private readonly string $baseUrl;
    private readonly ?string $customDomain;
    private readonly ClientInterface $client;
    private readonly RequestFactoryInterface $requestFactory;
    private readonly StreamFactoryInterface $streamFactory;
    /** @var (\Closure(): ?string)|null */
    private readonly ?\Closure $tokenProvider;

    /**
     * @param (callable(): ?string)|null $tokenProvider
     * @param string|null $customDomain the organization's own domain (`auth.acme.com` or `https://auth.acme.com`);
     *                                  when it is set, it replaces $baseUrl for every request
     *
     * @throws LumoAuthConfigError when $customDomain is not a host name or an https:// origin
     */
    public function __construct(
        string $baseUrl,
        private readonly ?string $orgId = null,
        private readonly ?string $apiKey = null,
        ?callable $tokenProvider = null,
        ?ClientInterface $client = null,
        ?RequestFactoryInterface $requestFactory = null,
        ?StreamFactoryInterface $streamFactory = null,
        ?string $customDomain = null,
    ) {
        $this->customDomain = self::normalizeCustomDomain($customDomain);
        // A custom domain wins: the base URL is not used for any request.
        $this->baseUrl = $this->customDomain ?? rtrim($baseUrl, '/');
        $this->tokenProvider = $tokenProvider === null ? null : \Closure::fromCallable($tokenProvider);
        $this->client = $client ?? Psr18ClientDiscovery::find();
        $this->requestFactory = $requestFactory ?? Psr17FactoryDiscovery::findRequestFactory();
        $this->streamFactory = $streamFactory ?? Psr17FactoryDiscovery::findStreamFactory();
    }

    /** The address that every request goes to: the custom domain when one is set, otherwise the base URL. */
    public function baseUrl(): string
    {
        return $this->baseUrl;
    }

    /** The custom domain as `https://host[:port]`, or null when the client uses the platform host. */
    public function customDomain(): ?string
    {
        return $this->customDomain;
    }

    /**
     * The OAuth and OpenID Connect issuer of the organization: the value of `iss` in its
     * access tokens and ID tokens. On a custom domain it is the bare domain. On the
     * platform host it is `<base URL>/orgs/<organization>/api/v1`, which needs the
     * organization ID. The AAuth issuer is not this value on a custom domain: see
     * AAuthClient::issuer().
     */
    public function issuer(): string
    {
        return $this->customDomain ?? $this->baseUrl . $this->orgPath('');
    }

    /**
     * The full URL of a route from the registry, for addresses that are not sent by
     * this client, such as a sign-in redirect.
     *
     * @param array<string, string|int> $pathParams
     */
    public function url(string $route, array $pathParams = []): string
    {
        return $this->baseUrl . $this->route($route, $pathParams)[1];
    }

    /**
     * Check a custom domain and bring it to the form `https://<lower-case host>[:port]`.
     * A host name gets `https://`. `http://` is accepted only for `localhost`,
     * `127.0.0.1` and `[::1]`. An empty or blank value means "not set" and gives null.
     *
     * @throws LumoAuthConfigError for a value with a path, a query, a fragment or credentials, and for any other scheme
     */
    public static function normalizeCustomDomain(?string $customDomain): ?string
    {
        $value = trim((string) $customDomain);
        if ($value === '') {
            return null;
        }
        $origin = preg_match('#^[a-z][a-z0-9+.\-]*://#i', $value) === 1 ? $value : 'https://' . $value;
        if (preg_match('#^(https?)://(\[[0-9a-f:.]+\]|[a-z0-9](?:[a-z0-9.\-]*[a-z0-9])?)(:[0-9]{1,5})?/?\z#i', $origin, $m) !== 1) {
            throw new LumoAuthConfigError(
                'The custom domain must be a host name or an https:// origin, such as auth.acme.com or https://auth.acme.com, without a path, a query, a fragment or credentials.',
            );
        }
        $scheme = strtolower($m[1]);
        $host = strtolower($m[2]);
        if ($scheme === 'http' && !in_array($host, ['localhost', '127.0.0.1', '[::1]'], true)) {
            throw new LumoAuthConfigError('The custom domain must use https://. http:// is accepted only for localhost, 127.0.0.1 and [::1].');
        }

        return $scheme . '://' . $host . ($m[3] ?? '');
    }

    public function orgId(): ?string
    {
        return $this->orgId;
    }

    public function apiKey(): ?string
    {
        return $this->apiKey !== null && $this->apiKey !== '' ? $this->apiKey : null;
    }

    /** The bearer token the client would send now, if any. */
    public function currentToken(): ?string
    {
        $t = $this->tokenProvider === null ? null : ($this->tokenProvider)();

        return is_string($t) && $t !== '' ? $t : null;
    }

    /**
     * Prefix `$path` with the API base of the organization: `/orgs/{org}/api/v1` on
     * the platform host, and `/api/v1` on a custom domain, where no organization ID
     * is needed.
     */
    public function orgPath(string $path): string
    {
        if ($this->customDomain !== null) {
            return '/api/v1' . $path;
        }

        return '/orgs/' . rawurlencode($this->requireOrgId('this call')) . '/api/v1' . $path;
    }

    /**
     * Resolve a route from the registry to [method, concrete path]. This is the one
     * place that applies the address rule, and every namespace goes through it.
     *
     * - On the platform host, `{orgId}` is filled from the client when the caller
     *   did not pass it.
     * - On a custom domain, the leading `/orgs/{orgId}` segment is removed. An
     *   organization ID is not needed, and one that is given is never put in the
     *   path. A route without that segment keeps its path.
     *
     * @param array<string, string|int> $pathParams
     * @return array{0: string, 1: string}
     */
    public function route(string $route, array $pathParams = []): array
    {
        [$method, $template] = Routes::get($route);
        if ($this->customDomain !== null && str_starts_with($template, self::ORG_SEGMENT . '/')) {
            $template = substr($template, strlen(self::ORG_SEGMENT));
        }
        if (str_contains($template, '{orgId}') && !isset($pathParams['orgId'])) {
            $pathParams['orgId'] = $this->requireOrgId("'$route'");
        }

        return [$method, Routes::buildPath($template, $pathParams)];
    }

    /**
     * Invoke a route from the registry.
     *
     * @param array<string, string|int> $pathParams
     * @param array<string, mixed>|null $json    JSON body
     * @param array<string, string>|null $form   application/x-www-form-urlencoded body
     * @param array<string, string|int|null> $query
     * @param array<string, string> $headers
     */
    public function call(string $route, array $pathParams = [], ?array $json = null, ?array $form = null, array $query = [], array $headers = [], bool $auth = true): mixed
    {
        [$method, $path] = $this->route($route, $pathParams);

        return $this->request($method, $path, $json, $form, $query, $headers, $auth);
    }

    /**
     * Invoke a decision route: a 2xx body is returned, and so is a 403 whose JSON body
     * carries `"allowed": false`, because that 403 is a deny decision and not an error.
     * Every other status goes through the normal error mapping.
     *
     * @param array<string, string|int> $pathParams
     * @param array<string, mixed> $json
     * @return array<string, mixed>
     */
    public function callDecision(string $route, array $pathParams, array $json): array
    {
        [$method, $path] = $this->route($route, $pathParams);
        /** @var ResponseInterface $response */
        $response = $this->request($method, $path, $json, raw: true);
        if ($response->getStatusCode() === 403) {
            $body = self::parseBody($response);
            if (is_array($body) && array_key_exists('allowed', $body) && $body['allowed'] === false) {
                return $body;
            }
        }
        $body = $this->handle($response);

        return is_array($body) ? $body : [];
    }

    /**
     * Send a request to a path (joined to the base URL) or a full URL.
     * With `$raw` the PSR-7 response is returned without status mapping
     * (transport errors are still wrapped).
     *
     * On a custom domain, give the path without the `/orgs/{orgId}` segment, or build
     * it with orgPath(). A path that starts with the segment of the client's own
     * organization still works: the segment is removed when the client has that
     * organization ID. A full URL is sent as it is.
     *
     * @param array<string, mixed>|null $json
     * @param array<string, string>|null $form
     * @param array<string, string|int|null> $query
     * @param array<string, string> $headers
     * @param string|null $rawBody pre-encoded body (wins over $json/$form); used by AAuth where the signed bytes must be sent verbatim
     */
    public function request(string $method, string $pathOrUrl, ?array $json = null, ?array $form = null, array $query = [], array $headers = [], bool $auth = true, bool $raw = false, ?string $rawBody = null): mixed
    {
        $url = preg_match('#^https?://#i', $pathOrUrl) === 1 ? $pathOrUrl : $this->baseUrl . $this->withoutOwnOrgSegment($pathOrUrl);
        $query = array_filter($query, static fn ($v) => $v !== null);
        if ($query !== []) {
            $url .= (str_contains($url, '?') ? '&' : '?') . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        }

        $request = $this->requestFactory->createRequest(strtoupper($method), $url);
        $normalized = [];
        foreach ($headers as $name => $value) {
            $normalized[strtolower($name)] = $value;
            $request = $request->withHeader($name, $value);
        }
        if ($auth && !isset($normalized['authorization']) && !isset($normalized['x-api-key'])) {
            $token = $this->currentToken();
            if ($token !== null) {
                $request = $request->withHeader('Authorization', 'Bearer ' . $token);
            } elseif ($this->apiKey !== null && $this->apiKey !== '') {
                // The server accepts API keys via X-API-Key, leaving Authorization free for bearer tokens.
                $request = $request->withHeader('X-API-Key', $this->apiKey);
            }
        }
        if (!isset($normalized['accept'])) {
            $request = $request->withHeader('Accept', 'application/json');
        }

        if ($rawBody !== null) {
            $request = $request->withBody($this->streamFactory->createStream($rawBody));
        } elseif ($json !== null) {
            $request = $request->withHeader('Content-Type', 'application/json')
                ->withBody($this->streamFactory->createStream(json_encode($json, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)));
        } elseif ($form !== null) {
            $request = $request->withHeader('Content-Type', 'application/x-www-form-urlencoded')
                ->withBody($this->streamFactory->createStream(http_build_query($form, '', '&', PHP_QUERY_RFC3986)));
        }

        try {
            $response = $this->client->sendRequest($request);
        } catch (ClientExceptionInterface $e) {
            throw new LumoAuthNetworkError(sprintf('Request to %s failed: %s', $url, $e->getMessage()), $e);
        }

        return $raw ? $response : $this->handle($response);
    }

    public function handle(ResponseInterface $response): mixed
    {
        $status = $response->getStatusCode();
        if ($status === 204) {
            return null;
        }
        $body = self::parseBody($response);
        if ($status >= 200 && $status < 300) {
            return $body;
        }
        [$message, $code] = self::extractError($status, $body);
        $class = self::STATUS_ERRORS[$status] ?? null;
        if ($class === LumoAuthRateLimitError::class) {
            $seconds = self::retryAfterSeconds($response->getHeaderLine('Retry-After'));
            if ($code === 'budget_exceeded') {
                throw new LumoAuthBudgetExceededError($message, retryAfter: $seconds, body: $body, errorCode: $code);
            }
            throw new LumoAuthRateLimitError($message, $code ?? 'RATE_LIMITED', $status, $body, $seconds);
        }
        if ($class !== null) {
            /** @var LumoAuthApiError $default */
            $default = new $class();
            throw new $class($message, $code ?? $default->errorCode, $status, $body);
        }
        throw new LumoAuthApiError($message, $code ?? 'API_ERROR', $status, $body);
    }

    /**
     * On a custom domain, remove the `/orgs/<own organization>` segment from a path
     * that a caller built by hand. Only the client's own organization is recognized:
     * without an organization ID the path is left as it is.
     */
    private function withoutOwnOrgSegment(string $path): string
    {
        if ($this->customDomain === null || $this->orgId === null || $this->orgId === '') {
            return $path;
        }
        foreach (array_unique(['/orgs/' . rawurlencode($this->orgId), '/orgs/' . $this->orgId]) as $segment) {
            if (str_starts_with($path, $segment . '/')) {
                return substr($path, strlen($segment));
            }
        }

        return $path;
    }

    private function requireOrgId(string $what): string
    {
        if ($this->orgId === null || $this->orgId === '') {
            throw new LumoAuthConfigError("orgId is required for $what — pass orgId to the client constructor or set LUMOAUTH_ORG_ID. A client with customDomain needs no orgId.");
        }

        return $this->orgId;
    }

    /**
     * Seconds from a `Retry-After` header (RFC 9110 section 10.2.3): a number of seconds
     * (`120`) or an HTTP date (`Fri, 27 Nov 2026 18:00:00 GMT`). A date gives the seconds
     * from now until that date, and 0 for a date in the past. Anything else gives null.
     */
    public static function retryAfterSeconds(string $value, ?float $now = null): ?float
    {
        $text = trim($value);
        if ($text === '') {
            return null;
        }
        if (is_numeric($text)) {
            $seconds = (float) $text;

            return is_finite($seconds) && $seconds >= 0 ? $seconds : null;
        }
        // IMF-fixdate, the obsolete RFC 850 form and the asctime form (always UTC).
        foreach (['D, d M Y H:i:s \G\M\T', 'l, d-M-y H:i:s \G\M\T', 'D M j H:i:s Y', 'D M  j H:i:s Y'] as $format) {
            $date = \DateTimeImmutable::createFromFormat('!' . $format, $text, new \DateTimeZone('UTC'));
            $errors = \DateTimeImmutable::getLastErrors();
            if ($date !== false && ($errors === false || ($errors['warning_count'] === 0 && $errors['error_count'] === 0))) {
                return max(0.0, (float) $date->getTimestamp() - ($now ?? microtime(true)));
            }
        }

        return null;
    }

    private static function parseBody(ResponseInterface $response): mixed
    {
        $text = (string) $response->getBody();
        if ($text === '') {
            return null;
        }
        try {
            return json_decode($text, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return $text;
        }
    }

    /** @return array{0: string, 1: ?string} [message, code] */
    private static function extractError(int $status, mixed $body): array
    {
        $message = "HTTP $status";
        $code = null;
        if (is_array($body)) {
            foreach (['error_description', 'message', 'detail', 'error'] as $key) {
                if (isset($body[$key]) && is_string($body[$key]) && $body[$key] !== '') {
                    $message = $body[$key];
                    break;
                }
            }
            foreach (['code', 'error'] as $key) {
                if (isset($body[$key]) && is_string($body[$key]) && $body[$key] !== '') {
                    $code = $body[$key];
                    break;
                }
            }
        } elseif (is_string($body) && trim($body) !== '') {
            $message = "HTTP $status — " . substr(trim($body), 0, 500);
        }

        return [$message, $code];
    }
}
