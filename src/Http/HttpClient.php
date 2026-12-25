<?php

declare(strict_types=1);

namespace LumoAuth\Http;

use Http\Discovery\Psr17FactoryDiscovery;
use Http\Discovery\Psr18ClientDiscovery;
use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthAuthenticationError;
use LumoAuth\Error\LumoAuthBudgetExceededError;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthLimitExceededError;
use LumoAuth\Error\LumoAuthNetworkError;
use LumoAuth\Error\LumoAuthNotFoundError;
use LumoAuth\Error\LumoAuthPermissionDeniedError;
use LumoAuth\Error\LumoAuthRateLimitError;
use LumoAuth\Error\LumoAuthTooManyPendingApprovalsError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Routes;
use LumoAuth\TraceContext;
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
 *   bodies (sdk-contract/errors.json). The body code `budget_exceeded`
 *   throws LumoAuthBudgetExceededError, which is a LumoAuthRateLimitError
 *   (`body_code_map`; LumoAuth sends it with 429). The OAuth codes `invalid_client`
 *   (LumoAuthAuthenticationError), `unauthorized_client` and `access_denied`
 *   (LumoAuthPermissionDeniedError) pick the class whatever the status, so a
 *   400 and a 401 / 403 of the same refusal are caught the same way.
 * - Sends a DPoP proof when asked, and retries once on `use_dpop_nonce`.
 * - Sends a W3C `traceparent` header on every request (LumoAuth\TraceContext). A
 *   header that the caller set is kept. traced() gives the requests of one public
 *   call one trace ID.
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

    /**
     * Body codes that pick the class whatever the status (sdk-contract/errors.json,
     * `body_code_map`). `$statusCode` stays the status that LumoAuth sent.
     *
     * @var array<string, class-string<LumoAuthApiError>>
     */
    private const BODY_CODE_ERRORS = [
        'budget_exceeded' => LumoAuthBudgetExceededError::class,
        'invalid_client' => LumoAuthAuthenticationError::class,
        'unauthorized_client' => LumoAuthPermissionDeniedError::class,
        'access_denied' => LumoAuthPermissionDeniedError::class,
        'limit_exceeded' => LumoAuthLimitExceededError::class,
        'too_many_pending_approvals' => LumoAuthTooManyPendingApprovalsError::class,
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
    private ?DpopProofSigner $dpop = null;
    /** @var (\Closure(): ?string)|null */
    private readonly ?\Closure $traceparentProvider;
    /** The `traceparent` of the public call that is running (traced()), or null. */
    private ?string $activeTraceparent = null;

    /**
     * @param (callable(): ?string)|null $tokenProvider
     * @param (callable(): ?string)|null $traceparentProvider called for each request; a valid `traceparent` that it
     *                                  returns is sent, and any other answer is ignored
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
        ?callable $traceparentProvider = null,
    ) {
        $this->traceparentProvider = $traceparentProvider === null ? null : \Closure::fromCallable($traceparentProvider);
        $this->customDomain = self::normalizeCustomDomain($customDomain);
        // A custom domain wins: the base URL is not used for any request.
        $this->baseUrl = $this->customDomain ?? rtrim($baseUrl, '/');
        $this->tokenProvider = $tokenProvider === null ? null : \Closure::fromCallable($tokenProvider);
        $this->client = $client ?? self::discoverClient();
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
    public function call(string $route, array $pathParams = [], ?array $json = null, ?array $form = null, array $query = [], array $headers = [], bool $auth = true, ?DpopProofSigner $dpop = null, ?\Closure $prepare = null): mixed
    {
        [$method, $path] = $this->route($route, $pathParams);

        return $this->request($method, $path, $json, $form, $query, $headers, $auth, dpop: $dpop, prepare: $prepare);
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
     * organization ID.
     *
     * The address is a path that starts with one `/`, or a full http(s) URL; any other
     * text throws LumoAuthValidationError. The API key and the token of the client go
     * only to the origin of the base URL (or of the custom domain). A full URL of
     * another origin needs `auth: false`, and it gets no `traceparent` header. The
     * client never follows a redirect: a 3xx answer is an error.
     *
     * @param array<string, mixed>|null $json
     * @param array<string, string>|null $form
     * @param array<string, string|int|null> $query
     * @param array<string, string> $headers
     * @param string|null $rawBody pre-encoded body (wins over $json/$form); used by AAuth where the signed bytes must be sent verbatim
     * @param DpopProofSigner|null $dpop adds a DPoP proof without a token (the token endpoint, the attestation
     *                                   endpoint). A bearer token of the client carries a proof when useDpop() set a signer.
     *                                   An answer that asks for a DPoP nonce (`use_dpop_nonce`) is retried once with it.
     * @param (\Closure(): array{0: array<string, string>, 1: array<string, string>})|null $prepare builds the form body
     *                                   and its extra headers for every attempt (wins over $form), so that a single-use
     *                                   client assertion is signed again for the retry
     */
    public function request(string $method, string $pathOrUrl, ?array $json = null, ?array $form = null, array $query = [], array $headers = [], bool $auth = true, bool $raw = false, ?string $rawBody = null, ?DpopProofSigner $dpop = null, ?\Closure $prepare = null): mixed
    {
        // One request is one public call at least: a token that the token provider
        // fetches for it, and a retry with a DPoP nonce, carry the same trace ID.
        $own = null;
        foreach ($headers as $name => $value) {
            if (strtolower($name) === TraceContext::HEADER) {
                $own = $value;
            }
        }

        return $this->traced(fn (): mixed => $this->send($method, $pathOrUrl, $json, $form, $query, $headers, $auth, $raw, $rawBody, $dpop, $prepare), $own);
    }

    /**
     * @param array<string, mixed>|null $json
     * @param array<string, string>|null $form
     * @param array<string, string|int|null> $query
     * @param array<string, string> $headers
     */
    private function send(string $method, string $pathOrUrl, ?array $json, ?array $form, array $query, array $headers, bool $auth, bool $raw, ?string $rawBody, ?DpopProofSigner $dpop, ?\Closure $prepare): mixed
    {
        [$url, $ownOrigin] = $this->address($pathOrUrl);
        if ($auth && !$ownOrigin) {
            // The API key and the token of this client belong to LumoAuth's own origin.
            throw new LumoAuthValidationError('This address is not at the base URL of the client, so the credential of the client is not sent to it. For a request to another server, pass auth: false and set the Authorization header of that server yourself.');
        }
        $query = array_filter($query, static fn ($v) => $v !== null);
        if ($query !== []) {
            $url .= (str_contains($url, '?') ? '&' : '?') . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        }

        $normalized = [];
        foreach ($headers as $name => $value) {
            $normalized[strtolower($name)] = $value;
        }
        // The second check for an agent API key (sdk-contract/vectors/agent-api-key.json).
        self::refuseAgentKey($form ?? [], [$normalized['authorization'] ?? null, $normalized['x-api-key'] ?? null], $ownOrigin);
        $signer = $dpop;
        $proofToken = null;
        if ($auth && !isset($normalized['authorization']) && !isset($normalized['x-api-key'])) {
            $token = $this->currentToken();
            if ($token !== null && $this->dpop !== null) {
                // A DPoP-bound token travels with the DPoP scheme and a proof that names it.
                $signer = $this->dpop;
                $proofToken = $token;
                $headers['Authorization'] = DpopProofSigner::SCHEME . ' ' . $token;
            } elseif ($token !== null) {
                $headers['Authorization'] = 'Bearer ' . $token;
            } elseif ($this->apiKey !== null && $this->apiKey !== '') {
                // The server accepts API keys via X-API-Key, leaving Authorization free for bearer tokens.
                $headers['X-API-Key'] = $this->apiKey;
            }
        }
        if (!isset($normalized['accept'])) {
            $headers['Accept'] = 'application/json';
        }
        if (!isset($normalized[TraceContext::HEADER]) && $ownOrigin) {
            // Not part of a DPoP proof, and no AAuth signature covers it. Another server gets none.
            $headers[TraceContext::HEADER] = $this->activeTraceparent ?? TraceContext::newTraceparent();
        }
        $body = null;
        if ($rawBody !== null) {
            $body = $rawBody;
        } elseif ($json !== null) {
            $headers['Content-Type'] = 'application/json';
            $body = json_encode($json, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } elseif ($form !== null) {
            $headers['Content-Type'] = 'application/x-www-form-urlencoded';
            $body = http_build_query($form, '', '&', PHP_QUERY_RFC3986);
        }
        $addProof = $signer !== null && !isset($normalized['dpop']);

        for ($attempt = 0; ; $attempt++) {
            $request = $this->requestFactory->createRequest(strtoupper($method), $url);
            $sendHeaders = $headers;
            if ($prepare !== null) {
                // Client authentication that is single-use (an assertion, an attestation
                // proof) is made again for the retry.
                [$preparedForm, $preparedHeaders] = $prepare();
                $preparedCredentials = [];
                foreach ($preparedHeaders as $name => $value) {
                    if (in_array(strtolower($name), ['authorization', 'x-api-key'], true)) {
                        $preparedCredentials[] = $value;
                    }
                }
                self::refuseAgentKey($preparedForm, $preparedCredentials, $ownOrigin);
                $sendHeaders = $preparedHeaders + $sendHeaders;
                $sendHeaders['Content-Type'] = 'application/x-www-form-urlencoded';
                $body = http_build_query($preparedForm, '', '&', PHP_QUERY_RFC3986);
            }
            foreach ($sendHeaders as $name => $value) {
                $request = $request->withHeader($name, $value);
            }
            if ($addProof) {
                $request = $request->withHeader('DPoP', $signer->createProof($method, $url, $proofToken));
            }
            if ($body !== null) {
                $request = $request->withBody($this->streamFactory->createStream($body));
            }
            try {
                $response = $this->client->sendRequest($request);
            } catch (ClientExceptionInterface $e) {
                throw new LumoAuthNetworkError(sprintf('Request to %s failed: %s', $url, $e->getMessage()), $e);
            }
            if (!$addProof) {
                break;
            }
            $signer->observeResponse($url, $response);
            if ($attempt === 1 || !DpopProofSigner::wantsNewNonce($response)) {
                break;
            }
        }

        return $raw ? $response : $this->handle($response);
    }

    /**
     * An agent API key (`agk_…`) does not expire, so it never stands in for a token:
     * it is refused as `subject_token`, `actor_token` or `assertion` of a form, and
     * no request to another origin carries one in `Authorization`, `X-API-Key` or a
     * form. The message never shows the value.
     *
     * @param array<array-key, mixed> $form
     * @param list<mixed> $credentials the values of the `Authorization` and `X-API-Key` headers
     *
     * @throws LumoAuthConfigError before the request is made
     */
    private static function refuseAgentKey(array $form, array $credentials, bool $ownOrigin): void
    {
        $isKey = static fn (mixed $value): bool => is_string($value) && preg_match('/(?:\A|\s)agk_/', $value) === 1;
        foreach (['subject_token', 'actor_token', 'assertion'] as $member) {
            if ($isKey($form[$member] ?? null)) {
                throw new LumoAuthConfigError(sprintf('An agent API key cannot be the %s of a token request: it does not expire. Give the agent a private key or a client secret, or enroll it.', $member));
            }
        }
        if ($ownOrigin) {
            return;
        }
        foreach ([...$credentials, ...array_values($form)] as $value) {
            if ($isKey($value)) {
                throw new LumoAuthConfigError('An agent API key goes only to LumoAuth: this request is for another server.');
            }
        }
    }

    /**
     * The URL of a request and whether it is at the client's own origin
     * (sdk-contract/vectors/request-address.json). An address is a path that starts
     * with one `/`, or a full http(s) URL. A path is joined to the base URL. Only a URL
     * with the scheme, host and port of the base URL is the client's own origin.
     *
     * @return array{0: string, 1: bool}
     *
     * @throws LumoAuthValidationError for any other address, before a request is made
     */
    private function address(string $pathOrUrl): array
    {
        if (preg_match('/[\x00-\x20\x7f\\\\]/', $pathOrUrl) === 1) {
            throw new LumoAuthValidationError('The address of a request must not hold a backslash, a space or a control character.');
        }
        if (preg_match('#^https?://#i', $pathOrUrl) === 1) {
            return [$pathOrUrl, self::origin($pathOrUrl) !== null && self::origin($pathOrUrl) === self::origin($this->baseUrl)];
        }
        if (!str_starts_with($pathOrUrl, '/') || str_starts_with($pathOrUrl, '//')) {
            throw new LumoAuthValidationError('The address of a request is a path that starts with one "/", or a full http:// or https:// URL.');
        }
        $url = $this->baseUrl . $this->withoutOwnOrgSegment($pathOrUrl);
        if (self::origin($url) === null || self::origin($url) !== self::origin($this->baseUrl)) {
            throw new LumoAuthValidationError('The address of a request does not stay at the base URL of the client.');
        }

        return [$url, true];
    }

    /** `scheme://host:port` of a URL in lower case, or null for a URL without a host or with user information. */
    private static function origin(string $url): ?string
    {
        $parts = parse_url($url);
        if (!is_array($parts) || !is_string($parts['host'] ?? null) || $parts['host'] === '' || isset($parts['user']) || isset($parts['pass'])) {
            return null;
        }
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if ($scheme !== 'https' && $scheme !== 'http') {
            return null;
        }

        return $scheme . '://' . strtolower($parts['host']) . ':' . ($parts['port'] ?? ($scheme === 'https' ? 443 : 80));
    }

    /**
     * The PSR-18 client that discovery finds, set so that it follows no redirect. A
     * redirect answer is then an error of the call. A client that follows a redirect
     * to another host can send the API key and the request body there.
     */
    private static function discoverClient(): ClientInterface
    {
        return self::withoutRedirects(Psr18ClientDiscovery::find());
    }

    /**
     * $client, or a client of the same kind that follows no redirect. Symfony's PSR-18
     * client follows 20 redirects by default; Guzzle's PSR-18 method follows none.
     *
     * @internal
     */
    public static function withoutRedirects(ClientInterface $client): ClientInterface
    {
        $symfony = 'Symfony\Component\HttpClient\Psr18Client';
        if ($client instanceof $symfony && class_exists('Symfony\Component\HttpClient\HttpClient')) {
            return new $symfony(\Symfony\Component\HttpClient\HttpClient::create(['max_redirects' => 0]));
        }

        return $client;
    }

    /**
     * Run $call as one public call of the SDK: every request that it sends carries the
     * same `traceparent`, so that LumoAuth records them under one trace ID (a create
     * request and its polls, the start of an enrollment and its polls). $traceparent is
     * the caller's value for this call. Without a valid one, the value comes from the
     * provider, the OpenTelemetry span or a new trace. A call inside another traced call
     * keeps the trace of the outer call.
     *
     * @template T
     * @param \Closure(): T $call
     * @return T
     */
    public function traced(\Closure $call, ?string $traceparent = null): mixed
    {
        if ($this->activeTraceparent !== null) {
            return $call();
        }
        $this->activeTraceparent = TraceContext::resolve($traceparent, $this->traceparentProvider);
        try {
            return $call();
        } finally {
            $this->activeTraceparent = null;
        }
    }

    /**
     * Bind the client's bearer tokens to a DPoP key: every request that sends the token
     * from the token provider then uses `Authorization: DPoP …` with a proof. Null turns
     * it off. LumoAuthAgent sets it when LumoAuth issued a DPoP-bound token.
     */
    public function useDpop(?DpopProofSigner $signer): void
    {
        $this->dpop = $signer;
    }

    /** The signer that binds the bearer tokens, or null. */
    public function dpop(): ?DpopProofSigner
    {
        return $this->dpop;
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
        // body_code_map of sdk-contract/errors.json: the class follows the body code
        // whatever the status (RFC 6749 section 5.2: invalid_client is 401 or 400,
        // unauthorized_client and access_denied are 400 at the token endpoint and 403
        // elsewhere; LumoAuth sends budget_exceeded with 429).
        $class = self::BODY_CODE_ERRORS[$code ?? ''] ?? self::STATUS_ERRORS[$status] ?? null;
        if ($class === LumoAuthBudgetExceededError::class) {
            $seconds = self::retryAfterSeconds($response->getHeaderLine('Retry-After'));
            throw new LumoAuthBudgetExceededError($message, retryAfter: $seconds, body: $body, errorCode: (string) $code, statusCode: $status);
        }
        if ($class === LumoAuthLimitExceededError::class || $class === LumoAuthTooManyPendingApprovalsError::class) {
            // The body's retry_after, or the Retry-After header. Neither answer is ever repeated by the SDK.
            $fields = is_array($body) ? $body : [];
            $after = $fields['retry_after'] ?? null;
            $seconds = (is_int($after) || is_float($after)) && $after >= 0 ? (float) $after : self::retryAfterSeconds($response->getHeaderLine('Retry-After'));
            if ($class === LumoAuthLimitExceededError::class) {
                $limit = $fields['limit'] ?? null;
                throw new LumoAuthLimitExceededError($message, is_array($limit) ? $limit : null, $seconds, $body, (string) $code, $status);
            }
            throw new LumoAuthTooManyPendingApprovalsError(
                $message,
                is_string($fields['scope'] ?? null) ? $fields['scope'] : null,
                is_int($fields['max_pending'] ?? null) ? $fields['max_pending'] : null,
                is_int($fields['pending'] ?? null) ? $fields['pending'] : null,
                $seconds,
                $body,
                (string) $code,
                $status,
            );
        }
        if ($class === LumoAuthRateLimitError::class) {
            $seconds = self::retryAfterSeconds($response->getHeaderLine('Retry-After'));
            throw new LumoAuthRateLimitError($message, $code ?? 'RATE_LIMITED', $status, $body, $seconds);
        }
        if ($class !== null) {
            /** @var LumoAuthApiError $default */
            $default = new $class();
            throw new $class($message, $code ?? $default->errorCode, $status, $body);
        }
        $error = new LumoAuthApiError($message, $code ?? 'API_ERROR', $status, $body);
        if ($status >= 500) {
            $error->unavailableFor = self::retryAfterSeconds($response->getHeaderLine('Retry-After'));
        }

        throw $error;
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
