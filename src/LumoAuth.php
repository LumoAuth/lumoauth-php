<?php

declare(strict_types=1);

namespace LumoAuth;

use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Http\HttpClient;
use LumoAuth\Resource\Abac;
use LumoAuth\Resource\Agents;
use LumoAuth\Resource\Approvals;
use LumoAuth\Resource\Auth;
use LumoAuth\Resource\Delegation;
use LumoAuth\Resource\Jit;
use LumoAuth\Resource\Mcp;
use LumoAuth\Resource\Permissions;
use LumoAuth\Resource\Poppy;
use LumoAuth\Resource\Zanzibar;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;

/**
 * The general-purpose LumoAuth client with resource namespaces — the same
 * shape as `LumoAuth` in Python, `createClient` in JS and `lumoauth.New` in Go.
 *
 *     $lumo = new LumoAuth(apiKey: 'lmk_…', orgId: 'acme-corp');
 *     if ($lumo->permissions->check('document.edit')) { … }
 *     $decision = $lumo->abac->check('document', 'read', 'doc-123');
 *
 * Every constructor argument falls back to an environment variable:
 *
 *     baseUrl      → LUMOAUTH_URL        (default https://app.lumoauth.dev)
 *     orgId        → LUMOAUTH_ORG_ID
 *     apiKey       → LUMOAUTH_API_KEY
 *     clientId     → LUMOAUTH_CLIENT_ID
 *     clientSecret → LUMOAUTH_CLIENT_SECRET
 *     customDomain → LUMOAUTH_CUSTOM_DOMAIN
 *
 * An explicit argument always wins. LumoAuth\Env lists the earlier names that are
 * still read when a `LUMOAUTH_` name is not set.
 *
 * With a custom domain (`customDomain: 'auth.acme.com'`) every request goes to
 * that domain, no path carries `/orgs/{orgId}`, and orgId is not needed. The
 * custom domain wins over baseUrl.
 *
 * The client ID and the client secret are the application's: the `poppy` namespace
 * authenticates with them (HTTP Basic), and so do the `auth` calls that need client
 * authentication when they get no ClientAuth (device authorization, pushed
 * authorization requests, CIBA, introspection). The API key is never sent to an
 * OAuth endpoint.
 *
 * Transport is PSR-18: pass your own client and PSR-17 factories, or let
 * php-http/discovery find them (Guzzle, Symfony HttpClient, …).
 */
final class LumoAuth
{
    public const DEFAULT_BASE_URL = 'https://app.lumoauth.dev';
    public const VERSION = '2.0.0';

    /** The address that every request goes to: the custom domain when one is set, otherwise the base URL. */
    public readonly string $baseUrl;
    public readonly ?string $orgId;
    /** The organization's custom domain as `https://host[:port]`, or null on the platform host. */
    public readonly ?string $customDomain;

    public readonly Auth $auth;
    public readonly Permissions $permissions;
    public readonly Zanzibar $zanzibar;
    public readonly Abac $abac;
    public readonly Agents $agents;
    public readonly Approvals $approvals;
    public readonly Jit $jit;
    public readonly Mcp $mcp;
    public readonly Poppy $poppy;
    public readonly Delegation $delegation;

    private readonly HttpClient $http;
    private mixed $api = null;

    /**
     * @param (callable(): ?string)|null $tokenProvider zero-argument callable returning a bearer token; when it yields one it wins over $apiKey
     * @param string|null $clientId     client ID of the application, for the `poppy` namespace and the client-authenticated `auth` calls
     * @param string|null $clientSecret its client secret (none for a public application)
     * @param string|null $customDomain the organization's own domain, as a host name or an https:// origin
     * @param (callable(): ?string)|null $traceparentProvider returns the W3C `traceparent` of the work in progress; the SDK
     *                                  calls it for each request and sends a valid answer (see LumoAuth\TraceContext)
     * @param (callable(float): void)|null $sleep waits between polls (tests pass a fake)
     * @param (callable(): float)|null     $clock seconds since the epoch (tests pass a fake)
     *
     * @throws LumoAuthConfigError when $customDomain has a path, a query, a fragment or credentials, or another scheme
     */
    public function __construct(
        ?string $apiKey = null,
        ?string $baseUrl = null,
        ?string $orgId = null,
        ?callable $tokenProvider = null,
        ?ClientInterface $httpClient = null,
        ?RequestFactoryInterface $requestFactory = null,
        ?StreamFactoryInterface $streamFactory = null,
        ?string $clientId = null,
        #[\SensitiveParameter]
        ?string $clientSecret = null,
        ?string $customDomain = null,
        ?callable $traceparentProvider = null,
        ?callable $sleep = null,
        ?callable $clock = null,
    ) {
        $customDomain = trim((string) $customDomain) !== '' ? $customDomain : Env::get('LUMOAUTH_CUSTOM_DOMAIN');
        $this->orgId = $orgId ?: Env::get('LUMOAUTH_ORG_ID');
        $apiKey = $apiKey ?: Env::get('LUMOAUTH_API_KEY');

        $this->http = new HttpClient(
            rtrim($baseUrl ?: (Env::get('LUMOAUTH_URL') ?? self::DEFAULT_BASE_URL), '/'),
            $this->orgId,
            $apiKey,
            $tokenProvider,
            $httpClient,
            $requestFactory,
            $streamFactory,
            $customDomain,
            $traceparentProvider,
        );
        $this->customDomain = $this->http->customDomain();
        $this->baseUrl = $this->http->baseUrl();
        $clientId = $clientId ?: Env::get('LUMOAUTH_CLIENT_ID');
        $clientSecret = $clientSecret ?: Env::get('LUMOAUTH_CLIENT_SECRET');

        $this->auth = new Auth($this->http, $clientId, $clientSecret, $sleep, $clock);
        $this->permissions = new Permissions($this->http);
        $this->zanzibar = new Zanzibar($this->http);
        $this->abac = new Abac($this->http);
        $this->agents = new Agents($this->http, $sleep, $clock);
        $this->approvals = new Approvals($this->http, $sleep, $clock);
        $this->jit = new Jit($this->http);
        $this->mcp = new Mcp($this->http);
        $this->poppy = new Poppy($this->http, $clientId, $clientSecret);
        $this->delegation = new Delegation($this->http);
    }

    /** The internal transport, for custom calls: `$lumo->http()->request('GET', $lumo->http()->orgPath('/documents'))`. */
    public function http(): HttpClient
    {
        return $this->http;
    }

    /**
     * The OAuth and OpenID Connect issuer of the organization: the `iss` that its
     * access tokens and ID tokens name. Use it when you verify a token with your own JWT
     * library. On a custom domain it is the bare domain. On the platform host it is
     * `<base URL>/orgs/<organization>/api/v1`.
     *
     * AAuth is different: its issuer keeps the platform form on a custom domain. Use
     * `AAuthClient::issuer()` for AAuth.
     *
     * @throws LumoAuthConfigError on the platform host without an orgId
     */
    public function issuer(): string
    {
        return $this->http->issuer();
    }

    /**
     * Escape hatch to the full generated REST surface (`lumoauth/api-client`):
     * a `LumoAuth\ApiClient\Configuration` carrying this client's base URL and
     * credential, ready for any generated API class.
     *
     *     $users = new \LumoAuth\ApiClient\Api\AdminUsersApi(null, $lumo->api());
     *
     * @return \LumoAuth\ApiClient\Configuration
     *
     * @throws LumoAuthConfigError when the generated client is not installed, or when this client has a custom domain
     */
    public function api(): object
    {
        if ($this->api !== null) {
            return $this->api;
        }
        $class = 'LumoAuth\\ApiClient\\Configuration';
        if ($this->customDomain !== null) {
            // Its paths carry /orgs/{orgId}, and a custom domain answers 404 to those.
            throw new LumoAuthConfigError('The generated client calls the platform address, and its paths carry /orgs/{orgId}. Use a LumoAuth client without customDomain for api().');
        }
        if (!class_exists($class)) {
            throw new LumoAuthConfigError('The generated client is not installed: composer require lumoauth/api-client');
        }
        $config = (new $class())->setHost($this->baseUrl);
        $token = $this->http->currentToken();
        if ($token !== null) {
            $config->setAccessToken($token);
        } elseif (($apiKey = $this->http->apiKey()) !== null) {
            $config->setApiKey('X-API-Key', $apiKey);
        }

        return $this->api = $config;
    }
}
