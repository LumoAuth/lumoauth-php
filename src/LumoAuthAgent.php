<?php

declare(strict_types=1);

namespace LumoAuth;

use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Jose\SigningKey;
use LumoAuth\OAuth\ClientAssertionSigner;
use LumoAuth\OAuth\ClientAuth;
use LumoAuth\OAuth\WorkloadGrant;
use LumoAuth\Resource\AgentMcpToolDecision;
use LumoAuth\Resource\Agents;
use LumoAuth\Resource\Approvals;
use LumoAuth\Resource\Delegation;
use LumoAuth\Resource\Jit;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;

/**
 * The client of one agent: it gets the agent's access token with the client credentials
 * grant (a secret, or a signed client assertion for a `private_key_jwt` agent), renews it
 * 60 seconds before it expires, and sends it on every call of its namespaces. With
 * `dpop` the token is bound to a key (RFC 9449) and every request carries a proof.
 *
 *     $agent = new LumoAuthAgent(clientId: 'agt_…', clientSecret: getenv('AGENT_CLIENT_SECRET'));
 *     if ($agent->isAllowed('refunds:issue', ['amount' => 40])) { … }
 *     $github = $agent->getConnectionToken('conn_…', userId: 'maya@example.com');
 *
 * Every argument falls back to an environment variable: `clientId` AGENT_CLIENT_ID,
 * `clientSecret` AGENT_CLIENT_SECRET, `privateKey` AGENT_PRIVATE_KEY (PEM), `keyId`
 * AGENT_KEY_ID, and LUMOAUTH_URL, LUMOAUTH_ORG_ID, LUMOAUTH_CUSTOM_DOMAIN as for LumoAuth.
 *
 * The token lives in this object. Under PHP-FPM that is one request, so each request
 * gets a new token; in a worker or a long-running process it is reused until it expires.
 */
final class LumoAuthAgent
{
    /** Seconds before `expires_in` ends at which the token is renewed. */
    public const TOKEN_REFRESH_BUFFER = 60;

    public readonly string $clientId;
    public readonly ?ClientAssertionSigner $assertionSigner;
    public readonly ?DpopProofSigner $dpop;
    /** The general client that carries the agent's token: `$agent->lumo->jit`, `->mcp`, … */
    public readonly LumoAuth $lumo;
    public readonly Agents $agents;
    public readonly Jit $jit;
    public readonly Approvals $approvals;
    public readonly Delegation $delegation;

    private readonly ?string $clientSecret;
    private ?string $accessToken = null;
    private string $tokenType = 'Bearer';
    private float $expiresAt = 0.0;
    /** @var list<string> */
    private array $tokenScopes = [];
    /** @var list<string>|null */
    private ?array $scopes;
    /** @var \Closure(): float */
    private readonly \Closure $clock;

    /**
     * @param ClientAssertionSigner|string|null $privateKey a `private_key_jwt` agent's signer or PEM private key;
     *                                                      it then authenticates without a secret
     * @param DpopProofSigner|SigningKey|bool|null $dpop    true generates an ES256 key; a key or signer uses that key
     * @param list<string>|null $scopes                     the scopes to ask for; default: every capability of the agent
     * @param (callable(): float)|null $clock
     *
     * @throws LumoAuthConfigError without a client ID, or without (or with both) a secret and a private key
     */
    public function __construct(
        ?string $clientId = null,
        #[\SensitiveParameter]
        ?string $clientSecret = null,
        #[\SensitiveParameter]
        ClientAssertionSigner|string|null $privateKey = null,
        ?string $keyId = null,
        DpopProofSigner|SigningKey|bool|null $dpop = null,
        ?string $baseUrl = null,
        ?string $orgId = null,
        ?string $customDomain = null,
        ?array $scopes = null,
        ?ClientInterface $httpClient = null,
        ?RequestFactoryInterface $requestFactory = null,
        ?StreamFactoryInterface $streamFactory = null,
        ?callable $clock = null,
    ) {
        $this->clientId = $clientId ?: (self::env('AGENT_CLIENT_ID') ?? '');
        $privateKey ??= self::env('AGENT_PRIVATE_KEY');
        $keyId ??= self::env('AGENT_KEY_ID');
        $this->assertionSigner = is_string($privateKey) ? ClientAssertionSigner::fromPem($privateKey, $keyId) : $privateKey;
        // A private_key_jwt agent has no secret: an AGENT_CLIENT_SECRET left in the
        // environment must not become a second method.
        $this->clientSecret = $clientSecret ?: ($this->assertionSigner === null ? self::env('AGENT_CLIENT_SECRET') : null);
        if ($this->clientId === '' || ($this->clientSecret === null && $this->assertionSigner === null)) {
            throw new LumoAuthConfigError('Agent credentials required: set AGENT_CLIENT_ID and AGENT_CLIENT_SECRET (or AGENT_PRIVATE_KEY for a private key JWT agent), or pass clientId with clientSecret or privateKey.');
        }
        if ($this->clientSecret !== null && $this->assertionSigner !== null && $clientSecret !== null) {
            throw new LumoAuthConfigError('Pass clientSecret or privateKey, not both: an agent authenticates with one method.');
        }
        $this->dpop = match (true) {
            $dpop === true => DpopProofSigner::generate(),
            $dpop instanceof SigningKey => new DpopProofSigner($dpop),
            $dpop instanceof DpopProofSigner => $dpop,
            default => null,
        };
        $this->scopes = $scopes;
        $this->clock = $clock === null ? static fn (): float => microtime(true) : \Closure::fromCallable($clock);
        $this->lumo = new LumoAuth(
            baseUrl: $baseUrl,
            orgId: $orgId,
            tokenProvider: fn (): string => $this->accessToken(),
            httpClient: $httpClient,
            requestFactory: $requestFactory,
            streamFactory: $streamFactory,
            customDomain: $customDomain,
        );
        $this->agents = $this->lumo->agents;
        $this->jit = $this->lumo->jit;
        $this->approvals = $this->lumo->approvals;
        $this->delegation = $this->lumo->delegation;
    }

    /**
     * Get a new access token now (the client credentials grant).
     *
     * @param list<string>|null $scopes fewer scopes than the agent's capabilities; null keeps the earlier choice
     * @return array<string, mixed> the token response (do not log it)
     */
    public function authenticate(?array $scopes = null): array
    {
        if ($scopes !== null) {
            $this->scopes = $scopes;
        }
        $auth = $this->assertionSigner !== null
            ? ClientAuth::privateKeyJwt($this->clientId, $this->assertionSigner)
            : ClientAuth::secretPost($this->clientId, (string) $this->clientSecret);
        $tokens = $this->lumo->auth->clientCredentials($this->clientId, scopes: $this->scopes, clientAuth: $auth, dpop: $this->dpop);
        if (!is_string($tokens['access_token'] ?? null) || $tokens['access_token'] === '') {
            throw new LumoAuthConfigError('LumoAuth answered the client credentials grant without an access token.');
        }
        $this->accessToken = $tokens['access_token'];
        $this->tokenType = is_string($tokens['token_type'] ?? null) ? $tokens['token_type'] : 'Bearer';
        $this->tokenScopes = is_string($tokens['scope'] ?? null) ? array_values(array_filter(explode(' ', $tokens['scope']))) : [];
        $expiresIn = is_numeric($tokens['expires_in'] ?? null) ? (float) $tokens['expires_in'] : 3600.0;
        $this->expiresAt = ($this->clock)() + $expiresIn - self::TOKEN_REFRESH_BUFFER;
        // A DPoP-bound token travels as `Authorization: DPoP` with a proof on every request;
        // a Bearer answer keeps the plain bearer scheme.
        $this->lumo->http()->useDpop($this->dpop !== null && strcasecmp($this->tokenType, 'DPoP') === 0 ? $this->dpop : null);

        return $tokens;
    }

    /** The current access token, renewed when it expires within 60 seconds. */
    public function accessToken(): string
    {
        if ($this->accessToken === null || ($this->clock)() >= $this->expiresAt) {
            $this->authenticate();
        }

        return (string) $this->accessToken;
    }

    /** `Bearer`, or `DPoP` when the token is DPoP-bound. */
    public function tokenType(): string
    {
        return $this->tokenType;
    }

    /** @return list<string> the scopes of the current token */
    public function tokenScopes(): array
    {
        return $this->tokenScopes;
    }

    /**
     * Ask whether the agent may perform $action now (capabilities, policies, budget).
     *
     * @param array<string, mixed>|null $context
     * @return array<string, mixed>
     */
    public function ask(string $action, ?array $context = null, ?string $traceparent = null): array
    {
        return $this->agents->ask($action, $context, $traceparent);
    }

    /** @param array<string, mixed>|null $context */
    public function isAllowed(string $action, ?array $context = null, ?string $traceparent = null): bool
    {
        return $this->agents->isAllowed($action, $context, $traceparent);
    }

    /** @return array<string, mixed> the agent's identity, capabilities and budget (userinfo) */
    public function info(): array
    {
        return $this->agents->info();
    }

    /** @return list<string> */
    public function capabilities(): array
    {
        return $this->agents->capabilities();
    }

    /**
     * Whether the agent's capabilities cover $capability, matched as LumoAuth does
     * (`invoices:*` covers `invoices:read`). A local check of the registration; the Ask
     * API (ask(), isAllowed()) also applies policies and the budget.
     */
    public function hasCapability(string $capability): bool
    {
        return Capabilities::anyCovers($this->capabilities(), $capability);
    }

    /** @return array<string, mixed> the budget policy with its window usage and `exhausted` */
    public function budget(): array
    {
        return $this->agents->budget();
    }

    public function isBudgetExhausted(): bool
    {
        return ($this->budget()['exhausted'] ?? false) === true;
    }

    /** @return array{recorded: array{tokens: int, cost_usd: float}, budget: array<string, mixed>} */
    public function reportUsage(int $tokens = 0, float $costUsd = 0.0): array
    {
        return $this->agents->reportUsage($tokens, $costUsd);
    }

    public function authorizeMcpTool(string $serverId, string $tool): AgentMcpToolDecision
    {
        return $this->agents->authorizeMcpTool($serverId, $tool);
    }

    /**
     * A token for one MCP server (RFC 8693 exchange of the agent's token, `resource` =
     * the server's URL). With DPoP the token is DPoP-bound: send it with
     * dpopHeaders($method, $url, $token['access_token']).
     *
     * @return array<string, mixed> `access_token`, `token_type`, `expires_in`, `scope`
     */
    public function getMcpToken(string $resource): array
    {
        return $this->lumo->mcp->exchange($resource, $this->accessToken(), $this->dpop);
    }

    /**
     * Ask LumoAuth for a Workload Authorization Grant that names this agent at another
     * authorization server. The organization lists that server under Agents › Agent
     * platforms and names the agents that get a grant for it. Present the grant at the
     * server's token endpoint to get an access token there:
     *
     *     $grant = $agent->requestWorkloadGrant('https://auth.tickets.example');
     *     $token = $agent->redeemWorkloadGrant($grant, 'https://tickets.example/mcp', tokenEndpoint: 'https://auth.tickets.example/oauth/token');
     *
     * The agent signs in first when it holds no token. Use the token that authenticate()
     * gets without scopes: LumoAuth refuses a scope-narrowed agent token here. A grant
     * is valid for minutes and is used once, so request one each time a token is needed.
     * When the agent's token is DPoP-bound, the request carries a proof of its key.
     *
     * @param string $audience the issuer identifier of the other authorization server, exactly as it is listed (a trailing slash counts)
     * @param list<string>|string|null $scopes some of the scopes that are listed for that server; without it the grant carries all of them
     *
     * @throws LumoAuthValidationError before any request for an empty $audience, and for an answer that is not a grant
     * @throws \LumoAuth\Error\LumoAuthApiError when the agent cannot sign in, or LumoAuth refuses (`invalid_target`, `invalid_scope`, `invalid_grant`, `budget_exceeded`)
     */
    public function requestWorkloadGrant(string $audience, array|string|null $scopes = null): WorkloadGrant
    {
        if ($audience === '') {
            throw new LumoAuthValidationError('audience is required: the issuer identifier of the authorization server.');
        }
        // Signs in when needed, which also sets the token type.
        $token = $this->accessToken();
        // A DPoP-bound agent token is accepted only with a proof of its key.
        $dpop = $this->dpop !== null && strcasecmp($this->tokenType, DpopProofSigner::SCHEME) === 0 ? $this->dpop : null;

        return $this->lumo->auth->requestWorkloadGrant($token, $audience, $scopes, dpop: $dpop);
    }

    /**
     * Present a Workload Authorization Grant at a token endpoint and get an access token
     * for $resource: the same call as Auth::redeemWorkloadGrant(). The grant is the only
     * credential, so the agent's own token and secret are not sent. When the agent was
     * created with `dpop`, the request carries a DPoP proof and the issued token is
     * bound to the agent's key: check `token_type` in the answer, and send the token
     * with dpopHeaders() when it is `DPoP`.
     *
     * @param WorkloadGrant|string $assertion the grant from requestWorkloadGrant()
     * @param string $resource the one API or MCP server that the token is for (RFC 8707)
     * @param list<string>|string|null $scopes narrows what the authorization server would give
     * @param string|null $tokenEndpoint the token endpoint of the authorization server that the grant is for (absolute https);
     *                                   without it, the token endpoint of this agent's own organization
     * @return array<string, mixed> the token response: `access_token`, `token_type`, `expires_in`, `scope`; never a refresh token
     *
     * @throws LumoAuthValidationError before any request for an empty grant or resource, and for a $tokenEndpoint that is not acceptable
     */
    public function redeemWorkloadGrant(#[\SensitiveParameter] WorkloadGrant|string $assertion, string $resource, array|string|null $scopes = null, ?string $tokenEndpoint = null): array
    {
        return $this->lumo->auth->redeemWorkloadGrant($assertion, $resource, $scopes, $this->dpop, $tokenEndpoint);
    }

    /** @return list<array<string, mixed>> the token vault connections that this agent may use */
    public function listConnections(): array
    {
        return $this->agents->listConnections();
    }

    /**
     * A live token of the third-party service behind a vault connection. Never log it.
     *
     * @return array{access_token: string, token_type: string, expires_at: ?string, scopes: list<string>}
     */
    public function getConnectionToken(string $connectionId, ?string $userId = null): array
    {
        return $this->agents->getConnectionToken($connectionId, $userId);
    }

    /** A new single-use client assertion of this agent (aud = the issuer). */
    public function clientAssertion(): string
    {
        if ($this->assertionSigner === null) {
            throw new LumoAuthConfigError('This agent signs no client assertions: create it with privateKey.');
        }

        return $this->assertionSigner->create($this->clientId, $this->lumo->issuer());
    }

    /**
     * `Authorization: DPoP <token>` and a new `DPoP` proof for one request to another
     * server (an MCP server, an API). Without $accessToken the agent's own token is used.
     *
     * @return array<string, string>
     */
    public function dpopHeaders(string $method, string $url, ?string $accessToken = null): array
    {
        if ($this->dpop === null) {
            throw new LumoAuthConfigError('DPoP is not on for this agent: create it with dpop: true or a key.');
        }

        return $this->dpop->headers($method, $url, $accessToken ?? $this->accessToken());
    }

    private static function env(string $name): ?string
    {
        $v = getenv($name);
        if ($v === false || $v === '') {
            $v = $_ENV[$name] ?? $_SERVER[$name] ?? null;
        }

        return is_string($v) && $v !== '' ? $v : null;
    }
}
