<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Http\HttpClient;
use LumoAuth\Routes;

/** Agent identity: the Ask API (preflight authorization), self-info, registration. */
final class Agents
{
    public function __construct(private readonly HttpClient $http)
    {
    }

    /**
     * Ask whether the caller may perform $action. In $context, `ip`, `userAgent`,
     * `requestMethod` and `requestPath` always describe the request LumoAuth received;
     * values you pass under those names are kept under `pep` (the same rule as ABAC).
     *
     * $traceparent (W3C Trace Context, `00-<trace id>-<span id>-<flags>`) is sent as the
     * `traceparent` header, so the decision's audit entries carry the trace ID of your
     * span. LumoAuth checks the value and keeps only the trace ID.
     *
     * @param array<string, mixed>|null $context @return array<string, mixed> `allowed`, `action`, `reason`, `audit_id`, …
     */
    public function ask(string $action, ?array $context = null, ?string $traceparent = null): array
    {
        $body = ['action' => $action];
        if ($context) {
            $body['context'] = $context;
        }
        $headers = $traceparent !== null && $traceparent !== '' ? ['traceparent' => $traceparent] : [];

        return (array) $this->http->call(Routes::AGENTS_ASK, json: $body, headers: $headers);
    }

    /**
     * Report the model tokens and cost that the agent used.
     *
     * LumoAuth does not see the agent's model calls, so token and cost limits
     * (`max_tokens_per_day`, `max_cost_per_month_usd`, …) count only the usage
     * reported here. Report after each model call, or batch a few. The report
     * is not a metered call and is accepted when the budget is spent;
     * `$result['budget']['exhausted']` says whether it is. Agent credentials only.
     *
     * @return array{recorded: array{tokens: int, cost_usd: float}, budget: array<string, mixed>}
     */
    public function reportUsage(int $tokens = 0, float $costUsd = 0.0): array
    {
        if ($tokens < 0) {
            throw new LumoAuthValidationError('tokens must not be negative.');
        }
        if ($costUsd < 0 || !is_finite($costUsd)) {
            throw new LumoAuthValidationError('costUsd must be a non-negative number.');
        }
        if ($tokens === 0 && $costUsd === 0.0) {
            throw new LumoAuthValidationError('Report tokens or costUsd greater than zero.');
        }

        /** @var array{recorded: array{tokens: int, cost_usd: float}, budget: array<string, mixed>} */
        return (array) $this->http->call(Routes::AGENTS_REPORT_USAGE, json: ['tokens' => $tokens, 'cost_usd' => $costUsd]);
    }

    /** @param array<string, mixed>|null $context */
    public function isAllowed(string $action, ?array $context = null, ?string $traceparent = null): bool
    {
        return (bool) ($this->ask($action, $context, $traceparent)['allowed'] ?? false);
    }

    /**
     * Token vault: the outbound connections (Google, GitHub, Slack, …) that this agent may
     * use, with their grant status. No secret is in the answer. Agent credentials only.
     *
     * @return list<array<string, mixed>> `connection_id`, `name`, `provider`, `provider_label`, `grant_mode`,
     *         `scopes`, `user_delegated`, `machine_grant_status`, `linked_users`
     */
    public function listConnections(): array
    {
        $answer = $this->http->call(Routes::AGENTS_LIST_CONNECTIONS);
        foreach (['connections', 'data'] as $key) {
            if (is_array($answer) && is_array($answer[$key] ?? null)) {
                return array_values($answer[$key]);
            }
        }

        return [];
    }

    /**
     * Token vault: a live access token of the third-party service behind a connection,
     * refreshed by LumoAuth when needed. For a connection that people link their own
     * account to, name the person with $userId (their LumoAuth user ID or e-mail
     * address): LumoAuth answers only when that person allowed this agent on their grant
     * and the agent may act for users. Use the token at once and never log it; ask
     * again when it expires.
     *
     * @return array{access_token: string, token_type: string, expires_at: ?string, scopes: list<string>}
     *
     * @throws \LumoAuth\Error\LumoAuthNotFoundError `grant_not_found` (nobody linked an account, or the person is unknown),
     *         `connection_not_found`
     * @throws \LumoAuth\Error\LumoAuthPermissionDeniedError `agent_not_allowed`, `delegation_not_allowed`,
     *         `delegation_not_permitted`, `connection_disabled`, `insufficient_scope` (a narrowed token)
     * @throws \LumoAuth\Error\LumoAuthApiError 409 `grant_revoked`, `grant_expired`, `refresh_failed`
     */
    public function getConnectionToken(string $connectionId, ?string $userId = null): array
    {
        if (trim($connectionId) === '') {
            throw new LumoAuthValidationError('connectionId is required.');
        }
        [$method, $path] = $this->http->route(Routes::AGENTS_GET_CONNECTION_TOKEN, ['connectionId' => $connectionId]);
        $body = json_encode($userId !== null && $userId !== '' ? ['user_id' => $userId] : new \stdClass(), JSON_THROW_ON_ERROR);
        $answer = $this->http->request($method, $path, headers: ['Content-Type' => 'application/json'], rawBody: $body);
        if (!is_array($answer) || !is_string($answer['access_token'] ?? null)) {
            throw new LumoAuthValidationError('Unexpected token vault response: no access_token.');
        }

        /** @var array{access_token: string, token_type: string, expires_at: ?string, scopes: list<string>} */
        return $answer;
    }

    /**
     * The caller's identity, capabilities and workspace. For an agent credential,
     * `capabilities` are the agent's capability roles. A user access token without
     * the `authz:read` scope gets an empty `capabilities` list.
     *
     * @return array<string, mixed>
     */
    public function me(): array
    {
        return (array) $this->http->call(Routes::AGENTS_ME);
    }

    /**
     * Ask whether this agent may run one tool on a registered MCP server. Call it with
     * the agent's own credential (an agent access token or an `agk_` key).
     *
     * A 403 whose body has `"allowed": false` is a deny decision: the method returns it
     * with `allowed` false and does not throw. Other errors throw as usual. An unknown
     * or inactive server throws LumoAuthNotFoundError (`unknown_server`).
     *
     * @param string $serverId the registered MCP server ID (`mcp_…`), not the resource URI
     * @param string $tool     the tool name, at most 80 characters, without `/`, `:`, `#` or `*`
     *
     * @throws \LumoAuth\Error\LumoAuthValidationError before any request when an argument is invalid
     */
    public function authorizeMcpTool(string $serverId, string $tool): AgentMcpToolDecision
    {
        Mcp::assertServerAndTool($serverId, $tool);
        $body = $this->http->callDecision(Routes::AGENTS_AUTHORIZE_MCP_TOOL, [], ['server_id' => $serverId, 'tool' => $tool]);

        return AgentMcpToolDecision::fromArray($body, $serverId, $tool);
    }

    /**
     * Workload attestation: exchange the workload's OIDC token for a short-lived
     * access token of the agent. The runtime (GitHub Actions, AWS, Azure, Google
     * Cloud, Kubernetes, SPIFFE) gives the workload the token, and LumoAuth checks
     * it against the identity registered on the agent. The request sends no
     * credential of this client: the OIDC token is the proof. LumoAuth accepts each
     * OIDC token once, so fetch a new one for every call.
     *
     * $scopes asks for fewer values than the agent's capabilities; each must be
     * covered by a capability, or LumoAuth answers 400 `invalid_scope`. $dpop sends a
     * DPoP proof (one retry for a server nonce), and LumoAuth then binds the token to
     * that key (`token_type: DPoP`).
     *
     * @param list<string>|null $scopes
     * @return array<string, mixed> `access_token`, `token_type`, `expires_in`, `scope`
     *         (left out when none was issued) and `identity` (`provider`, `subject`, `issuer`, …)
     *
     * @throws LumoAuthValidationError before any request for an empty argument, and for an answer without a token
     * @throws \LumoAuth\Error\LumoAuthAuthenticationError 401 `attestation_rejected` (the same answer for an
     *         unknown agent, an inactive agent and a token that failed verification)
     * @throws \LumoAuth\Error\LumoAuthBudgetExceededError 429 `budget_exceeded`
     */
    public function attest(string $agentId, string $attestationToken, ?array $scopes = null, ?DpopProofSigner $dpop = null): array
    {
        if (trim($agentId) === '') {
            throw new LumoAuthValidationError('agentId is required.');
        }
        if (trim($attestationToken) === '') {
            throw new LumoAuthValidationError('attestationToken is required.');
        }
        $body = ['attestation_token' => $attestationToken];
        $values = array_values(array_filter($scopes ?? [], static fn ($s): bool => is_string($s) && $s !== ''));
        if ($values !== []) {
            $body['scope'] = implode(' ', $values);
        }
        $answer = $this->http->call(Routes::AGENTS_ATTEST, ['agentId' => $agentId], json: $body, auth: false, dpop: $dpop);
        if (!is_array($answer) || !is_string($answer['access_token'] ?? null)) {
            throw new LumoAuthValidationError('Unexpected attestation response: no access_token.');
        }

        return $answer;
    }

    /** @param list<string>|null $capabilities @return array<string, mixed> */
    public function register(string $name, string $clientId, ?string $description = null, ?array $capabilities = null, ?string $jwksUri = null): array
    {
        $body = ['client_id' => $clientId, 'name' => $name];
        if ($description) {
            $body['description'] = $description;
        }
        if ($capabilities) {
            $body['capabilities'] = array_values($capabilities);
        }
        if ($jwksUri) {
            $body['jwks_uri'] = $jwksUri;
        }

        return (array) $this->http->call(Routes::AGENTS_REGISTER, json: $body);
    }

    /** UserInfo for the agent credential. @return array<string, mixed> */
    public function info(): array
    {
        return (array) $this->http->call(Routes::OAUTH_USERINFO);
    }

    /** @return list<string> */
    public function capabilities(): array
    {
        $caps = $this->info()['capabilities'] ?? [];

        return is_array($caps) ? array_values(array_filter($caps, 'is_string')) : [];
    }

    /** @return array<string, mixed> */
    public function budget(): array
    {
        $b = $this->info()['budget_policy'] ?? null;

        return is_array($b) ? $b : [];
    }
}
