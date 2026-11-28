<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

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
     * @param array<string, mixed>|null $context @return array<string, mixed> `allowed`, `action`, `reason`, `audit_id`, …
     */
    public function ask(string $action, ?array $context = null): array
    {
        $body = ['action' => $action];
        if ($context) {
            $body['context'] = $context;
        }

        return (array) $this->http->call(Routes::AGENTS_ASK, json: $body);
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
    public function isAllowed(string $action, ?array $context = null): bool
    {
        return (bool) ($this->ask($action, $context)['allowed'] ?? false);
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
     * covered by a capability, or LumoAuth answers 400 `invalid_scope`.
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
    public function attest(string $agentId, string $attestationToken, ?array $scopes = null): array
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
        $answer = $this->http->call(Routes::AGENTS_ATTEST, ['agentId' => $agentId], json: $body, auth: false);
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
