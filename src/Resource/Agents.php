<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Enrollment\EnrollmentPoll;
use LumoAuth\Enrollment\EnrollmentStart;
use LumoAuth\Enrollment\EnrollmentStore;
use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthApprovalDeniedError;
use LumoAuth\Error\LumoAuthApprovalTimeoutError;
use LumoAuth\Error\LumoAuthNetworkError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Env;
use LumoAuth\Http\HttpClient;
use LumoAuth\Input;
use LumoAuth\Jose\Jwk;
use LumoAuth\Jose\SigningKey;
use LumoAuth\Routes;
use LumoAuth\TraceContext;

/**
 * Agent identity: the Ask API (preflight authorization), self-info, registration,
 * enrollment by code and tool-call receipts.
 */
final class Agents
{
    /** The most receipts that one request of reportToolCalls() holds. */
    public const RECEIPTS_PER_REQUEST = 50;

    /** @var \Closure(float): void */
    private readonly \Closure $sleep;
    /** @var \Closure(): float */
    private readonly \Closure $clock;

    /**
     * @param (callable(float): void)|null $sleep waits between polls (tests pass a fake)
     * @param (callable(): float)|null     $clock seconds since the epoch (tests pass a fake)
     */
    public function __construct(private readonly HttpClient $http, ?callable $sleep = null, ?callable $clock = null)
    {
        $this->sleep = $sleep === null
            ? static function (float $seconds): void { usleep((int) max(0, $seconds * 1_000_000)); }
            : \Closure::fromCallable($sleep);
        $this->clock = $clock === null ? static fn (): float => microtime(true) : \Closure::fromCallable($clock);
    }

    /**
     * Ask whether the caller may perform $action. In $context, `ip`, `userAgent`,
     * `requestMethod` and `requestPath` always describe the request LumoAuth received;
     * values you pass under those names are kept under `pep` (the same rule as ABAC).
     *
     * The answer is LumoAuth's. Read it with `($answer['allowed'] ?? null) === true`, or
     * call isAllowed(): only the boolean true means "allowed".
     *
     * Every request carries a `traceparent` header (LumoAuth\TraceContext), so the
     * audit entries of the decision hold a trace ID. $traceparent (W3C Trace Context,
     * `00-<trace id>-<span id>-<flags>`) names the trace for this one call. A value
     * that is not valid is not sent: the SDK then takes the value of the client's
     * provider, of the OpenTelemetry span, or starts a trace.
     *
     * @param array<string, mixed>|null $context @return array<string, mixed> `allowed`, `action`, `reason`, `audit_id`, …
     */
    public function ask(string $action, ?array $context = null, ?string $traceparent = null): array
    {
        $body = ['action' => $action];
        if ($context) {
            $body['context'] = $context;
        }
        $traceparent = TraceContext::normalize($traceparent);
        $headers = $traceparent !== null ? [TraceContext::HEADER => $traceparent] : [];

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

    /**
     * True only when LumoAuth answered with `allowed` as the boolean true. An answer
     * without `allowed`, or with a value of another type, is false. A failed call
     * throws: it is never read as "allowed".
     *
     * @param array<string, mixed>|null $context
     */
    public function isAllowed(string $action, ?array $context = null, ?string $traceparent = null): bool
    {
        return ($this->ask($action, $context, $traceparent)['allowed'] ?? null) === true;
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
        $body = json_encode(Input::given($userId, 'userId') !== null ? ['user_id' => $userId] : new \stdClass(), JSON_THROW_ON_ERROR);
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
     * @param string $tool     the tool name, at most 80 bytes of UTF-8 text, without `/`, `:`, `#` or `*`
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
    public function attest(?string $agentId, #[\SensitiveParameter] string $attestationToken, ?array $scopes = null, ?DpopProofSigner $dpop = null): array
    {
        // Null or an empty string: the agent ID of the environment.
        $agentId = Input::given($agentId, 'agentId') ?? (string) Env::get('LUMOAUTH_AGENT_ID');
        if (trim($agentId) === '') {
            throw new LumoAuthValidationError('agentId is required: pass it, or set LUMOAUTH_AGENT_ID.');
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

    /**
     * Tell LumoAuth which tool calls the agent made and how each was decided, so that
     * the audit log holds one entry for each call. A receipt never holds arguments or
     * results (ToolCallReceipt). Nothing is reported unless you call this.
     *
     * A list of more than 50 receipts goes out as several requests of at most 50, in
     * order. The call does not retry and does not queue. An empty list makes no request.
     *
     * @param list<ToolCallReceipt|array<string, mixed>> $receipts receipts, or arrays for ToolCallReceipt::fromArray()
     * @return int the number of receipts that LumoAuth recorded
     *
     * @throws LumoAuthValidationError before any request for a receipt that is not valid
     */
    public function reportToolCalls(array $receipts): int
    {
        $calls = [];
        foreach ($receipts as $receipt) {
            if (is_array($receipt)) {
                $receipt = ToolCallReceipt::fromArray($receipt);
            }
            if (!$receipt instanceof ToolCallReceipt) {
                throw new LumoAuthValidationError('Each receipt is a ToolCallReceipt or an array of its fields.');
            }
            $calls[] = $receipt->toArray();
        }
        if ($calls === []) {
            return 0;
        }

        return (int) $this->http->traced(function () use ($calls): int {
            $recorded = 0;
            foreach (array_chunk($calls, self::RECEIPTS_PER_REQUEST) as $chunk) {
                $answer = $this->http->call(Routes::AGENTS_REPORT_TOOL_CALLS, json: ['calls' => $chunk]);
                $recorded += is_array($answer) && is_int($answer['recorded'] ?? null) ? $answer['recorded'] : 0;
            }

            return $recorded;
        });
    }

    /**
     * Start an enrollment by code: send the public key of $key and the capabilities
     * that the agent asks for. The request carries no credential. Show the answer's
     * `verificationUri`, `userCode` and `keyFingerprint` to a person, and poll with
     * pollEnrollment(). LumoAuthAgent::enroll() does all of it in one call.
     *
     * $key must be a new P-256 key (SigningKey::generate('ES256')), or its public JWK
     * (`kty`, `crv`, `x`, `y`). Only the public part is sent. Keep the key: the agent
     * signs in with it after the approval.
     *
     * @param SigningKey|array<string, mixed> $key
     * @param list<string|array{scope: string, risk?: string, label?: string, checked?: bool}> $capabilities
     *                                    each `<resource>:<action>`; a plain string is sent with risk `read`, itself as the label, and ticked
     * @param string|null $name      what the approver sees; default `<program name> on <machine name>`
     * @param string|null $hostLabel default: the machine name
     * @param string      $host      `other`, or `openclaw` or `hermes`
     * @param bool        $delegation ask that the agent may act for users
     *
     * @throws LumoAuthValidationError before any request for capabilities that are not valid, and when LumoAuth
     *                                 did not register the key that this machine holds
     */
    public function startEnrollment(SigningKey|array $key, array $capabilities, ?string $name = null, ?string $hostLabel = null, string $host = 'other', bool $delegation = false): EnrollmentStart
    {
        $jwk = $key instanceof SigningKey ? $key->publicJwk() : $key;
        if (($jwk['kty'] ?? null) !== 'EC' || ($jwk['crv'] ?? null) !== 'P-256' || !is_string($jwk['x'] ?? null) || !is_string($jwk['y'] ?? null)) {
            throw new LumoAuthValidationError('An enrollment needs a P-256 key: SigningKey::generate(\'ES256\').');
        }
        if (!in_array($host, ['other', 'openclaw', 'hermes'], true)) {
            throw new LumoAuthValidationError('host is other, openclaw or hermes.');
        }
        $thumbprint = Jwk::thumbprint(['kty' => 'EC', 'crv' => 'P-256', 'x' => $jwk['x'], 'y' => $jwk['y']]);
        $machine = (string) (gethostname() ?: 'this machine');
        $program = basename((string) ($_SERVER['SCRIPT_NAME'] ?? $_SERVER['argv'][0] ?? 'php')) ?: 'php';
        $body = [
            'name' => self::cut($name !== null && $name !== '' ? $name : $program . ' on ' . $machine),
            'host' => $host,
            'host_label' => self::cut($hostLabel !== null && $hostLabel !== '' ? $hostLabel : $machine),
            'jwks' => ['keys' => [[
                // The public members only: a private member (d) never leaves the machine.
                'kty' => 'EC', 'crv' => 'P-256', 'x' => (string) $jwk['x'], 'y' => (string) $jwk['y'],
                'kid' => $thumbprint, 'use' => 'sig', 'alg' => 'ES256',
            ]]],
            'capabilities' => self::enrollmentCapabilities($capabilities),
            'delegation' => $delegation,
        ];
        $answer = $this->http->call(Routes::AGENTS_START_ENROLLMENT, json: $body, auth: false);
        foreach (['enrollment_code', 'user_code', 'verification_uri', 'key_fingerprint'] as $member) {
            if (!is_array($answer) || !is_string($answer[$member] ?? null) || $answer[$member] === '') {
                // Never the answer in the message: it holds the enrollment code.
                throw new LumoAuthValidationError(sprintf('Unexpected answer to the start of an enrollment: no %s.', $member));
            }
        }
        if (!hash_equals(EnrollmentStore::fingerprint($thumbprint), $answer['key_fingerprint'])) {
            throw new LumoAuthValidationError('LumoAuth did not register the key that this machine holds: the key fingerprint of the answer is another one. The enrollment was stopped.');
        }
        $number = static fn (mixed $value, int $default): int => is_int($value) && $value > 0 ? $value : $default;

        return new EnrollmentStart(
            $answer['enrollment_code'],
            $answer['user_code'],
            $answer['verification_uri'],
            is_string($answer['verification_uri_complete'] ?? null) ? $answer['verification_uri_complete'] : $answer['verification_uri'],
            $answer['key_fingerprint'],
            $number($answer['expires_in'] ?? null, 900),
            $number($answer['interval'] ?? null, 5),
            is_int($answer['pre_ticked'] ?? null) ? $answer['pre_ticked'] : null,
        );
    }

    /**
     * One poll of an enrollment. The request carries no credential.
     *
     * While nobody has answered, the result is pending (`slowDown` true: add 5 seconds
     * to the interval). After the approval the result holds the agent. LumoAuth gives
     * it once, so store it before anything else.
     *
     * @param EnrollmentStart|string $enrollment the answer of startEnrollment(), or its enrollment code
     *
     * @throws LumoAuthApprovalDeniedError  the person denied the enrollment
     * @throws LumoAuthApprovalTimeoutError the code expired
     * @throws LumoAuthValidationError      for an answer without `agent_id`, `issuer` or `token_endpoint`
     */
    public function pollEnrollment(#[\SensitiveParameter] EnrollmentStart|string $enrollment): EnrollmentPoll
    {
        $code = $enrollment instanceof EnrollmentStart ? $enrollment->enrollmentCode() : $enrollment;
        if ($code === '') {
            throw new LumoAuthValidationError('The enrollment code is required.');
        }
        try {
            $answer = $this->http->call(Routes::AGENTS_POLL_ENROLLMENT, json: ['enrollment_code' => $code], auth: false);
        } catch (LumoAuthApiError $e) {
            if ($e->statusCode !== 400) {
                throw $e;
            }
            switch ($e->errorCode) {
                case 'authorization_pending':
                    return new EnrollmentPoll(true);
                case 'slow_down':
                    return new EnrollmentPoll(true, true);
                case 'access_denied':
                    throw new LumoAuthApprovalDeniedError('The enrollment was denied.');
                case 'expired_token':
                    throw new LumoAuthApprovalTimeoutError('The enrollment code expired before a person approved it.');
                default:
                    throw $e;
            }
        }
        foreach (['agent_id', 'issuer', 'token_endpoint'] as $member) {
            if (!is_array($answer) || !is_string($answer[$member] ?? null) || $answer[$member] === '') {
                throw new LumoAuthValidationError(sprintf('Unexpected answer to the enrollment: no %s. Nothing was stored.', $member));
            }
        }

        return new EnrollmentPoll(false, false, $answer);
    }

    /**
     * Poll an enrollment until a person answers, no faster than the interval of the
     * start answer. A transport error is not an answer: the next poll follows at the
     * interval. The wait ends with LumoAuthApprovalTimeoutError after `expiresIn` seconds.
     *
     * @return array<string, mixed> the result of the enrollment: `agent_id`, `issuer`, `token_endpoint`, …
     */
    public function waitForEnrollment(EnrollmentStart $start): array
    {
        return $this->http->traced(function () use ($start): array {
            $interval = (float) max(1, $start->interval);
            $deadline = ($this->clock)() + $start->expiresIn;
            while (true) {
                if (($this->clock)() + $interval > $deadline) {
                    throw new LumoAuthApprovalTimeoutError('Nobody approved the enrollment before the code expired.');
                }
                ($this->sleep)($interval);
                try {
                    $poll = $this->pollEnrollment($start);
                } catch (LumoAuthNetworkError) {
                    // A refused connection changes nothing at LumoAuth: poll again at the interval.
                    continue;
                }
                if (!$poll->pending) {
                    return (array) $poll->result;
                }
                if ($poll->slowDown) {
                    $interval += 5.0;
                }
            }
        });
    }

    /**
     * @param list<mixed> $capabilities
     * @return list<array{scope: string, risk: string, label: string, checked: bool}>
     */
    private static function enrollmentCapabilities(array $capabilities): array
    {
        if ($capabilities === [] || count($capabilities) > 200) {
            throw new LumoAuthValidationError('An enrollment asks for 1 to 200 capabilities.');
        }
        $out = [];
        $seen = [];
        foreach ($capabilities as $capability) {
            if (is_string($capability)) {
                $capability = ['scope' => $capability];
            }
            $scope = is_array($capability) ? ($capability['scope'] ?? null) : null;
            if (!is_string($scope) || $scope === '') {
                throw new LumoAuthValidationError('Each capability is a string, or an array with scope, risk, label and checked.');
            }
            // The scope is written <resource>:<action>. The dot form is refused by LumoAuth.
            if (preg_match('/\A[\x21\x23-\x5B\x5D-\x7E]+\z/', $scope) !== 1 || (str_contains($scope, '.') && !str_contains($scope, ':'))) {
                throw new LumoAuthValidationError(sprintf('The capability "%s" is not written <resource>:<action>, such as invoices:read.', $scope));
            }
            if (isset($seen[$scope])) {
                throw new LumoAuthValidationError(sprintf('The capability "%s" is listed twice.', $scope));
            }
            $seen[$scope] = true;
            $out[] = [
                'scope' => $scope,
                'risk' => is_string($capability['risk'] ?? null) && $capability['risk'] !== '' ? $capability['risk'] : 'read',
                'label' => is_string($capability['label'] ?? null) && $capability['label'] !== '' ? $capability['label'] : $scope,
                'checked' => is_bool($capability['checked'] ?? null) ? $capability['checked'] : true,
            ];
        }

        return $out;
    }

    private static function cut(string $text): string
    {
        return function_exists('mb_substr') ? mb_substr($text, 0, 100) : substr($text, 0, 100);
    }
}
