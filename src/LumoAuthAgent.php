<?php

declare(strict_types=1);

namespace LumoAuth;

use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Enrollment\EnrollmentStore;
use LumoAuth\Enrollment\StoredEnrollment;
use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthApprovalDeniedError;
use LumoAuth\Error\LumoAuthApprovalTimeoutError;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Jose\SigningKey;
use LumoAuth\OAuth\BackchannelAuthorization;
use LumoAuth\OAuth\ClientAssertionSigner;
use LumoAuth\OAuth\ClientAuth;
use LumoAuth\OAuth\TransactionToken;
use LumoAuth\OAuth\UserAuthorization;
use LumoAuth\OAuth\WorkloadGrant;
use LumoAuth\Resource\AgentMcpToolDecision;
use LumoAuth\Resource\Agents;
use LumoAuth\Resource\Approvals;
use LumoAuth\Resource\Auth;
use LumoAuth\Resource\Delegation;
use LumoAuth\Resource\Jit;
use LumoAuth\Resource\ToolCallReceipt;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;

/**
 * The client of one agent. It signs the agent in, renews the access token 60 seconds
 * before it expires, and sends it on every call of its namespaces.
 *
 *     $agent = new LumoAuthAgent();                       // the enrollment that is stored on this machine
 *     $approval = $agent->approvals->require($taskId, 'Refund order 1042');
 *
 * An agent has one credential:
 *
 * - an enrollment that enroll() stored on this machine (no option, no secret in a file);
 * - `privateKey` (LUMOAUTH_AGENT_PRIVATE_KEY, PEM) with `keyId` (LUMOAUTH_AGENT_KEY_ID),
 *   for a `private_key_jwt` agent;
 * - `clientSecret` (LUMOAUTH_AGENT_CLIENT_SECRET);
 * - `apiKey` (LUMOAUTH_AGENT_API_KEY), the key of an agent of the API key identity type.
 *
 * `clientId` is LUMOAUTH_AGENT_CLIENT_ID. The address comes from LUMOAUTH_URL,
 * LUMOAUTH_ORG_ID and LUMOAUTH_CUSTOM_DOMAIN, as for LumoAuth. An argument wins over
 * the environment. Two credentials together are a configuration error.
 *
 * With `dpop` the token is bound to a key (RFC 9449) and every request carries a
 * proof. An enrolled agent always uses DPoP, with a key that is made for the process.
 *
 * The token lives in this object. Under PHP-FPM that is one request, so each request
 * gets a new token. In a worker or a long-running process it is reused until it expires.
 */
final class LumoAuthAgent
{
    /** Seconds before `expires_in` ends at which the token is renewed. */
    public const TOKEN_REFRESH_BUFFER = 60;

    public readonly string $clientId;
    public readonly ?ClientAssertionSigner $assertionSigner;
    public readonly ?DpopProofSigner $dpop;
    /** The general client that carries the agent's credential: `$agent->lumo->jit`, `->mcp`, … */
    public readonly LumoAuth $lumo;
    public readonly Agents $agents;
    public readonly Jit $jit;
    public readonly Approvals $approvals;
    public readonly Delegation $delegation;
    /** The stored enrollment that this agent loaded, or null for an agent with another credential. */
    public readonly ?StoredEnrollment $enrollment;

    private readonly ?Secret $clientSecret;
    private readonly ?Secret $apiKey;
    /** Why this agent cannot sign in, or null. The first call that needs a credential throws it. */
    private readonly ?string $missingCredential;
    private readonly UsageTracker $usage;
    private ?Secret $accessToken = null;
    private string $tokenType = 'Bearer';
    private float $expiresAt = 0.0;
    /** @var list<string> */
    private array $tokenScopes = [];
    /** @var list<string>|null */
    private ?array $scopes;
    /** @var \Closure(): float */
    private readonly \Closure $clock;
    /** @var \Closure(float): void */
    private readonly \Closure $sleep;

    /**
     * @param ClientAssertionSigner|string|null $privateKey a `private_key_jwt` agent's signer or PEM private key;
     *                                                      it then authenticates without a secret
     * @param DpopProofSigner|SigningKey|bool|null $dpop    true generates an ES256 key; a key or signer uses that key
     * @param list<string>|null $scopes                     the scopes to ask for; default: every capability of the agent
     * @param (callable(): float)|null $clock               seconds since the epoch (tests pass a fake)
     * @param string|null $apiKey                           the key of an API-key agent (`agk_…`); it is the credential of every request
     * @param string|null $profile                          the name of the stored enrollment; default LUMOAUTH_AGENT_PROFILE, else `default`
     * @param string|null $home                             the directory of the stored enrollments; default LUMOAUTH_HOME, else `~/.lumoauth`
     * @param bool|null $reportUsage                        true switches usage tracking on (trackUsage()); default LUMOAUTH_REPORT_USAGE, else off
     * @param (callable(): ?string)|null $traceparentProvider returns the W3C `traceparent` of the work in progress (LumoAuth\TraceContext)
     * @param (callable(float): void)|null $sleep           waits between polls (tests pass a fake)
     * @param StoredEnrollment|null $enrollment             an enrollment that is already loaded (EnrollmentStore::read())
     *
     * @throws LumoAuthConfigError for two credentials, for a secret or a private key without a client ID, for an API key
     *                             of another kind or with DPoP, and for a stored enrollment that cannot be used
     * @throws LumoAuthValidationError for a client secret, a private key or an API key that is an empty text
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
        #[\SensitiveParameter]
        ?string $apiKey = null,
        ?string $profile = null,
        ?string $home = null,
        ?bool $reportUsage = null,
        ?callable $traceparentProvider = null,
        ?callable $sleep = null,
        ?StoredEnrollment $enrollment = null,
    ) {
        // One credential. An argument wins over the environment, and a private key or
        // a secret wins over an API key of the environment.
        $clientSecret = Input::given($clientSecret, 'clientSecret');
        $apiKeyOption = Input::given($apiKey, 'apiKey') !== null;
        $privateKey = (is_string($privateKey) ? Input::given($privateKey, 'privateKey') : $privateKey)
            ?? ($enrollment !== null ? null : Env::get('LUMOAUTH_AGENT_PRIVATE_KEY'));
        $keyId = $keyId !== null && $keyId !== '' ? $keyId : Env::get('LUMOAUTH_AGENT_KEY_ID');
        $signer = $privateKey instanceof ClientAssertionSigner ? $privateKey : null;
        if (is_string($privateKey)) {
            try {
                $signer = ClientAssertionSigner::fromPem($privateKey, $keyId);
            } catch (\Throwable) {
                // The message of a key parser can quote its input: the key is not put in the error.
                throw new LumoAuthConfigError('The agent private key is not a PEM private key (privateKey or LUMOAUTH_AGENT_PRIVATE_KEY).');
            }
        }
        // A private_key_jwt agent has no secret: a secret left in the environment must
        // not become a second method.
        $secret = $clientSecret
            ?? ($enrollment !== null || $signer !== null || $apiKeyOption ? null : Env::get('LUMOAUTH_AGENT_CLIENT_SECRET'));
        $key = $apiKeyOption ? $apiKey : ($enrollment !== null || $signer !== null || $secret !== null ? null : Env::get('LUMOAUTH_AGENT_API_KEY'));
        if (count(array_filter([$secret !== null, $signer !== null, $key !== null, $enrollment !== null])) > 1) {
            throw new LumoAuthConfigError('Pass one of clientSecret, privateKey and apiKey: an agent authenticates with one method.');
        }
        // The value is in neither message: a key of another kind is a secret too.
        if ($key !== null && preg_match('/\Aagk_[\x21-\x7e]+\z/', $key) !== 1) {
            throw new LumoAuthConfigError('apiKey (LUMOAUTH_AGENT_API_KEY) must be an agent API key, which starts with agk_. An organization API key belongs in new LumoAuth(apiKey: …).');
        }
        if ($key !== null && $dpop !== null && $dpop !== false) {
            throw new LumoAuthConfigError('An agent with an API key cannot use DPoP: the key is the credential of every request, and no proof goes with it. Remove dpop, or give the agent a private key or an enrollment.');
        }
        $id = $clientId !== null && $clientId !== '' ? $clientId : ($enrollment !== null ? '' : (string) Env::get('LUMOAUTH_AGENT_CLIENT_ID'));

        // No credential: the stored enrollment of this machine, when there is one.
        $missing = null;
        if ($enrollment === null && $secret === null && $signer === null && $key === null) {
            $name = EnrollmentStore::profile($profile);
            $configuredUrl = $baseUrl !== null && $baseUrl !== '' ? $baseUrl : Env::get('LUMOAUTH_URL');
            $org = $orgId !== null && $orgId !== '' ? $orgId : Env::get('LUMOAUTH_ORG_ID');
            $domain = trim((string) $customDomain) !== '' ? $customDomain : Env::get('LUMOAUTH_CUSTOM_DOMAIN');
            if ($org !== null || $domain !== null) {
                $enrollment = EnrollmentStore::read(EnrollmentStore::paths($configuredUrl ?? LumoAuth::DEFAULT_BASE_URL, $org, $domain, $name, $home));
            } else {
                $found = EnrollmentStore::find($name, $home, $configuredUrl);
                if (count($found) > 1) {
                    throw new LumoAuthConfigError(sprintf(
                        'More than one enrollment is stored for the profile "%s": %s. Set LUMOAUTH_ORG_ID (or pass orgId) to choose the organization.',
                        $name,
                        implode(', ', array_column($found, 'json')),
                    ));
                }
                $enrollment = $found === [] ? null : EnrollmentStore::read($found[0]);
                if ($enrollment !== null) {
                    $baseUrl = $enrollment->baseUrl;
                    $orgId = $enrollment->orgId;
                    $customDomain = $enrollment->customDomain;
                }
            }
            if ($enrollment === null) {
                $missing = sprintf(
                    'This agent has no credential. Looked for: clientSecret (LUMOAUTH_AGENT_CLIENT_SECRET), privateKey (LUMOAUTH_AGENT_PRIVATE_KEY), apiKey (LUMOAUTH_AGENT_API_KEY), and an enrollment stored for the profile "%s" in %s. Enroll this machine once from the command line with LumoAuthAgent::enroll(capabilities: [...]): a person approves a code in the portal, and no secret goes into an environment file.',
                    $name,
                    EnrollmentStore::home($home),
                );
            }
        }
        if ($enrollment !== null) {
            $record = $enrollment->record;
            if ($id !== '' && $id !== $enrollment->agentId && $id !== ($record['client_id'] ?? null)) {
                throw new LumoAuthConfigError(sprintf('The configured client ID is not the agent of the stored enrollment %s. Remove clientId (LUMOAUTH_AGENT_CLIENT_ID), or choose another profile.', $enrollment->jsonPath));
            }
            $id = $enrollment->agentId;
            $signer = $enrollment->signer;
            // LumoAuth issues DPoP-bound tokens to an enrolled agent. The proof key is
            // made for this process and is never stored.
            $dpop = $dpop === null || $dpop === false ? true : $dpop;
        } elseif ($id === '' && ($secret !== null || $signer !== null)) {
            throw new LumoAuthConfigError('An agent with a client secret or a private key needs its client ID: pass clientId, or set LUMOAUTH_AGENT_CLIENT_ID.');
        }

        $this->clientId = $id;
        $this->assertionSigner = $signer;
        $this->clientSecret = Secret::of(Input::credential($secret, 'The client secret of the agent'));
        $this->apiKey = Secret::of($key);
        $this->enrollment = $enrollment;
        $this->missingCredential = $missing;
        $this->dpop = match (true) {
            $dpop === true => DpopProofSigner::generate(),
            $dpop instanceof SigningKey => new DpopProofSigner($dpop),
            $dpop instanceof DpopProofSigner => $dpop,
            default => null,
        };
        $this->scopes = $scopes;
        $this->clock = $clock === null ? static fn (): float => microtime(true) : \Closure::fromCallable($clock);
        $this->sleep = $sleep === null
            ? static function (float $seconds): void { usleep((int) ($seconds * 1_000_000)); }
            : \Closure::fromCallable($sleep);
        $this->lumo = new LumoAuth(
            baseUrl: $baseUrl,
            orgId: $orgId,
            tokenProvider: fn (): string => $this->credential(),
            httpClient: $httpClient,
            requestFactory: $requestFactory,
            streamFactory: $streamFactory,
            customDomain: $customDomain,
            traceparentProvider: $traceparentProvider,
            sleep: $this->sleep,
            clock: $this->clock,
        );
        $this->agents = $this->lumo->agents;
        $this->jit = $this->lumo->jit;
        $this->approvals = $this->lumo->approvals;
        $this->delegation = $this->lumo->delegation;
        $this->usage = new UsageTracker(
            $reportUsage ?? Env::flag('LUMOAUTH_REPORT_USAGE'),
            fn (int $tokens, float $costUsd): array => $this->agents->reportUsage($tokens, $costUsd),
            $this->clock,
        );
    }

    /**
     * Enroll this machine as an agent, or load the enrollment that is stored already.
     * Run it once from the command line, as the user that runs the agent:
     *
     *     $agent = LumoAuthAgent::enroll(capabilities: ['invoices:read']);
     *
     * Without a stored enrollment the call makes a new P-256 key, sends its public part
     * with the capabilities, and writes three lines to the standard error stream: a
     * link, a code and the fingerprint of the key. A person opens the link, checks the
     * fingerprint and approves. The call waits for that, stores the key and the public
     * values under `<home>/agents/…` (directories 0700, files 0600) and returns the
     * agent. After that, `new LumoAuthAgent()` loads the enrollment with no request.
     *
     * The private key never leaves the machine. PHP has no access to a key store of
     * the operating system, so the key is a file: keep `<home>` outside the web root.
     *
     * @param list<string|array{scope: string, risk?: string, label?: string, checked?: bool}> $capabilities
     *                                         what the agent asks for, each `<resource>:<action>`
     * @param string|null $name                what the approver sees; default `<program name> on <machine name>`
     * @param string|null $hostLabel           default: the machine name
     * @param string $host                     `other`, `openclaw` or `hermes`
     * @param bool $delegation                 ask that the agent may act for users
     * @param (callable(array{user_code: string, verification_uri: string, verification_uri_complete: string, key_fingerprint: string, expires_in: int}): void)|null $onCode
     *                                         shows the code in your own interface; it replaces the three lines
     * @param bool $replace                    enroll again and replace the stored enrollment
     * @param resource|null $output            the stream of the three lines; default: standard error
     *
     * @throws LumoAuthValidationError      before any request for capabilities that are not valid, and when LumoAuth
     *                                      did not register the key of this machine
     * @throws LumoAuthApprovalDeniedError  the person denied the enrollment
     * @throws LumoAuthApprovalTimeoutError nobody approved before the code expired
     * @throws LumoAuthConfigError          for a profile name that is not valid, and when the files cannot be written safely
     */
    public static function enroll(
        array $capabilities,
        ?string $name = null,
        ?string $hostLabel = null,
        string $host = 'other',
        bool $delegation = false,
        ?callable $onCode = null,
        ?string $profile = null,
        ?string $home = null,
        bool $replace = false,
        ?string $baseUrl = null,
        ?string $orgId = null,
        ?string $customDomain = null,
        ?array $scopes = null,
        ?ClientInterface $httpClient = null,
        ?RequestFactoryInterface $requestFactory = null,
        ?StreamFactoryInterface $streamFactory = null,
        ?callable $clock = null,
        ?callable $sleep = null,
        ?callable $traceparentProvider = null,
        ?bool $reportUsage = null,
        mixed $output = null,
    ): self {
        // No credential of the environment goes with these requests: they carry none.
        $lumo = new LumoAuth(
            baseUrl: $baseUrl,
            orgId: $orgId,
            httpClient: $httpClient,
            requestFactory: $requestFactory,
            streamFactory: $streamFactory,
            customDomain: $customDomain,
            traceparentProvider: $traceparentProvider,
            sleep: $sleep,
            clock: $clock,
        );
        $http = $lumo->http();
        $paths = EnrollmentStore::paths($lumo->baseUrl, $lumo->orgId, $lumo->customDomain, $profile, $home);
        $ready = static fn (StoredEnrollment $stored): self => new self(
            baseUrl: $lumo->baseUrl,
            orgId: $lumo->orgId,
            customDomain: $lumo->customDomain,
            scopes: $scopes,
            httpClient: $httpClient,
            requestFactory: $requestFactory,
            streamFactory: $streamFactory,
            clock: $clock,
            reportUsage: $reportUsage,
            traceparentProvider: $traceparentProvider,
            sleep: $sleep,
            enrollment: $stored,
        );
        $stored = $replace ? null : EnrollmentStore::read($paths);
        if ($stored !== null) {
            return $ready($stored);
        }

        $key = SigningKey::generate('ES256');
        $key = $key->withKid($key->thumbprint());
        // One trace for the start and every poll.
        $result = $http->traced(static function () use ($lumo, $key, $capabilities, $name, $hostLabel, $host, $delegation, $onCode, $output): array {
            $start = $lumo->agents->startEnrollment($key, $capabilities, $name, $hostLabel, $host, $delegation);
            if ($onCode !== null) {
                $onCode($start->shown());
            } else {
                $stream = is_resource($output) ? $output : (defined('STDERR') ? STDERR : fopen('php://stderr', 'w'));
                fwrite($stream, sprintf(
                    "Open this link and approve the agent: %s\nCode: %s\nApprove only when the page shows the key fingerprint %s.\n",
                    $start->verificationUriComplete,
                    $start->userCode,
                    $start->keyFingerprint,
                ));
            }

            return $lumo->agents->waitForEnrollment($start);
        });
        if (isset($result['key_id']) && $result['key_id'] !== $key->thumbprint()) {
            throw new LumoAuthValidationError('LumoAuth named another key than the one that this machine holds. Nothing was stored.');
        }
        $text = static fn (string $member): ?string => is_string($result[$member] ?? null) && $result[$member] !== '' ? $result[$member] : null;
        $record = [
            'version' => EnrollmentStore::VERSION,
            'base_url' => $lumo->baseUrl,
            'org_id' => $lumo->customDomain !== null ? null : $lumo->orgId,
            'custom_domain' => $lumo->customDomain,
            'profile' => $paths['profile'],
            'agent_id' => $result['agent_id'],
            'client_id' => $text('client_id') ?? $result['agent_id'],
            'issuer' => $result['issuer'],
            'token_endpoint' => $result['token_endpoint'],
            'key_id' => $key->thumbprint(),
            'key_alg' => 'ES256',
            'key_file' => basename($paths['key']),
            'capabilities' => is_array($result['capabilities'] ?? null) ? array_values(array_filter($result['capabilities'], 'is_string')) : [],
            'can_act_on_behalf_of_users' => ($result['can_act_on_behalf_of_users'] ?? null) === true,
            'owner_user_id' => $text('owner_user_id'),
            'agent_url' => $text('agent_url'),
            'enrolled_at' => gmdate('Y-m-d\TH:i:s\Z', (int) ($clock === null ? time() : $clock())),
        ];
        // LumoAuth gives this answer once: it is stored before anything else.
        EnrollmentStore::write($paths, $key, $record, true);

        return $ready(new StoredEnrollment($record, new ClientAssertionSigner($key), $paths['json'], $paths['key']));
    }

    /**
     * Get a new access token now (the client credentials grant). An agent with an API
     * key has no access token: for it this call checks the configuration, makes no
     * request and returns an empty array.
     *
     * @param list<string>|null $scopes fewer scopes than the agent's capabilities; null keeps the earlier choice
     * @return array<string, mixed> the token response (do not log it)
     *
     * @throws LumoAuthConfigError for an agent without a credential
     */
    public function authenticate(?array $scopes = null): array
    {
        $this->requireCredential();
        if ($scopes !== null) {
            $this->scopes = $scopes;
        }
        if ($this->apiKey !== null) {
            $this->lumo->issuer(); // needs the organization, as every agent route does

            return [];
        }
        $tokens = $this->lumo->auth->clientCredentials($this->clientId, scopes: $this->scopes, clientAuth: $this->clientAuth(), dpop: $this->dpop);
        if (!is_string($tokens['access_token'] ?? null) || $tokens['access_token'] === '') {
            throw new LumoAuthConfigError('LumoAuth answered the client credentials grant without an access token.');
        }
        $this->accessToken = Secret::of($tokens['access_token']);
        $this->tokenType = is_string($tokens['token_type'] ?? null) ? $tokens['token_type'] : 'Bearer';
        $this->tokenScopes = is_string($tokens['scope'] ?? null) ? array_values(array_filter(explode(' ', $tokens['scope']))) : [];
        $expiresIn = is_numeric($tokens['expires_in'] ?? null) ? (float) $tokens['expires_in'] : 3600.0;
        $this->expiresAt = ($this->clock)() + $expiresIn - self::TOKEN_REFRESH_BUFFER;
        // A DPoP-bound token travels as `Authorization: DPoP` with a proof on every request;
        // a Bearer answer keeps the plain bearer scheme.
        $this->lumo->http()->useDpop($this->dpop !== null && strcasecmp($this->tokenType, 'DPoP') === 0 ? $this->dpop : null);

        return $tokens;
    }

    /**
     * The current access token, renewed when it expires within 60 seconds.
     *
     * @throws LumoAuthConfigError for an agent with an API key (it has no access token, and the key is never
     *                             handed out in its place), and for an agent without a credential
     */
    public function accessToken(): string
    {
        return $this->accessTokenFor('an access token (accessToken)');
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

    /**
     * True only when LumoAuth answered with `allowed` as the boolean true. A failed
     * call throws: it is never read as "allowed".
     *
     * @param array<string, mixed>|null $context
     */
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

    /**
     * Whether the agent has to stop spending. False only when LumoAuth answered with
     * `exhausted` as the boolean false, or when the agent has no budget policy. Any
     * other answer is true, and a failed call throws: neither is read as "there is budget".
     */
    public function isBudgetExhausted(): bool
    {
        $budget = $this->budget();

        return $budget !== [] && ($budget['exhausted'] ?? null) !== false;
    }

    /**
     * Report model usage to LumoAuth now, in one request.
     *
     * @return array{recorded: array{tokens: int, cost_usd: float}, budget: array<string, mixed>}
     */
    public function reportUsage(int $tokens = 0, float $costUsd = 0.0): array
    {
        return $this->agents->reportUsage($tokens, $costUsd);
    }

    /**
     * Add model usage to a total that the agent reports for you: a token count, or the
     * answer of a model call, from which UsageTracker::tokensFrom() reads the count.
     *
     *     $agent->trackUsage($response);             // an answer with a `usage` member
     *     $agent->trackUsage(1840, costUsd: 0.021);
     *
     * Tracking is off by default. Switch it on with `reportUsage: true` or
     * LUMOAUTH_REPORT_USAGE=1. While it is off this call keeps nothing and sends
     * nothing. While it is on, the total goes to LumoAuth when its first usage is 60
     * seconds old, when it reaches 100000 tokens, on flushUsage() and when the agent is
     * closed. LumoAuth's token and cost budgets count only what the agent reports.
     *
     * Only the two numbers are kept and sent, never a prompt or an answer. A report
     * that fails does not throw from here: the total is kept for a later report.
     *
     * @param int|array<mixed>|object|null $usage
     *
     * @throws LumoAuthValidationError for a negative count or cost
     */
    public function trackUsage(int|array|object|null $usage, float $costUsd = 0.0): void
    {
        $this->usage->track($usage, $costUsd);
    }

    /**
     * Report the tracked usage now. Call it at the end of a request under PHP-FPM, or
     * before a worker stops.
     *
     * @return array<string, mixed>|null LumoAuth's answer; null when nothing is pending or tracking is off
     *
     * @throws \LumoAuth\Error\LumoAuthError when the report fails; the total is kept
     */
    public function flushUsage(): ?array
    {
        return $this->usage->flush();
    }

    /** Report the tracked usage a last time. A failure is not thrown. */
    public function close(): void
    {
        try {
            if (isset($this->usage)) {
                $this->usage->flush();
            }
        } catch (\Throwable) {
            // Usage reporting never stops the agent's work.
        }
    }

    public function __destruct()
    {
        $this->close();
    }

    /**
     * Tell LumoAuth which tool calls the agent made and how each was decided, so that
     * the audit log holds one entry for each call. Nothing is reported unless you call
     * this. A receipt holds a digest of the arguments at most, never the arguments or
     * a result.
     *
     *     $agent->reportToolCalls([new ToolCallReceipt(tool: 'crm__update', decision: 'allowed', outcome: 'succeeded')]);
     *
     * @param list<ToolCallReceipt|array<string, mixed>> $receipts
     * @return int the number of receipts that LumoAuth recorded
     */
    public function reportToolCalls(array $receipts): int
    {
        return $this->agents->reportToolCalls($receipts);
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
        return $this->lumo->mcp->exchange($resource, $this->accessTokenFor('a token for an MCP server (getMcpToken)'), $this->dpop);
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
     * @throws LumoAuthConfigError for an agent with an API key: the grant needs an access token of the agent
     * @throws LumoAuthApiError when the agent cannot sign in, or LumoAuth refuses (`invalid_target`, `invalid_scope`, `invalid_grant`, `budget_exceeded`)
     */
    public function requestWorkloadGrant(string $audience, array|string|null $scopes = null): WorkloadGrant
    {
        if ($audience === '') {
            throw new LumoAuthValidationError('audience is required: the issuer identifier of the authorization server.');
        }
        // Signs in when needed, which also sets the token type.
        $token = $this->accessTokenFor('a workload grant (requestWorkloadGrant)');

        return $this->lumo->auth->requestWorkloadGrant($token, $audience, $scopes, dpop: $this->boundDpop());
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

    /**
     * Exchange the token of an incoming request for a transaction token, as the agent:
     * the same call as Auth::requestTransactionToken(). The token lasts 300 seconds and
     * carries the user, the scope and the purpose to the services behind the agent.
     * Send it in the `Txn-Token` header, never in `Authorization`.
     *
     * @param string $subjectToken the token of the incoming request
     * @param list<string>|string|null $scopes fewer scopes than the subject token holds
     *
     * @throws LumoAuthConfigError for an agent with an API key, and for an agent without a credential
     */
    public function requestTransactionToken(#[\SensitiveParameter] string $subjectToken, ?string $purpose = null, array|string|null $scopes = null, string $subjectTokenType = Auth::ACCESS_TOKEN_TYPE): TransactionToken
    {
        $this->requireCredential();
        if ($this->apiKey !== null) {
            throw new LumoAuthConfigError($this->keyIsNoToken('a transaction token (requestTransactionToken)'));
        }

        return $this->lumo->auth->requestTransactionToken($subjectToken, $purpose, $scopes, $subjectTokenType, $this->clientAuth(), $this->dpop);
    }

    // ── A user's approval on their own device (CIBA, started by the agent) ──

    /**
     * Ask a user to approve one action on their own device. LumoAuth sends the user a
     * prompt, and the agent polls for the token of that action with
     * pollUserAuthorization(). requireUserAuthorization() does both.
     *
     * Name the user with exactly one of $loginHint (e-mail address or username) and
     * $idTokenHint. $authorizationDetails is one RFC 9396 object with a `type`: what
     * the agent wants to do.
     *
     * @param array<mixed>|null $authorizationDetails one object, or a list with exactly one
     * @param string|null $bindingMessage a short text that the user sees next to the request, at most 255 characters
     * @param int|null $requestedExpiry seconds that the request stays open
     * @param int|null $requestedTtl seconds that the issued token is valid
     *
     * @throws LumoAuthValidationError before any request for a missing or second hint, for details that are not one
     *                                 object with a `type`, and for a binding message of more than 255 characters
     */
    public function startUserAuthorization(
        ?array $authorizationDetails,
        ?string $loginHint = null,
        #[\SensitiveParameter]
        ?string $idTokenHint = null,
        ?string $bindingMessage = null,
        ?int $requestedExpiry = null,
        ?int $requestedTtl = null,
    ): BackchannelAuthorization {
        $hints = array_filter(['login_hint' => Input::given($loginHint, 'loginHint'), 'id_token_hint' => Input::given($idTokenHint, 'idTokenHint')], static fn (?string $v): bool => $v !== null);
        if (count($hints) !== 1) {
            throw new LumoAuthValidationError('Name the user with exactly one of loginHint and idTokenHint.');
        }
        $details = $authorizationDetails;
        if (is_array($details) && $details !== [] && array_is_list($details)) {
            $details = count($details) === 1 ? $details[0] : null;
        }
        if (!is_array($details) || $details === [] || array_is_list($details) || !is_string($details['type'] ?? null) || $details['type'] === '') {
            throw new LumoAuthValidationError('authorizationDetails is one object with a type: what the agent wants to do. A list holds exactly one object.');
        }
        $length = static fn (string $text): int => function_exists('mb_strlen') ? mb_strlen($text) : strlen($text);
        if ($bindingMessage !== null && $length($bindingMessage) > 255) {
            throw new LumoAuthValidationError('bindingMessage is at most 255 characters.');
        }
        foreach (['requestedExpiry' => $requestedExpiry, 'requestedTtl' => $requestedTtl] as $option => $seconds) {
            if ($seconds !== null && $seconds < 1) {
                throw new LumoAuthValidationError($option . ' must be a positive number of seconds.');
            }
        }
        $form = $hints + ['authorization_details' => json_encode($details, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)];
        if ($bindingMessage !== null && $bindingMessage !== '') {
            $form['binding_message'] = $bindingMessage;
        }
        if ($requestedExpiry !== null) {
            $form['requested_expiry'] = (string) $requestedExpiry;
        }
        if ($requestedTtl !== null) {
            $form['requested_ttl'] = (string) $requestedTtl;
        }
        // The agent is the initiator: its credential goes in the Authorization header
        // (the access token, with a DPoP proof when it is bound, or the API key).
        $answer = $this->lumo->auth->agentRequest(Routes::OAUTH_BACKCHANNEL_AUTHORIZE, $form, auth: true);
        if (!is_string($answer['auth_req_id'] ?? null) || $answer['auth_req_id'] === '') {
            throw new LumoAuthValidationError('Unexpected answer to the user authorization request: no auth_req_id.');
        }
        $number = static fn (mixed $value, int $default): int => is_int($value) && $value > 0 ? $value : $default;

        return new BackchannelAuthorization($answer['auth_req_id'], $number($answer['expires_in'] ?? null, 300), $number($answer['interval'] ?? null, 5), $answer);
    }

    /**
     * One poll of a user authorization. While nobody has answered, the result is
     * pending. After the approval it holds the token. Poll no faster than the
     * interval of the request, and never again after a token answer.
     *
     * @param BackchannelAuthorization|string $request the answer of startUserAuthorization(), or its auth_req_id
     *
     * @throws LumoAuthApprovalDeniedError  the user or a reviewer denied the request
     * @throws LumoAuthApprovalTimeoutError the request expired
     * @throws LumoAuthValidationError      for an answer without an access token
     */
    public function pollUserAuthorization(BackchannelAuthorization|string $request): UserAuthorization
    {
        $this->requireCredential();
        $authReqId = $request instanceof BackchannelAuthorization ? $request->authReqId : $request;
        if ($authReqId === '') {
            throw new LumoAuthValidationError('The auth_req_id is empty.');
        }
        $form = ['grant_type' => Auth::CIBA_GRANT, 'auth_req_id' => $authReqId];
        try {
            $answer = $this->apiKey !== null
                // The key is the client ID of an API-key agent at the token endpoint.
                ? $this->lumo->auth->agentRequest(Routes::OAUTH_TOKEN, $form + ['client_id' => $this->apiKey->reveal()])
                : $this->lumo->auth->agentRequest(Routes::OAUTH_TOKEN, $form, $this->clientAuth(), $this->dpop);
        } catch (LumoAuthApiError $e) {
            $description = is_array($e->body) && is_string($e->body['error_description'] ?? null) ? $e->body['error_description'] : null;
            switch ($e->statusCode === 400 ? $e->errorCode : '') {
                case 'authorization_pending':
                    return new UserAuthorization(true, false, $description);
                case 'slow_down':
                    return new UserAuthorization(true, true, $description);
                case 'access_denied':
                    throw new LumoAuthApprovalDeniedError('The user authorization was denied.', $e->body);
                case 'expired_token':
                    throw new LumoAuthApprovalTimeoutError('The user authorization expired before it was approved.', $e->body);
                default:
                    throw $e;
            }
        }
        if (!is_string($answer['access_token'] ?? null) || $answer['access_token'] === '') {
            // A 2xx answer without a token is not an approval.
            throw new LumoAuthValidationError('Unexpected answer to the user authorization: no access_token.');
        }
        $details = $answer['authorization_details'] ?? null;

        return new UserAuthorization(
            false,
            false,
            null,
            $answer['access_token'],
            is_string($answer['token_type'] ?? null) ? $answer['token_type'] : 'Bearer',
            is_int($answer['expires_in'] ?? null) ? $answer['expires_in'] : null,
            is_array($details) ? array_values(array_filter($details, 'is_array')) : [],
            is_string($answer['jit_request_id'] ?? null) ? $answer['jit_request_id'] : null,
            is_string($answer['task_id'] ?? null) ? $answer['task_id'] : null,
            $answer,
        );
    }

    /**
     * Ask a user to approve one action and wait for the answer. The call returns only
     * when the request was approved and a token was issued. Every other outcome throws.
     *
     *     $approved = $agent->requireUserAuthorization(
     *         ['type' => 'email_access', 'actions' => ['send'], 'identifier' => 'board@acme.com'],
     *         loginHint: 'ada@acme.com',
     *         bindingMessage: 'Send Q3 report to board list',
     *     );
     *     // $approved->accessToken is the token for this one action
     *
     * @param array<mixed>|null $authorizationDetails one object, or a list with exactly one
     * @param (callable(?string): void)|null $onPending called after each pending answer with LumoAuth's text, which says
     *                                                  whether the request waits for the user or for a reviewer
     *
     * @throws LumoAuthApprovalDeniedError  the user or a reviewer denied the request
     * @throws LumoAuthApprovalTimeoutError nobody approved before the request expired
     */
    public function requireUserAuthorization(
        ?array $authorizationDetails,
        ?string $loginHint = null,
        #[\SensitiveParameter]
        ?string $idTokenHint = null,
        ?string $bindingMessage = null,
        ?int $requestedExpiry = null,
        ?int $requestedTtl = null,
        ?callable $onPending = null,
    ): UserAuthorization {
        // One trace for the start and every poll.
        return $this->lumo->http()->traced(function () use ($authorizationDetails, $loginHint, $idTokenHint, $bindingMessage, $requestedExpiry, $requestedTtl, $onPending): UserAuthorization {
            $request = $this->startUserAuthorization($authorizationDetails, $loginHint, $idTokenHint, $bindingMessage, $requestedExpiry, $requestedTtl);
            $interval = (float) max(1, $request->interval);
            $deadline = ($this->clock)() + $request->expiresIn;
            while (true) {
                if (($this->clock)() + $interval > $deadline) {
                    throw new LumoAuthApprovalTimeoutError('Nobody approved the user authorization before it expired.');
                }
                ($this->sleep)($interval);
                $poll = $this->pollUserAuthorization($request);
                if (!$poll->pending) {
                    return $poll;
                }
                if ($poll->slowDown) {
                    $interval += Auth::SLOW_DOWN_SECONDS;
                }
                if ($onPending !== null) {
                    $onPending($poll->description);
                }
            }
        });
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
            throw new LumoAuthConfigError('This agent signs no client assertions: create it with privateKey, or enroll it.');
        }

        return $this->assertionSigner->create($this->clientId, $this->enrollment?->issuer ?? $this->lumo->issuer());
    }

    /**
     * `Authorization: DPoP <token>` and a new `DPoP` proof for one request to another
     * server (an MCP server, an API). Without $accessToken the agent's own token is used.
     *
     * @return array<string, string>
     */
    public function dpopHeaders(string $method, string $url, #[\SensitiveParameter] ?string $accessToken = null): array
    {
        if ($this->dpop === null) {
            throw new LumoAuthConfigError('DPoP is not on for this agent: create it with dpop: true or a key.');
        }

        return $this->dpop->headers($method, $url, Input::given($accessToken, 'accessToken') ?? $this->accessTokenFor('DPoP headers (dpopHeaders)'));
    }

    /**
     * What var_dump() and debuggers show: no secret, no key and no token.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'clientId' => $this->clientId,
            'credential' => match (true) {
                $this->enrollment !== null => 'enrollment',
                $this->assertionSigner !== null => 'private_key_jwt',
                $this->clientSecret !== null => 'client_secret',
                $this->apiKey !== null => 'api_key',
                default => 'none',
            },
            'baseUrl' => $this->lumo->baseUrl,
            'orgId' => $this->lumo->orgId,
            'dpop' => $this->dpop !== null,
            'enrollment' => $this->enrollment?->jsonPath,
            'tokenType' => $this->tokenType,
            'hasToken' => $this->accessToken !== null,
        ];
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \LogicException('A LumoAuthAgent holds credentials and cannot be serialized.');
    }

    /** The credential of a request to LumoAuth's own origin: the API key of an API-key agent, otherwise the access token. */
    private function credential(): string
    {
        $this->requireCredential();
        if ($this->apiKey !== null) {
            return $this->apiKey->reveal();
        }

        return $this->currentAccessToken();
    }

    /**
     * The agent's access token for a use outside the agent routes: a subject token, or
     * a request to another server. An API key is not an access token and does not
     * expire, so it is never handed out for such a use.
     */
    private function accessTokenFor(string $use): string
    {
        $this->requireCredential();
        if ($this->apiKey !== null) {
            throw new LumoAuthConfigError($this->keyIsNoToken($use));
        }

        return $this->currentAccessToken();
    }

    private function currentAccessToken(): string
    {
        if ($this->accessToken === null || ($this->clock)() >= $this->expiresAt) {
            $this->authenticate();
        }

        return (string) $this->accessToken?->reveal();
    }

    private function requireCredential(): void
    {
        if ($this->missingCredential !== null) {
            throw new LumoAuthConfigError($this->missingCredential);
        }
    }

    private function keyIsNoToken(string $use): string
    {
        return sprintf('An agent with an API key cannot get %s: the call needs an access token of the agent, and a key is never used in its place. Give the agent a private key or an enrollment for this call.', $use);
    }

    /** The agent's credential as the client authentication of a token request. */
    private function clientAuth(): ClientAuth
    {
        return $this->assertionSigner !== null
            // An enrolled agent signs for the issuer that LumoAuth named at enrollment.
            ? ClientAuth::privateKeyJwt($this->clientId, $this->assertionSigner, $this->enrollment?->issuer)
            : ClientAuth::secretPost($this->clientId, (string) $this->clientSecret?->reveal());
    }

    /** The DPoP signer when the agent's own token is DPoP-bound, else null. */
    private function boundDpop(): ?DpopProofSigner
    {
        return $this->dpop !== null && strcasecmp($this->tokenType, DpopProofSigner::SCHEME) === 0 ? $this->dpop : null;
    }
}
