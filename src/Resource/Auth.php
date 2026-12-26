<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthApprovalDeniedError;
use LumoAuth\Error\LumoAuthApprovalTimeoutError;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthTokenError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Http\HttpClient;
use LumoAuth\Input;
use LumoAuth\Jose\Base64Url;
use LumoAuth\Jose\Jwk;
use LumoAuth\Jose\Jws;
use LumoAuth\Jose\SigningKey;
use LumoAuth\OAuth\AuthorizationDetails;
use LumoAuth\OAuth\BackchannelAuthorization;
use LumoAuth\OAuth\ClientAttestation;
use LumoAuth\OAuth\ClientAuth;
use LumoAuth\OAuth\DeviceAuthorization;
use LumoAuth\OAuth\IdentityAssertion;
use LumoAuth\OAuth\PushedAuthorizationRequest;
use LumoAuth\OAuth\TransactionToken;
use LumoAuth\OAuth\WorkloadGrant;
use LumoAuth\Routes;
use LumoAuth\Secret;
use LumoAuth\Verify\JwksCache;

/**
 * OAuth 2.1 / OIDC: authorization URL, token-endpoint grants, revocation, userinfo,
 * the device authorization grant (RFC 8628), pushed authorization requests (RFC 9126),
 * CIBA for an application, introspection (RFC 7662), dynamic client registration
 * (RFC 7591 / 7592), signed request objects (RFC 9101), JARM response verification,
 * attestation-based client authentication and the Workload Authorization Grant
 * (requestWorkloadGrant(), redeemWorkloadGrant()).
 *
 * The calls that authenticate an application take a ClientAuth. Without one they use
 * the client ID and secret that the LumoAuth client was created with (HTTP Basic), or
 * the client ID alone (a public client).
 */
final class Auth
{
    public const TOKEN_EXCHANGE_GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';
    public const DEVICE_CODE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';
    public const CIBA_GRANT = 'urn:openid:params:grant-type:ciba';
    /** The `typ` of a signed request object (RFC 9101 section 4). */
    public const REQUEST_OBJECT_TYP = 'oauth-authz-req+jwt';
    /** Algorithms that LumoAuth signs and accepts on request objects and JARM responses. */
    public const SIGNED_MESSAGE_ALGS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512'];
    /** RFC 8628 section 3.5: a `slow_down` answer adds 5 seconds to the interval. */
    public const SLOW_DOWN_SECONDS = 5;
    private const CLOCK_SKEW = 60;
    /**
     * RFC 8693 subject_token_type / actor_token_type values (sdk-contract/token-types.json).
     * The server checks the token against the declared type and answers a mismatch
     * with invalid_grant. ACCESS_TOKEN_TYPE (default): an opaque or at+jwt access token;
     * JWT_TOKEN_TYPE: an at+jwt access token or an external workload identity token;
     * ID_TOKEN_TYPE: an OpenID Connect ID token issued to the exchanging client;
     * REFRESH_TOKEN_TYPE: a refresh token issued to the exchanging client (refused as the
     * subject when an agent acts on a user's behalf, i.e. the actor token is an agent access
     * token: 400 invalid_request). JIT permission tokens, logout tokens and other
     * special-purpose JWTs are never accepted under any type. The subject must still be
     * an active principal: a deactivated or blocked user, or a suspended agent, is invalid_grant.
     */
    public const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
    public const JWT_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:jwt';
    public const ID_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:id_token';
    public const REFRESH_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:refresh_token';
    /**
     * Workload Authorization Grant (draft-carleton-workload-authz-grant-02;
     * sdk-contract/vectors/workload-grant.json). WORKLOAD_GRANT_TOKEN_TYPE is the
     * `requested_token_type` that asks LumoAuth for a grant, and the `issued_token_type`
     * of the answer; it is never a subject or actor token type. JWT_BEARER_GRANT is the
     * `grant_type` that presents a grant at a token endpoint (RFC 7523).
     * WORKLOAD_GRANT_ASSERTION_TYPE is the `typ` header of a grant, and
     * WORKLOAD_GRANT_PROFILE the value that an authorization server lists in
     * `authorization_grant_profiles_supported` when it accepts grants.
     */
    public const JWT_BEARER_GRANT = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
    public const WORKLOAD_GRANT_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:wag';
    public const WORKLOAD_GRANT_ASSERTION_TYPE = 'oauth-wag+jwt';
    public const WORKLOAD_GRANT_PROFILE = 'urn:ietf:params:oauth:grant-profile:wag';
    /**
     * Transaction tokens (draft-ietf-oauth-transaction-tokens;
     * sdk-contract/vectors/transaction-tokens.json). TRANSACTION_TOKEN_TYPE is the
     * `requested_token_type` and the `issued_token_type`; TRANSACTION_TOKEN_TYP is the
     * `typ` header of a transaction token. Its audience is the issuer followed by
     * TRANSACTION_TOKEN_AUDIENCE_SUFFIX.
     */
    public const TRANSACTION_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:txn_token';
    public const TRANSACTION_TOKEN_TYP = 'txn_token+jwt';
    public const TRANSACTION_TOKEN_AUDIENCE_SUFFIX = '/txn';
    /**
     * Identity Assertion Authorization Grant (ID-JAG; sdk-contract/vectors/identity-assertion.json).
     * IDENTITY_ASSERTION_TOKEN_TYPE is the `requested_token_type` and the
     * `issued_token_type`; IDENTITY_ASSERTION_TYP is the `typ` header of an assertion;
     * IDENTITY_ASSERTION_PROFILE is what an authorization server lists in
     * `authorization_grant_profiles_supported` when it accepts assertions.
     */
    public const IDENTITY_ASSERTION_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:id-jag';
    public const IDENTITY_ASSERTION_TYP = 'oauth-id-jag+jwt';
    public const IDENTITY_ASSERTION_PROFILE = 'urn:ietf:params:oauth:grant-profile:id-jag';

    /** @var \Closure(float): void */
    private readonly \Closure $sleep;
    /** @var \Closure(): float */
    private readonly \Closure $clock;
    private ?JwksCache $jwks = null;
    private readonly ?Secret $clientSecret;

    /**
     * @param string|null $clientId     the application that the client-authenticated calls use by default
     * @param string|null $clientSecret its secret (HTTP Basic); without it the application is public
     * @param (callable(float): void)|null $sleep  waits between polls (tests pass a fake)
     * @param (callable(): float)|null     $clock  seconds since the epoch (tests pass a fake)
     */
    public function __construct(
        private readonly HttpClient $http,
        private readonly ?string $clientId = null,
        #[\SensitiveParameter]
        ?string $clientSecret = null,
        ?callable $sleep = null,
        ?callable $clock = null,
    ) {
        $this->clientSecret = Secret::of(Input::given($clientSecret, 'clientSecret'));
        $this->sleep = $sleep === null
            ? static function (float $seconds): void { usleep((int) ($seconds * 1_000_000)); }
            : \Closure::fromCallable($sleep);
        $this->clock = $clock === null ? static fn (): float => microtime(true) : \Closure::fromCallable($clock);
    }

    /**
     * The address of the authorization code flow. $authorizationDetails (RFC 9396) asks
     * for fine-grained permissions: a list of objects, each with a `type`; it travels as
     * a JSON string in the `authorization_details` parameter.
     *
     * @param array<string, string>|null $extra
     * @param list<array<string, mixed>>|null $authorizationDetails
     *
     * @throws LumoAuthValidationError when $authorizationDetails is not a list of objects with a `type`
     */
    public function authorizationUrl(
        string $clientId,
        string $redirectUri,
        string $scope = 'openid profile email',
        ?string $state = null,
        string $responseType = 'code',
        ?string $codeChallenge = null,
        ?string $codeChallengeMethod = null,
        ?string $prompt = null,
        ?string $accessType = null,
        ?array $extra = null,
        ?array $authorizationDetails = null,
    ): string {
        $params = ['response_type' => $responseType, 'client_id' => $clientId, 'redirect_uri' => $redirectUri, 'scope' => $scope];
        if ($state !== null) {
            $params['state'] = $state;
        }
        if ($codeChallenge !== null && $codeChallenge !== '') {
            $params['code_challenge'] = $codeChallenge;
            $params['code_challenge_method'] = $codeChallengeMethod ?? 'S256';
        }
        if ($prompt) {
            $params['prompt'] = $prompt;
        }
        if ($accessType) {
            $params['access_type'] = $accessType;
        }
        if ($extra) {
            $params = array_merge($params, $extra);
        }
        self::putAuthorizationDetails($params, $authorizationDetails);

        return $this->http->url(Routes::OAUTH_AUTHORIZE) . '?' . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * Redeem an authorization code. A client with a key passes $clientAuth
     * (`ClientAuth::privateKeyJwt()`) instead of $clientSecret; $dpop binds the tokens
     * to a DPoP key (the same key as at the pushed request, when it carried one).
     *
     * @return array<string, mixed>
     */
    public function exchangeCode(#[\SensitiveParameter] string $code, string $redirectUri, string $clientId, #[\SensitiveParameter] ?string $clientSecret = null, #[\SensitiveParameter] ?string $codeVerifier = null, ?ClientAuth $clientAuth = null, ?DpopProofSigner $dpop = null, ?array $authorizationDetails = null): array
    {
        $data = ['grant_type' => 'authorization_code', 'code' => $code, 'redirect_uri' => $redirectUri];
        $after = $codeVerifier ? ['code_verifier' => $codeVerifier] : [];
        self::putTokenAuthorizationDetails($after, $authorizationDetails);
        if ($clientAuth !== null) {
            if (Input::given($clientSecret, 'clientSecret') !== null) {
                throw new LumoAuthValidationError('Pass clientSecret or clientAuth, not both.');
            }
            if ($clientAuth->clientId !== $clientId) {
                throw new LumoAuthValidationError('clientAuth is for another client than clientId.');
            }

            return (array) $this->authenticatedCall(Routes::OAUTH_TOKEN, $data, $clientAuth, $dpop, $after);
        }
        $data['client_id'] = $clientId;
        if (Input::given($clientSecret, 'clientSecret') !== null) {
            $data['client_secret'] = $clientSecret;
        }

        return $this->tokenRequest($data + $after, [], $dpop);
    }

    /**
     * Refresh tokens. A client with a key passes $clientAuth instead of $clientSecret;
     * a DPoP-bound refresh token needs a proof of the same key ($dpop).
     * $authorizationDetails (RFC 9396) asks for a part of what the grant holds: a subset
     * of its entries, `[]` for none; leave it out for the whole grant. A wider request is
     * refused with `invalid_authorization_details`. exchangeCode() takes it too.
     *
     * @param list<string>|null $scopes @return array<string, mixed>
     */
    public function refreshToken(#[\SensitiveParameter] string $refreshToken, string $clientId, #[\SensitiveParameter] ?string $clientSecret = null, ?array $scopes = null, ?ClientAuth $clientAuth = null, ?DpopProofSigner $dpop = null, ?array $authorizationDetails = null): array
    {
        $data = ['grant_type' => 'refresh_token', 'refresh_token' => $refreshToken];
        $after = $scopes ? ['scope' => implode(' ', $scopes)] : [];
        self::putTokenAuthorizationDetails($after, $authorizationDetails);
        if ($clientAuth !== null) {
            if (Input::given($clientSecret, 'clientSecret') !== null) {
                throw new LumoAuthValidationError('Pass clientSecret or clientAuth, not both.');
            }
            if ($clientAuth->clientId !== $clientId) {
                throw new LumoAuthValidationError('clientAuth is for another client than clientId.');
            }

            return (array) $this->authenticatedCall(Routes::OAUTH_TOKEN, $data, $clientAuth, $dpop, $after);
        }
        $data['client_id'] = $clientId;
        if (Input::given($clientSecret, 'clientSecret') !== null) {
            $data['client_secret'] = $clientSecret;
        }

        return $this->tokenRequest($data + $after, [], $dpop);
    }

    /**
     * Client credentials grant (machine to machine). $resource (RFC 8707, the absolute
     * URL of one API) becomes the token's `aud`; without it `aud` is the client ID. When
     * the application lists audience URIs, $resource must be one of them or start with
     * one (otherwise `invalid_target`).
     *
     * With $clientSecret the secret is sent in the form body, as before. For a client
     * with a key, pass $clientAuth (`ClientAuth::privateKeyJwt($clientId, $signer)`)
     * instead of the secret. $dpop binds the issued token to a DPoP key (RFC 9449); a
     * `use_dpop_nonce` answer is retried once with the server's nonce.
     *
     * @param list<string>|null $scopes @return array<string, mixed>
     *
     * @throws LumoAuthValidationError before any request when neither or both of $clientSecret and $clientAuth are given
     */
    public function clientCredentials(string $clientId, #[\SensitiveParameter] ?string $clientSecret = null, ?array $scopes = null, ?string $resource = null, ?ClientAuth $clientAuth = null, ?DpopProofSigner $dpop = null): array
    {
        if ((Input::given($clientSecret, 'clientSecret') === null) === ($clientAuth === null)) {
            throw new LumoAuthValidationError('Pass clientSecret or clientAuth: the client credentials grant needs one way to authenticate.');
        }
        if ($clientAuth !== null && $clientAuth->clientId !== $clientId) {
            throw new LumoAuthValidationError('clientAuth is for another client than clientId.');
        }
        $after = [];
        if ($scopes) {
            $after['scope'] = implode(' ', $scopes);
        }
        if ($resource) {
            $after['resource'] = $resource;
        }

        return (array) $this->authenticatedCall(Routes::OAUTH_TOKEN, ['grant_type' => 'client_credentials'], $clientAuth ?? ClientAuth::secretPost($clientId, (string) $clientSecret), $dpop, $after);
    }

    /**
     * RFC 8693 token exchange. $subjectTokenType / $actorTokenType declare what kind of
     * token is being exchanged (one of the *_TOKEN_TYPE constants, default ACCESS_TOKEN_TYPE).
     * $resource (RFC 8707: the absolute https URL of the API) becomes the issued token's `aud`;
     * without it an agent on-behalf-of token is bound to the acting agent's id. $audience is
     * sent as the RFC 8693 parameter, but LumoAuth binds `aud` from $resource only.
     *
     * Client authentication: an agent that sends its own token as $actorToken needs none. A
     * confidential application that exchanges a token authenticates as at the token
     * endpoint: $clientId with $clientSecret (HTTP Basic by default, or the form body with
     * $clientAuthMethod `client_secret_post`), or $clientId with $clientAssertion (a
     * `private_key_jwt` assertion, RFC 7523, signed with your own JWT library). One of the
     * two, never both.
     *
     * @param list<string>|null $scopes @return array<string, mixed>
     *
     * @throws LumoAuthValidationError before any request for a refused combination
     */
    public function tokenExchange(
        #[\SensitiveParameter]
        string $subjectToken,
        #[\SensitiveParameter]
        ?string $actorToken = null,
        ?string $audience = null,
        ?array $scopes = null,
        string $subjectTokenType = self::ACCESS_TOKEN_TYPE,
        string $actorTokenType = self::ACCESS_TOKEN_TYPE,
        ?string $resource = null,
        ?string $clientId = null,
        #[\SensitiveParameter]
        ?string $clientSecret = null,
        #[\SensitiveParameter]
        ?string $clientAssertion = null,
        string $clientAuthMethod = 'client_secret_basic',
        ?ClientAuth $clientAuth = null,
        ?DpopProofSigner $dpop = null,
    ): array {
        Input::given($subjectToken, 'subjectToken');
        // Without an actor token the exchange is not on behalf of the user any more.
        Input::given($actorToken, 'actorToken');
        self::refuseAgentKey($subjectToken, $actorToken);
        $data = ['grant_type' => self::TOKEN_EXCHANGE_GRANT, 'subject_token' => $subjectToken, 'subject_token_type' => $subjectTokenType];
        if ($actorToken !== null) {
            $data['actor_token'] = $actorToken;
            $data['actor_token_type'] = $actorTokenType;
        }
        if ($audience) {
            $data['audience'] = $audience;
        }
        if ($resource) {
            $data['resource'] = $resource;
        }
        if ($scopes) {
            $data['scope'] = implode(' ', $scopes);
        }
        if ($clientAuth !== null) {
            if ($clientId !== null || $clientSecret !== null || $clientAssertion !== null) {
                throw new LumoAuthValidationError('Pass clientAuth or clientId with clientSecret / clientAssertion, not both.');
            }

            return (array) $this->authenticatedCall(Routes::OAUTH_TOKEN, $data, $clientAuth, $dpop);
        }
        $headers = self::clientAuthentication($data, $clientId, $clientSecret, $clientAssertion, $clientAuthMethod);

        return $this->tokenRequest($data, $headers, $dpop);
    }

    /**
     * Add client authentication to a token request and return the headers it needs.
     * Without $clientId nothing is added (an agent: the actor token authenticates).
     *
     * @param array<string, string> $data
     * @return array<string, string>
     */
    private static function clientAuthentication(array &$data, ?string $clientId, #[\SensitiveParameter] ?string $clientSecret, #[\SensitiveParameter] ?string $clientAssertion, string $method): array
    {
        $hasSecret = Input::given($clientSecret, 'clientSecret') !== null;
        $hasAssertion = Input::given($clientAssertion, 'clientAssertion') !== null;
        if ($hasSecret && $hasAssertion) {
            throw new LumoAuthValidationError('Pass clientSecret or clientAssertion, not both: the server accepts one method per request.');
        }
        if (($hasSecret || $hasAssertion) && ($clientId === null || $clientId === '')) {
            throw new LumoAuthValidationError('clientId is required with clientSecret or clientAssertion.');
        }
        if ($clientId === null || $clientId === '') {
            return [];
        }
        if ($hasAssertion) {
            $data['client_id'] = $clientId;
            $data['client_assertion_type'] = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
            $data['client_assertion'] = (string) $clientAssertion;

            return [];
        }
        if (!$hasSecret) {
            $data['client_id'] = $clientId;

            return [];
        }
        if ($method === 'client_secret_post') {
            $data['client_id'] = $clientId;
            $data['client_secret'] = (string) $clientSecret;

            return [];
        }
        if ($method !== 'client_secret_basic') {
            throw new LumoAuthValidationError('clientAuthMethod must be client_secret_basic or client_secret_post.');
        }

        // LumoAuth reads the Basic credentials as they are (client IDs and secrets are URL-safe).
        return ['Authorization' => 'Basic ' . base64_encode($clientId . ':' . $clientSecret)];
    }

    // ── Workload Authorization Grant (draft-carleton-workload-authz-grant-02) ──

    /**
     * Ask LumoAuth for a Workload Authorization Grant for an agent. The organization is
     * the agent's platform and LumoAuth its Workload Identity Provider: the answer is a
     * short-lived signed statement that names the agent at one other authorization
     * server. The agent presents it there (redeemWorkloadGrant()) and gets an access
     * token from that server.
     *
     *     $grant = $lumo->auth->requestWorkloadGrant($agentAccessToken, 'https://auth.tickets.example');
     *     $token = $lumo->auth->redeemWorkloadGrant($grant, 'https://tickets.example/mcp', tokenEndpoint: 'https://auth.tickets.example/oauth/token');
     *
     * $subjectToken is the agent's own access token. It is the credential of this call,
     * so no client authentication is sent. $audience is the issuer identifier of the
     * other authorization server, exactly as an administrator listed it under Agents ›
     * Agent platforms: it is sent as given, and a trailing slash counts. $scopes asks
     * for some of the scopes that the organization lists for that server; without it
     * the grant carries all of them.
     *
     * Pass $dpop when the agent's token is DPoP-bound. LumoAuthAgent::requestWorkloadGrant()
     * does all of this with the agent's own token.
     *
     * @param list<string>|string|null $scopes sent as one value, in the given order
     *
     * @throws LumoAuthValidationError before any request for an empty token or audience, and for an answer that is not a grant
     * @throws LumoAuthApiError when LumoAuth refuses: `invalid_target` (the server is not listed, or the agent is
     *                          not named for it), `invalid_scope`, `invalid_grant`, `budget_exceeded`
     */
    public function requestWorkloadGrant(
        #[\SensitiveParameter]
        string $subjectToken,
        string $audience,
        array|string|null $scopes = null,
        string $subjectTokenType = self::ACCESS_TOKEN_TYPE,
        ?DpopProofSigner $dpop = null,
    ): WorkloadGrant {
        if (trim($subjectToken) === '') {
            throw new LumoAuthValidationError("subjectToken is required: the agent's own access token.");
        }
        if ($audience === '') {
            throw new LumoAuthValidationError('audience is required: the issuer identifier of the authorization server.');
        }
        self::refuseAgentKey($subjectToken);
        $data = [
            'grant_type' => self::TOKEN_EXCHANGE_GRANT,
            'requested_token_type' => self::WORKLOAD_GRANT_TOKEN_TYPE,
            'audience' => $audience,
            'subject_token' => $subjectToken,
            'subject_token_type' => $subjectTokenType,
        ];
        $scope = self::scopeString($scopes);
        if ($scope !== null) {
            $data['scope'] = $scope;
        }
        $answer = $this->tokenRequest($data, [], $dpop);
        $grant = $answer['access_token'] ?? null;
        if (!is_string($grant) || $grant === '' || ($answer['issued_token_type'] ?? null) !== self::WORKLOAD_GRANT_TOKEN_TYPE) {
            // Never a grant, and never the answer in the message: it may hold a credential.
            throw new LumoAuthValidationError('Unexpected answer to a Workload Authorization Grant request: no grant of type ' . self::WORKLOAD_GRANT_TOKEN_TYPE . '.');
        }
        $expiresIn = $answer['expires_in'] ?? null;

        return new WorkloadGrant(
            $grant,
            // A JSON number; one that no int can hold (1e400) is not a lifetime.
            is_int($expiresIn) || (is_float($expiresIn) && abs($expiresIn) < 1e15) ? (int) $expiresIn : null,
            is_string($answer['scope'] ?? null) ? $answer['scope'] : null,
            $audience,
        );
    }

    /**
     * Present a Workload Authorization Grant and get an access token.
     *
     * $assertion is the grant: the string, or the WorkloadGrant from
     * requestWorkloadGrant(). $resource (RFC 8707) is the one API or MCP server that the
     * token is for. $scopes narrows what the authorization server would give.
     *
     * Without $tokenEndpoint the grant goes to the token endpoint of the organization
     * that this client is configured for: use that when the organization registered the
     * agent's platform. With $tokenEndpoint it goes to that URL and nowhere else: the
     * token endpoint of the authorization server that the grant was requested for. The
     * URL must be absolute `https` (`http` only for localhost, 127.0.0.1 and [::1])
     * without a fragment. A redirect is an error (LumoAuthApiError), not a second
     * request with the grant.
     *
     * The grant is the only credential of this call. No client authentication, API key
     * or bearer token is sent. $dpop binds the issued token to the signer's key. A grant
     * can be used once, and the answer never holds a refresh token: request a new grant
     * when the access token expires.
     *
     * @param list<string>|string|null $scopes sent as one value, in the given order
     * @return array<string, mixed> the token response: `access_token`, `token_type`, `expires_in`, `scope`
     *
     * @throws LumoAuthValidationError before any request for an empty grant or resource, and for a $tokenEndpoint that is not acceptable
     * @throws LumoAuthApiError when the authorization server refuses the grant
     */
    public function redeemWorkloadGrant(
        #[\SensitiveParameter]
        WorkloadGrant|string $assertion,
        string $resource,
        array|string|null $scopes = null,
        ?DpopProofSigner $dpop = null,
        ?string $tokenEndpoint = null,
    ): array {
        $grant = $assertion instanceof WorkloadGrant ? $assertion->grant : $assertion;
        if ($grant === '') {
            throw new LumoAuthValidationError('assertion is required: the Workload Authorization Grant.');
        }
        if ($resource === '') {
            throw new LumoAuthValidationError('resource is required: the one API or MCP server that the token is for.');
        }
        $data = ['grant_type' => self::JWT_BEARER_GRANT, 'assertion' => $grant, 'resource' => $resource];
        $scope = self::scopeString($scopes);
        if ($scope !== null) {
            $data['scope'] = $scope;
        }
        if ($tokenEndpoint === null) {
            return $this->tokenRequest($data, [], $dpop);
        }

        // Another authorization server: this URL and no other. The transport never
        // follows a redirect, and no credential of the client is added.
        return (array) $this->http->request('POST', self::externalTokenEndpoint($tokenEndpoint), form: $data, auth: false, dpop: $dpop);
    }

    /**
     * Check a token endpoint that the caller names for a grant. A grant is a credential,
     * so it goes only to an absolute https URL (http for localhost, 127.0.0.1 and [::1])
     * without a fragment, white space or control characters.
     */
    private static function externalTokenEndpoint(string $url): string
    {
        // The scheme in lower case: the HTTP layer takes any other text for a path of the organization's host.
        $parts = preg_match('#^https?://#', $url) === 1 && preg_match('/[\x00-\x20\x7f#]/', $url) !== 1 ? parse_url($url) : false;
        $scheme = is_array($parts) ? strtolower((string) ($parts['scheme'] ?? '')) : '';
        $host = is_array($parts) ? strtolower((string) ($parts['host'] ?? '')) : '';
        $userInfo = is_array($parts) && (isset($parts['user']) || isset($parts['pass']));
        if ($host === '' || $userInfo || !in_array($scheme, ['https', 'http'], true) || ($scheme === 'http' && !in_array($host, ['localhost', '127.0.0.1', '[::1]'], true))) {
            throw new LumoAuthValidationError('tokenEndpoint must be an absolute https:// URL, written with a lower-case scheme, without a fragment and without user information (http:// only for localhost, 127.0.0.1 and [::1]).');
        }

        return $url;
    }

    // ── Transaction tokens (draft-ietf-oauth-transaction-tokens) ─────────

    /**
     * Exchange the token of an incoming request for a transaction token. The entry
     * service of a call chain makes this call. The token lasts 300 seconds and carries
     * the user, the scope, the purpose and the requesting workload to the services
     * behind it. Each of those services checks it with TransactionTokenVerifier.
     *
     *     $txn = $lumo->auth->requestTransactionToken($incomingAccessToken, purpose: 'schedule-meeting', scopes: ['calendar:read']);
     *     $headers = ['Txn-Token' => $txn->token];
     *
     * A transaction token is not an access token: send it in the `Txn-Token` header,
     * never in `Authorization`. The application authenticates with $clientAuth, or with
     * the client ID and secret that the LumoAuth client was created with.
     *
     * @param string|null $purpose 1 to 64 printable ASCII characters without a space
     * @param list<string>|string|null $scopes fewer scopes than the subject token holds; without it the token carries all of them
     * @param string $subjectTokenType ACCESS_TOKEN_TYPE (default), ID_TOKEN_TYPE or JWT_TOKEN_TYPE
     *
     * @throws LumoAuthValidationError before any request for an empty token, a refresh token or a purpose that is not valid,
     *                                 and for an answer that is not a transaction token
     * @throws LumoAuthConfigError     before any request for a client without a credential
     * @throws LumoAuthApiError        when LumoAuth refuses: `invalid_request` (the organization has not switched the feature on),
     *                                 `unauthorized_client`, `invalid_scope`
     */
    public function requestTransactionToken(
        #[\SensitiveParameter]
        string $subjectToken,
        ?string $purpose = null,
        array|string|null $scopes = null,
        string $subjectTokenType = self::ACCESS_TOKEN_TYPE,
        ?ClientAuth $clientAuth = null,
        ?DpopProofSigner $dpop = null,
    ): TransactionToken {
        if (trim($subjectToken) === '') {
            throw new LumoAuthValidationError('subjectToken is required: the token of the incoming request.');
        }
        if (!in_array($subjectTokenType, [self::ACCESS_TOKEN_TYPE, self::ID_TOKEN_TYPE, self::JWT_TOKEN_TYPE], true)) {
            throw new LumoAuthValidationError('The subject of a transaction token is an access token, an ID token or a JWT. A refresh token is not accepted.');
        }
        if ($purpose !== null && preg_match('/\A[\x21-\x7E]{1,64}\z/', $purpose) !== 1) {
            throw new LumoAuthValidationError('purpose is 1 to 64 printable ASCII characters without a space.');
        }
        self::refuseAgentKey($subjectToken);
        $form = [
            'grant_type' => self::TOKEN_EXCHANGE_GRANT,
            'subject_token' => $subjectToken,
            'subject_token_type' => $subjectTokenType,
            'requested_token_type' => self::TRANSACTION_TOKEN_TYPE,
        ];
        if ($purpose !== null) {
            $form['purpose'] = $purpose;
        }
        $scope = self::scopeString(is_string($scopes) ? (preg_split('/\s+/', trim($scopes)) ?: []) : $scopes);
        if ($scope !== null) {
            $form['azd'] = json_encode(['scope' => $scope], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        }
        $answer = $this->authenticatedCall(Routes::OAUTH_TOKEN, $form, $this->clientCredential($clientAuth, 'requestTransactionToken()'), $dpop);
        $token = is_array($answer) ? ($answer['access_token'] ?? null) : null;
        if (!is_string($token) || $token === '' || ($answer['issued_token_type'] ?? null) !== self::TRANSACTION_TOKEN_TYPE) {
            // Never the answer in the message: it may hold a credential.
            throw new LumoAuthValidationError('Unexpected answer to a transaction token request: no token of type ' . self::TRANSACTION_TOKEN_TYPE . '.');
        }

        return new TransactionToken($token, self::lifetime($answer['expires_in'] ?? null), self::TRANSACTION_TOKEN_TYPE);
    }

    // ── Identity Assertion Authorization Grant (ID-JAG, Cross App Access) ─

    /**
     * Exchange the ID token of a user for an identity assertion that names the
     * authorization server of another application. The application presents the
     * assertion there and gets an access token, and the user sees no second consent page.
     *
     *     $assertion = $lumo->auth->requestIdentityAssertion($idToken, 'https://auth.wiki-app.example.com', scopes: ['mcp:read']);
     *
     * $audience is the issuer of the other authorization server, exactly as its
     * discovery document publishes it. It is sent as given, and a trailing slash counts.
     * An assertion lasts five minutes and can be used once, so request one each time.
     *
     * @param list<string>|string|null $scopes sent as one value, in the given order
     * @param string|null $resource the API or MCP server that the access token is for (RFC 8707)
     *
     * @throws LumoAuthValidationError before any request for an empty ID token or audience, and for an answer that is not an assertion
     * @throws LumoAuthConfigError     before any request for a client without a credential
     * @throws LumoAuthApiError        when LumoAuth refuses: `invalid_target` (no policy for the audience), `invalid_scope`,
     *                                 `invalid_grant`, `unauthorized_client`, `access_denied`
     */
    public function requestIdentityAssertion(
        #[\SensitiveParameter]
        string $idToken,
        string $audience,
        array|string|null $scopes = null,
        ?string $resource = null,
        ?ClientAuth $clientAuth = null,
    ): IdentityAssertion {
        if (trim($idToken) === '') {
            throw new LumoAuthValidationError('idToken is required: the ID token of the user.');
        }
        if ($audience === '') {
            throw new LumoAuthValidationError('audience is required: the issuer of the other authorization server.');
        }
        $form = [
            'grant_type' => self::TOKEN_EXCHANGE_GRANT,
            'requested_token_type' => self::IDENTITY_ASSERTION_TOKEN_TYPE,
            'subject_token' => $idToken,
            'subject_token_type' => self::ID_TOKEN_TYPE,
            'audience' => $audience,
        ];
        $scope = self::scopeString($scopes);
        if ($scope !== null) {
            $form['scope'] = $scope;
        }
        if ($resource !== null && $resource !== '') {
            $form['resource'] = $resource;
        }
        $answer = $this->authenticatedCall(Routes::OAUTH_TOKEN, $form, $this->clientCredential($clientAuth, 'requestIdentityAssertion()'));
        $assertion = is_array($answer) ? ($answer['access_token'] ?? null) : null;
        if (!is_string($assertion) || $assertion === '' || ($answer['issued_token_type'] ?? null) !== self::IDENTITY_ASSERTION_TOKEN_TYPE) {
            throw new LumoAuthValidationError('Unexpected answer to an identity assertion request: no assertion of type ' . self::IDENTITY_ASSERTION_TOKEN_TYPE . '.');
        }

        return new IdentityAssertion(
            $assertion,
            self::lifetime($answer['expires_in'] ?? null),
            is_string($answer['scope'] ?? null) ? $answer['scope'] : null,
            $audience,
        );
    }

    /**
     * Present an identity assertion at the token endpoint of the organization that
     * this client is configured for, and get an access token. The application
     * authenticates as a confidential client of that organization. The assertion
     * carries the audience and the resource, so the request names neither.
     *
     *     $tokens = $lumo->auth->redeemIdentityAssertion($assertion);
     *
     * With $dpop the access token is bound to that key. The answer never holds a
     * refresh token: when the access token expires, request a new assertion and redeem
     * it. The call is not repeated after a refusal, because an assertion works once.
     *
     * @param IdentityAssertion|string $assertion the answer of requestIdentityAssertion(), or the assertion
     * @param list<string>|string|null $scopes fewer scopes than the assertion holds
     * @return array<string, mixed> the token response: `access_token`, `token_type`, `expires_in`, `scope`
     *
     * @throws LumoAuthValidationError before any request for an empty assertion, and for an answer without an access token
     * @throws LumoAuthConfigError     before any request for a client without a credential
     */
    public function redeemIdentityAssertion(
        #[\SensitiveParameter]
        IdentityAssertion|string $assertion,
        array|string|null $scopes = null,
        ?ClientAuth $clientAuth = null,
        ?DpopProofSigner $dpop = null,
    ): array {
        $jwt = $assertion instanceof IdentityAssertion ? $assertion->assertion : $assertion;
        if ($jwt === '') {
            throw new LumoAuthValidationError('assertion is required: the identity assertion.');
        }
        $form = ['grant_type' => self::JWT_BEARER_GRANT, 'assertion' => $jwt];
        $scope = self::scopeString($scopes);
        if ($scope !== null) {
            $form['scope'] = $scope;
        }
        $answer = $this->authenticatedCall(Routes::OAUTH_TOKEN, $form, $this->clientCredential($clientAuth, 'redeemIdentityAssertion()'), $dpop);
        if (!is_array($answer) || !is_string($answer['access_token'] ?? null) || $answer['access_token'] === '') {
            throw new LumoAuthValidationError('Unexpected answer to the redemption of an identity assertion: no access_token.');
        }

        return $answer;
    }

    /**
     * One form request to the token endpoint or the backchannel authentication endpoint
     * for LumoAuthAgent, with the agent's own authentication.
     *
     * @internal
     *
     * @param array<string, string> $form
     * @param array<string, string> $headers
     * @return array<string, mixed>
     */
    public function agentRequest(string $route, #[\SensitiveParameter] array $form, ?ClientAuth $clientAuth = null, ?DpopProofSigner $dpop = null, #[\SensitiveParameter] array $headers = [], bool $auth = false): array
    {
        if ($clientAuth !== null) {
            return (array) $this->authenticatedCall($route, $form, $clientAuth, $dpop);
        }

        return (array) $this->http->call($route, form: $form, headers: $headers, auth: $auth, dpop: $dpop);
    }

    /**
     * The client authentication of a call that needs a credential: $clientAuth, or the
     * client ID and secret of this client.
     *
     * @throws LumoAuthConfigError before any request for a client without a credential
     */
    private function clientCredential(?ClientAuth $clientAuth, string $what): ClientAuth
    {
        if ($clientAuth !== null && $clientAuth->method !== ClientAuth::NONE) {
            return $clientAuth;
        }
        if ($clientAuth === null && $this->clientId !== null && $this->clientId !== '' && $this->clientSecret !== null) {
            return ClientAuth::secretBasic($this->clientId, $this->clientSecret->reveal());
        }

        throw new LumoAuthConfigError(sprintf('%s needs a client credential. Create LumoAuth with clientId and clientSecret (LUMOAUTH_CLIENT_ID, LUMOAUTH_CLIENT_SECRET), or pass clientAuth.', $what));
    }

    /**
     * An agent API key (`agk_`) does not expire, so it is never a subject token or an
     * actor token. The message does not hold the value.
     *
     * @throws LumoAuthConfigError before any request
     */
    private static function refuseAgentKey(#[\SensitiveParameter] ?string ...$tokens): void
    {
        foreach ($tokens as $token) {
            if ($token !== null && str_starts_with($token, 'agk_')) {
                throw new LumoAuthConfigError('An agent API key is not an access token, so it is never exchanged for another token. This call needs an access token of the agent: give the agent a private key or an enrollment.');
            }
        }
    }

    /** A lifetime in seconds from a JSON number; one that no int can hold is not a lifetime. */
    private static function lifetime(mixed $expiresIn): ?int
    {
        return is_int($expiresIn) || (is_float($expiresIn) && abs($expiresIn) < 1e15) ? (int) $expiresIn : null;
    }

    public function revoke(#[\SensitiveParameter] string $token, ?string $tokenTypeHint = null, ?string $clientId = null, #[\SensitiveParameter] ?string $clientSecret = null): mixed
    {
        $data = ['token' => $token];
        if ($tokenTypeHint) {
            $data['token_type_hint'] = $tokenTypeHint;
        }
        if ($clientId) {
            $data['client_id'] = $clientId;
        }
        if (Input::given($clientSecret, 'clientSecret') !== null) {
            $data['client_secret'] = $clientSecret;
        }

        return $this->http->call(Routes::OAUTH_REVOKE, form: $data, auth: false);
    }

    /**
     * Uses the client's default credential unless `$accessToken` is given.
     *
     * @return array<string, mixed>
     *
     * @throws LumoAuthValidationError before any request when $accessToken is an empty text
     */
    public function userinfo(#[\SensitiveParameter] ?string $accessToken = null): array
    {
        $headers = Input::given($accessToken, 'accessToken') !== null ? ['Authorization' => 'Bearer ' . $accessToken] : [];

        return (array) $this->http->call(Routes::OAUTH_USERINFO, headers: $headers);
    }

    // ── Device authorization grant (RFC 8628) ─────────────────────────────

    /**
     * Start the device authorization grant: LumoAuth answers with a device code (for
     * this program) and a user code (for the person, who enters it at the verification
     * address on another device). Then call pollDeviceToken().
     *
     *     $device = $lumo->auth->deviceAuthorization(['openid', 'offline_access'], clientAuth: ClientAuth::none('client_…'));
     *     echo "Open {$device->verificationUri} and enter {$device->userCode}\n";
     *     $tokens = $lumo->auth->pollDeviceToken($device, clientAuth: ClientAuth::none('client_…'));
     *
     * A public client sends its client ID only; a confidential client authenticates as
     * at the token endpoint. The application needs the device code grant.
     *
     * $authorizationDetails (RFC 9396): a list of objects, each with a `type`, sent as a
     * JSON string.
     *
     * @param list<string>|string|null $scopes
     * @param list<array<string, mixed>>|null $authorizationDetails
     */
    public function deviceAuthorization(array|string|null $scopes = null, ?string $resource = null, ?ClientAuth $clientAuth = null, ?string $clientId = null, ?array $authorizationDetails = null): DeviceAuthorization
    {
        $form = [];
        $scope = self::scopeString($scopes);
        if ($scope !== null) {
            $form['scope'] = $scope;
        }
        if ($resource !== null && $resource !== '') {
            $form['resource'] = $resource;
        }
        self::putAuthorizationDetails($form, $authorizationDetails);
        $auth = $this->resolveClientAuth($clientAuth, $clientId, 'deviceAuthorization()');
        return DeviceAuthorization::fromArray($this->authenticatedCall(Routes::OAUTH_DEVICE_AUTHORIZATION, $form, $auth));
    }

    /**
     * Poll the token endpoint until the person approves the device: wait `interval`
     * seconds (5 by default) between requests, add 5 seconds on `slow_down`, keep going
     * on `authorization_pending`, and stop at the deadline (`expiresIn`, or $timeout).
     *
     * @param DeviceAuthorization|string $device the answer of deviceAuthorization(), or its device code
     * @param (callable(): bool)|null $cancelled checked before every request; true stops polling
     * @return array<string, mixed> the token response
     *
     * @throws LumoAuthApprovalDeniedError  the person refused (`access_denied`)
     * @throws LumoAuthApprovalTimeoutError the code expired (`expired_token`), the deadline passed, or $cancelled said stop
     */
    public function pollDeviceToken(
        DeviceAuthorization|string $device,
        ?int $interval = null,
        ?int $expiresIn = null,
        ?ClientAuth $clientAuth = null,
        ?string $clientId = null,
        ?float $timeout = null,
        ?callable $cancelled = null,
        ?DpopProofSigner $dpop = null,
    ): array {
        $deviceCode = $device instanceof DeviceAuthorization ? $device->deviceCode : $device;
        if ($deviceCode === '') {
            throw new LumoAuthValidationError('The device code is empty.');
        }
        $interval ??= $device instanceof DeviceAuthorization ? $device->interval : 5;
        $expiresIn ??= $device instanceof DeviceAuthorization ? $device->expiresIn : null;
        $auth = $this->resolveClientAuth($clientAuth, $clientId, 'pollDeviceToken()');

        return $this->pollTokenEndpoint(['grant_type' => self::DEVICE_CODE_GRANT, 'device_code' => $deviceCode], $auth, $interval, $timeout ?? $expiresIn, $cancelled, $dpop, 'device');
    }

    // ── Pushed authorization requests (RFC 9126) ─────────────────────────

    /**
     * Push the parameters of an authorization request to LumoAuth and get a
     * `request_uri` for them. The browser then gets an address with only `client_id`
     * and `request_uri` (authorizationUrlForPushedRequest()), so no parameter travels
     * through it. Needed when the application has "Require PAR" or a FAPI profile.
     *
     *     $pushed = $lumo->auth->pushAuthorizationRequest([
     *         'response_type' => 'code', 'redirect_uri' => $redirect, 'scope' => 'openid profile',
     *         'state' => $state, 'code_challenge' => $challenge, 'code_challenge_method' => 'S256',
     *     ], ClientAuth::secretBasic($clientId, $secret));
     *     header('Location: ' . $lumo->auth->authorizationUrlForPushedRequest($clientId, $pushed));
     *
     * $params may hold a signed request object instead (`['request' => $jwt]`, see
     * createRequestObject()). $dpop binds the code to a DPoP key.
     *
     * $authorizationDetails (RFC 9396), or a list under `$params['authorization_details']`,
     * is sent as a JSON string. With a signed `request`, put it in the request object
     * (createRequestObject()) instead.
     *
     * @param array<string, mixed> $params
     * @param list<array<string, mixed>>|null $authorizationDetails
     */
    public function pushAuthorizationRequest(array $params, ?ClientAuth $clientAuth = null, ?DpopProofSigner $dpop = null, ?array $authorizationDetails = null): PushedAuthorizationRequest
    {
        if (isset($params['request_uri'])) {
            throw new LumoAuthValidationError('A pushed authorization request cannot carry request_uri (RFC 9126 section 2.1).');
        }
        if (is_array($params['authorization_details'] ?? null)) {
            if ($authorizationDetails !== null) {
                throw new LumoAuthValidationError('Pass authorization_details once: in $params or as authorizationDetails.');
            }
            $authorizationDetails = $params['authorization_details'];
            unset($params['authorization_details']);
        }
        $form = [];
        foreach ($params as $name => $value) {
            if (is_array($value) || is_object($value)) {
                throw new LumoAuthValidationError(sprintf('The parameter "%s" must be a string or a number.', (string) $name));
            }
            if ($value !== null && $value !== '') {
                $form[(string) $name] = (string) $value;
            }
        }
        self::putAuthorizationDetails($form, $authorizationDetails);
        if (!isset($form['request']) && !isset($form['response_type'])) {
            $form['response_type'] = 'code';
        }
        $auth = $this->resolveClientAuth($clientAuth, isset($form['client_id']) ? $form['client_id'] : null, 'pushAuthorizationRequest()');
        return PushedAuthorizationRequest::fromArray($this->authenticatedCall(Routes::OAUTH_PAR, $form, $auth, $dpop));
    }

    /** The authorization address for a pushed request: only `client_id` and `request_uri`. */
    public function authorizationUrlForPushedRequest(string $clientId, PushedAuthorizationRequest|string $requestUri): string
    {
        $uri = $requestUri instanceof PushedAuthorizationRequest ? $requestUri->requestUri : $requestUri;
        if ($clientId === '' || $uri === '') {
            throw new LumoAuthValidationError('The client ID and the request_uri are required.');
        }

        return $this->http->url(Routes::OAUTH_AUTHORIZE) . '?' . http_build_query(['client_id' => $clientId, 'request_uri' => $uri], '', '&', PHP_QUERY_RFC3986);
    }

    // ── CIBA for an application (OpenID CIBA Core, poll mode) ────────────

    /**
     * Ask LumoAuth to authenticate a person on their own device: LumoAuth sends them a
     * push prompt or an e-mail with a link to their sign-in requests, and this program
     * polls for the tokens with pollBackchannelToken(). Name the person with exactly one
     * of $loginHint (e-mail address or username), $idTokenHint or $loginHintToken. The
     * application must be confidential and have CIBA turned on.
     *
     * @param list<string>|string $scopes must include `openid`
     * @param int|null $requestedExpiry seconds that the request stays valid
     */
    public function backchannelAuthorize(
        array|string $scopes,
        ?string $loginHint = null,
        #[\SensitiveParameter]
        ?string $idTokenHint = null,
        #[\SensitiveParameter]
        ?string $loginHintToken = null,
        ?string $bindingMessage = null,
        ?int $requestedExpiry = null,
        ?string $acrValues = null,
        ?ClientAuth $clientAuth = null,
    ): BackchannelAuthorization {
        $hints = array_filter([
            'login_hint' => Input::given($loginHint, 'loginHint'),
            'id_token_hint' => Input::given($idTokenHint, 'idTokenHint'),
            'login_hint_token' => Input::given($loginHintToken, 'loginHintToken'),
        ], static fn (?string $v): bool => $v !== null);
        if (count($hints) !== 1) {
            throw new LumoAuthValidationError('Name the person with exactly one of loginHint, idTokenHint or loginHintToken.');
        }
        $scope = self::scopeString($scopes);
        if ($scope === null) {
            throw new LumoAuthValidationError('A backchannel authentication request needs a scope (with openid).');
        }
        if ($requestedExpiry !== null && $requestedExpiry < 1) {
            throw new LumoAuthValidationError('requestedExpiry must be a positive number of seconds.');
        }
        $form = ['scope' => $scope] + $hints;
        foreach (['binding_message' => $bindingMessage, 'acr_values' => $acrValues] as $name => $value) {
            if ($value !== null && $value !== '') {
                $form[$name] = $value;
            }
        }
        if ($requestedExpiry !== null) {
            $form['requested_expiry'] = (string) $requestedExpiry;
        }
        $auth = $this->resolveClientAuth($clientAuth, null, 'backchannelAuthorize()');
        return BackchannelAuthorization::fromArray($this->authenticatedCall(Routes::OAUTH_BACKCHANNEL_AUTHORIZE, $form, $auth));
    }

    /**
     * Poll the token endpoint with the CIBA grant until the person answers. The same
     * rules as pollDeviceToken(): the interval of the request (5 seconds by default),
     * +5 seconds on `slow_down`, `access_denied` and `expired_token` end the wait.
     *
     * @param BackchannelAuthorization|string $request the answer of backchannelAuthorize(), or its auth_req_id
     * @param (callable(): bool)|null $cancelled checked before every request; true stops polling
     * @return array<string, mixed> the token response
     *
     * @throws LumoAuthApprovalDeniedError  the person refused
     * @throws LumoAuthApprovalTimeoutError the request expired, the deadline passed, or $cancelled said stop
     */
    public function pollBackchannelToken(
        BackchannelAuthorization|string $request,
        ?int $interval = null,
        ?int $expiresIn = null,
        ?ClientAuth $clientAuth = null,
        ?float $timeout = null,
        ?callable $cancelled = null,
        ?DpopProofSigner $dpop = null,
    ): array {
        $authReqId = $request instanceof BackchannelAuthorization ? $request->authReqId : $request;
        if ($authReqId === '') {
            throw new LumoAuthValidationError('The auth_req_id is empty.');
        }
        $interval ??= $request instanceof BackchannelAuthorization ? $request->interval : 5;
        $expiresIn ??= $request instanceof BackchannelAuthorization ? $request->expiresIn : null;
        $auth = $this->resolveClientAuth($clientAuth, null, 'pollBackchannelToken()');

        return $this->pollTokenEndpoint(['grant_type' => self::CIBA_GRANT, 'auth_req_id' => $authReqId], $auth, $interval, $timeout ?? $expiresIn, $cancelled, $dpop, 'backchannel');
    }

    // ── Introspection (RFC 7662) ─────────────────────────────────────────

    /**
     * Ask LumoAuth whether a token is active, and for its claims. `['active' => false]`
     * is a normal answer (expired, revoked, unknown, or a token that was not issued to
     * this application or to an API in its audience), not an error. A public client
     * cannot introspect.
     *
     * @param string|null $tokenTypeHint `access_token` or `refresh_token`
     * @return array<string, mixed> the RFC 7662 answer: `active`, and for an active token `sub`, `scope`, `client_id`, `exp`,
     *         `authorization_details` (RFC 9396) when the token carries them, … Read the details with
     *         `AuthorizationDetails::of($answer)`.
     */
    public function introspect(#[\SensitiveParameter] string $token, ?string $tokenTypeHint = null, ?ClientAuth $clientAuth = null): array
    {
        if (trim($token) === '') {
            throw new LumoAuthValidationError('The token to introspect is empty.');
        }
        $form = ['token' => $token];
        if ($tokenTypeHint !== null && $tokenTypeHint !== '') {
            $form['token_type_hint'] = $tokenTypeHint;
        }
        $auth = $this->resolveClientAuth($clientAuth, null, 'introspect()');
        if ($auth->method === ClientAuth::NONE) {
            throw new LumoAuthValidationError('A public client cannot introspect tokens (RFC 7662 section 2.1): pass clientAuth with a secret or a key.');
        }
        $answer = $this->authenticatedCall(Routes::OAUTH_INTROSPECT, $form, $auth);
        if (!is_array($answer) || !is_bool($answer['active'] ?? null)) {
            throw new LumoAuthValidationError('Unexpected introspection response: no "active" member.');
        }

        return $answer;
    }

    // ── Dynamic client registration (RFC 7591 / RFC 7592) ────────────────

    /**
     * Register an OAuth client from its metadata (`client_name`, `redirect_uris`,
     * `grant_types`, `token_endpoint_auth_method`, `jwks`, …). With $initialAccessToken
     * it is sent as `Authorization: Bearer`; without one the client's API key is sent
     * when it has one (it needs the `admin:clients:register` scope), else nothing (open
     * registration, when the organization allows it).
     *
     * The answer holds `client_id`, `client_secret` (for a confidential client),
     * `registration_access_token` and `registration_client_uri`. Store the secret and the
     * registration access token like passwords: LumoAuth shows them once.
     *
     * @param array<string, mixed> $metadata
     * @return array<string, mixed>
     */
    public function registerClient(array $metadata, #[\SensitiveParameter] ?string $initialAccessToken = null): array
    {
        if ($metadata === []) {
            throw new LumoAuthValidationError('Client metadata is required (at least redirect_uris or grant_types).');
        }
        $headers = [];
        if (Input::given($initialAccessToken, 'initialAccessToken') !== null) {
            $headers['Authorization'] = 'Bearer ' . $initialAccessToken;
        } elseif (($apiKey = $this->http->apiKey()) !== null) {
            $headers['X-API-Key'] = $apiKey;
        }

        return (array) $this->http->call(Routes::OAUTH_REGISTER_CLIENT, json: $metadata, headers: $headers, auth: false);
    }

    /**
     * Read the stored metadata of a registered client with its registration access
     * token (RFC 7592 section 2.1). The answer never holds the secret or the token.
     *
     * @return array<string, mixed>
     */
    public function getClientConfiguration(string $clientId, #[\SensitiveParameter] string $registrationAccessToken): array
    {
        if ($clientId === '' || $registrationAccessToken === '') {
            throw new LumoAuthValidationError('The client ID and the registration access token are required.');
        }

        return (array) $this->http->call(Routes::OAUTH_GET_CLIENT_CONFIGURATION, ['clientId' => $clientId], headers: ['Authorization' => 'Bearer ' . $registrationAccessToken], auth: false);
    }

    // ── Signed request objects (JAR, RFC 9101) and JARM ──────────────────

    /**
     * Sign the parameters of an authorization request as a request object: header
     * `typ: oauth-authz-req+jwt`, `alg` and `kid` of the key; claims = $params plus `iss`
     * = the client ID, `aud` = the issuer, `iat`, `nbf`, `exp` (at most 10 minutes
     * later) and a random `jti`. Send it by pushAuthorizationRequest(['request' => $jwt])
     * or as the `request` parameter. Register the key's public part on the application
     * (and RS*, PS* or ES* as its algorithm: LumoAuth does not take EdDSA here).
     *
     * $authorizationDetails (RFC 9396), or a list under `$params['authorization_details']`,
     * becomes the JSON array claim `authorization_details`.
     *
     * @param array<string, mixed> $params the authorize parameters (`response_type` defaults to `code`)
     * @param string|null $clientId defaults to $params['client_id'], then to the client's configured ID
     * @param int $lifetime seconds until `exp`, 1 to 600
     * @param list<array<string, mixed>>|null $authorizationDetails
     */
    public function createRequestObject(array $params, SigningKey $key, ?string $clientId = null, int $lifetime = 300, ?int $now = null, ?array $authorizationDetails = null): string
    {
        $clientId ??= is_string($params['client_id'] ?? null) ? $params['client_id'] : $this->clientId;
        if ($clientId === null || $clientId === '') {
            throw new LumoAuthValidationError('A request object needs the client ID.');
        }
        if (!in_array($key->alg, self::SIGNED_MESSAGE_ALGS, true)) {
            throw new LumoAuthValidationError(sprintf('LumoAuth accepts request objects signed with %s, not %s.', implode(', ', self::SIGNED_MESSAGE_ALGS), $key->alg));
        }
        if ($lifetime < 1 || $lifetime > 600) {
            throw new LumoAuthValidationError('The lifetime of a request object is 1 to 600 seconds.');
        }
        foreach (['iss', 'aud', 'iat', 'nbf', 'exp', 'jti', 'request', 'request_uri'] as $reserved) {
            if (array_key_exists($reserved, $params)) {
                throw new LumoAuthValidationError(sprintf('"%s" is set by createRequestObject() and cannot be a parameter.', $reserved));
            }
        }
        if (array_key_exists('authorization_details', $params)) {
            if ($authorizationDetails !== null) {
                throw new LumoAuthValidationError('Pass authorization_details once: in $params or as authorizationDetails.');
            }
            $given = $params['authorization_details'];
            $authorizationDetails = is_string($given) ? json_decode($given, true) : $given;
            if (!is_array($authorizationDetails)) {
                throw new LumoAuthValidationError('authorization_details must be a list of objects (or its JSON).');
            }
            unset($params['authorization_details']);
        }
        $now ??= (int) ($this->clock)();
        $claims = ['response_type' => 'code'] + $params;
        if ($authorizationDetails !== null && $authorizationDetails !== []) {
            // A JSON array claim inside a request object (RFC 9396 section 3, RFC 9101).
            $claims['authorization_details'] = AuthorizationDetails::assertValid($authorizationDetails);
        }
        $claims['client_id'] = $clientId;
        $claims += [
            'iss' => $clientId,
            'aud' => $this->http->issuer(),
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + $lifetime,
            'jti' => Base64Url::encode(random_bytes(24)),
        ];

        return Jws::sign(['typ' => self::REQUEST_OBJECT_TYP], $claims, $key);
    }

    /**
     * Verify the `response` JWT of a callback with a JWT response mode (`jwt`,
     * `query.jwt`, `fragment.jwt`, `form_post.jwt`; JARM) before its code or error is
     * used: the signature against the organization's keys (from its discovery
     * document), `iss` = the issuer, `aud` = $clientId, `exp`, and `state` when you pass
     * $expectedState. `alg: none` and the HMAC algorithms are refused.
     *
     * @return array<string, mixed> the response parameters: `code`, `state`, `iss`, or `error`, `error_description`, `state`, `iss`
     *
     * @throws LumoAuthTokenError RESPONSE_INVALID (or a key lookup code) when the response is not acceptable
     */
    public function verifyAuthorizationResponse(#[\SensitiveParameter] string $responseJwt, ?string $clientId = null, ?string $expectedState = null, ?float $now = null): array
    {
        $clientId ??= $this->clientId;
        if ($clientId === null || $clientId === '') {
            throw new LumoAuthValidationError('Verifying an authorization response needs the client ID (its aud).');
        }
        $refuse = static fn (string $why): LumoAuthTokenError => new LumoAuthTokenError('The authorization response is not acceptable: ' . $why, 'RESPONSE_INVALID');
        try {
            $parts = Jws::split($responseJwt);
        } catch (LumoAuthValidationError) {
            throw $refuse('it is not a JWT');
        }
        $alg = $parts['header']['alg'] ?? null;
        if (!is_string($alg) || !in_array($alg, self::SIGNED_MESSAGE_ALGS, true)) {
            throw $refuse(sprintf('the algorithm "%s" is not accepted', is_string($alg) ? $alg : '?'));
        }
        $now ??= ($this->clock)();
        $issuer = $this->http->issuer();
        $kid = is_string($parts['header']['kid'] ?? null) ? $parts['header']['kid'] : null;
        $key = $this->jwks()->keyFor($kid, $now);
        try {
            $valid = Jwk::verify($key, $alg, $parts['signingInput'], $parts['signature']);
        } catch (LumoAuthValidationError $e) {
            throw $refuse('the signing key does not fit: ' . $e->getMessage());
        }
        if (!$valid) {
            throw $refuse('the signature is invalid');
        }
        $claims = $parts['payload'];
        if (!is_string($claims['iss'] ?? null) || rtrim($claims['iss'], '/') !== rtrim($issuer, '/')) {
            throw $refuse('it comes from another issuer');
        }
        $aud = $claims['aud'] ?? null;
        if (!(is_string($aud) && $aud === $clientId) && !(is_array($aud) && in_array($clientId, $aud, true))) {
            throw $refuse('it is for another client');
        }
        if (!is_int($claims['exp'] ?? null) && !is_float($claims['exp'] ?? null)) {
            throw $refuse('it has no exp');
        }
        if ($now - self::CLOCK_SKEW >= $claims['exp']) {
            throw $refuse('it has expired');
        }
        if ($expectedState !== null && !(is_string($claims['state'] ?? null) && hash_equals($expectedState, $claims['state']))) {
            throw $refuse('the state does not match');
        }
        unset($claims['aud'], $claims['exp'], $claims['iat'], $claims['nbf']);

        return $claims;
    }

    // ── Client attestation (attest_jwt_client_auth) ──────────────────────

    /**
     * The two headers of attestation-based client authentication: the attestation JWT
     * as given and a new proof of possession signed with the instance key (aud = the
     * issuer). ClientAuth::attestation() sends them for you on the token, PAR,
     * device, backchannel and introspection calls.
     *
     * @param string|null $clientId defaults to the `sub` of the attestation
     * @return array{OAuth-Client-Attestation: string, OAuth-Client-Attestation-PoP: string}
     */
    public function clientAttestationHeaders(#[\SensitiveParameter] string $attestation, SigningKey $instanceKey, ?string $challenge = null, ?string $clientId = null): array
    {
        return ClientAttestation::headers($attestation, $instanceKey, $clientId, $this->http->issuer(), $challenge, now: (int) ($this->clock)());
    }

    /**
     * @param array<string, string> $data
     * @param array<string, string> $headers
     * @return array<string, mixed>
     */
    private function tokenRequest(#[\SensitiveParameter] array $data, #[\SensitiveParameter] array $headers = [], ?DpopProofSigner $dpop = null): array
    {
        // Token endpoints authenticate via the form body or HTTP Basic — never inject the client's default credential.
        return (array) $this->http->call(Routes::OAUTH_TOKEN, form: $data, headers: $headers, auth: false, dpop: $dpop);
    }

    /**
     * A form request with client authentication. The authentication is applied for every
     * attempt, so that a DPoP nonce retry carries a new assertion or attestation proof
     * (LumoAuth accepts each `jti` once). The form is $before, then the authentication
     * members, then $after.
     *
     * @param array<string, string> $before
     * @param array<string, string> $after
     */
    private function authenticatedCall(string $route, array $before, ClientAuth $auth, ?DpopProofSigner $dpop = null, array $after = []): mixed
    {
        $issuer = $this->http->issuer();

        return $this->http->call($route, auth: false, dpop: $dpop, prepare: static function () use ($before, $after, $auth, $issuer): array {
            $form = $before;
            $headers = $auth->apply($form, $issuer);

            return [$form + $after, $headers];
        });
    }

    /**
     * @param array<string, string> $form
     * @param (callable(): bool)|null $cancelled
     * @return array<string, mixed>
     */
    private function pollTokenEndpoint(#[\SensitiveParameter] array $form, ClientAuth $auth, int $interval, ?float $timeout, ?callable $cancelled, ?DpopProofSigner $dpop, string $what): array
    {
        $interval = max(1, $interval);
        $deadline = $timeout === null ? null : ($this->clock)() + $timeout;
        $label = $what === 'device' ? 'device code' : 'backchannel authentication request';
        while (true) {
            if ($deadline !== null && ($this->clock)() + $interval > $deadline) {
                throw new LumoAuthApprovalTimeoutError(sprintf('Nobody approved the %s before it expired.', $label));
            }
            ($this->sleep)((float) $interval);
            if ($cancelled !== null && $cancelled()) {
                throw new LumoAuthApprovalTimeoutError(sprintf('Polling for the %s was stopped.', $label));
            }
            try {
                $answer = $this->authenticatedCall(Routes::OAUTH_TOKEN, $form, $auth, $dpop);
                if (!is_array($answer) || !is_string($answer['access_token'] ?? null) || $answer['access_token'] === '') {
                    // A 2xx answer without a token is not an approval.
                    throw new LumoAuthValidationError(sprintf('Unexpected answer to the token request for the %s: no access_token.', $label));
                }

                return $answer;
            } catch (LumoAuthApiError $e) {
                switch ($e->errorCode) {
                    case 'authorization_pending':
                        break;
                    case 'slow_down':
                        $interval += self::SLOW_DOWN_SECONDS;
                        break;
                    case 'access_denied':
                        throw new LumoAuthApprovalDeniedError(sprintf('The person denied the %s: %s', $label, $e->getMessage()), $e->body);
                    case 'expired_token':
                        throw new LumoAuthApprovalTimeoutError(sprintf('The %s expired: %s', $label, $e->getMessage()), $e->body);
                    default:
                        throw $e;
                }
            }
        }
    }

    private function resolveClientAuth(?ClientAuth $clientAuth, ?string $clientId, string $what): ClientAuth
    {
        if ($clientAuth !== null) {
            if ($clientId !== null && $clientId !== $clientAuth->clientId) {
                throw new LumoAuthValidationError('clientAuth is for another client than clientId.');
            }

            return $clientAuth;
        }
        $id = $clientId ?? $this->clientId;
        if ($id === null || $id === '') {
            throw new LumoAuthValidationError(sprintf('%s needs client authentication: pass clientAuth, or create LumoAuth with clientId (and clientSecret for a confidential application).', $what));
        }
        if ($id === $this->clientId && $this->clientSecret !== null) {
            return ClientAuth::secretBasic($id, $this->clientSecret->reveal());
        }

        return ClientAuth::none($id);
    }

    private function jwks(): JwksCache
    {
        return $this->jwks ??= new JwksCache(
            $this->http->issuer(),
            fn (string $url): mixed => $this->http->request('GET', $url, auth: false, maxBody: HttpClient::MAX_METADATA_BYTES),
            $this->http->baseUrl() . $this->http->orgPath(''),
        );
    }

    /**
     * Put RFC 9396 details into a query or form parameter (a JSON string). An
     * `authorization_details` list given through $extra is serialized too.
     *
     * @param array<string, mixed> $params
     * @param list<array<string, mixed>>|null $details
     */
    private static function putAuthorizationDetails(array &$params, ?array $details): void
    {
        if (is_array($params['authorization_details'] ?? null)) {
            if ($details !== null) {
                throw new LumoAuthValidationError('Pass authorization_details once.');
            }
            $details = $params['authorization_details'];
            unset($params['authorization_details']);
        }
        if ($details !== null && $details !== []) {
            if (isset($params['authorization_details'])) {
                throw new LumoAuthValidationError('Pass authorization_details once.');
            }
            $params['authorization_details'] = AuthorizationDetails::toJson($details);
        }
    }

    /**
     * RFC 9396 details of a token request: null leaves the parameter out (the whole
     * grant), `[]` sends `[]` (none), a list sends that subset.
     *
     * @param array<string, string> $form
     * @param list<array<string, mixed>>|null $details
     */
    private static function putTokenAuthorizationDetails(array &$form, ?array $details): void
    {
        if ($details !== null) {
            $form['authorization_details'] = $details === [] ? '[]' : AuthorizationDetails::toJson($details);
        }
    }

    /** @param list<string>|string|null $scopes */
    private static function scopeString(array|string|null $scopes): ?string
    {
        if (is_array($scopes)) {
            $scopes = implode(' ', array_values(array_filter($scopes, static fn ($s): bool => is_string($s) && $s !== '')));
        }
        $scopes = $scopes === null ? '' : trim($scopes);

        return $scopes === '' ? null : $scopes;
    }

    /** @return array<string, mixed> the members without the credentials */
    public function __debugInfo(): array
    {
        return ['http' => $this->http, 'clientId' => $this->clientId, 'hasClientSecret' => $this->clientSecret !== null];
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \LogicException('An Auth namespace holds credentials and cannot be serialized.');
    }
}
