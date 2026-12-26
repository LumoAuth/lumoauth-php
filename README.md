# lumoauth/lumoauth

This is the core of the LumoAuth PHP SDK. It lets a PHP application ask [LumoAuth](https://lumoauth.dev)
who may do what: role-based permissions, relationships (Zanzibar) and attribute-based
policies (ABAC). It also covers OAuth 2.1 sign-in, AI agents, human approvals,
just-in-time (JIT) permissions, token exchange and request signing for AAuth.

This page covers the essentials. The [full guide](https://github.com/lumoauth/sdk-php#readme)
has a section for every feature, the complete API reference and a troubleshooting table.
For Symfony and Laravel, install [`lumoauth/symfony-bundle`](https://packagist.org/packages/lumoauth/symfony-bundle)
or [`lumoauth/laravel`](https://packagist.org/packages/lumoauth/laravel) as well.

## Requirements

- PHP 8.1 or later with `ext-json`.
- A PSR-18 HTTP client with PSR-17 factories, such as Guzzle. The SDK finds an installed
  client on its own.
- `ext-sodium` for AAuth signing.

## Install

```bash
composer require lumoauth/lumoauth guzzlehttp/guzzle
```

The command installs the latest version.
[Packagist](https://packagist.org/packages/lumoauth/lumoauth) lists the versions.

## Quick start

```php
use LumoAuth\LumoAuth;

$lumo = new LumoAuth(apiKey: getenv('LUMOAUTH_API_KEY'), orgId: 'acme-corp');

if ($lumo->permissions->check('document.edit')) {
    // allowed
}

$canView  = $lumo->zanzibar->isViewer('document:readme', 'user:bob');
$decision = $lumo->abac->check('document', 'read', 'doc-123');   // needs a user or agent token
```

## Configuration

Every argument is optional. A missing value is read from the environment.

| Argument | Environment variable | Default |
|---|---|---|
| `apiKey` | `LUMOAUTH_API_KEY` | none; sent as `X-API-Key` |
| `baseUrl` | `LUMOAUTH_URL` | `https://app.lumoauth.dev` (EU: `https://eu.app.lumoauth.dev`) |
| `orgId` | `LUMOAUTH_ORG_ID` | none; needed for calls inside an organization, unless `customDomain` is set |
| `tokenProvider` | none | a callable with no arguments that returns a bearer token; it wins over `apiKey` |
| `clientId`, `clientSecret` | `LUMOAUTH_CLIENT_ID`, `LUMOAUTH_CLIENT_SECRET` | none; the credentials of a confidential application, used only by `poppy` |
| `customDomain` | `LUMOAUTH_CUSTOM_DOMAIN` | none; the organization's own domain, such as `auth.acme.com`. It replaces `baseUrl`. |
| `httpClient`, `requestFactory`, `streamFactory` | none | discovered |

```php
$lumo = new LumoAuth();                                       // everything from the environment
$lumo = new LumoAuth(apiKey: 'lmk_…', orgId: 'acme-corp');    // explicit
$lumo = new LumoAuth(tokenProvider: fn () => $session->get('access_token'));
```

## Use a custom domain

An organization can serve LumoAuth on its own domain, for example
`https://auth.acme.com`. Pass the domain as `customDomain`, and the client sends every
request to it:

```php
use LumoAuth\LumoAuth;

$lumo = new LumoAuth(
    customDomain: 'auth.acme.com',           // or 'https://auth.acme.com'
    apiKey: getenv('LUMOAUTH_API_KEY'),
);

if ($lumo->permissions->check('document.edit')) {
    // allowed
}

$issuer = $lumo->issuer();   // https://auth.acme.com
```

- **The organization ID is not needed.** When you pass `orgId` too, the SDK never puts it
  in a path.
- **No path has an `/orgs/...` segment.** `/orgs/acme-corp/api/v1/oauth/token` is
  `/api/v1/oauth/token` on the custom domain. `/api/v1/authz/check` stays the same.
- **The issuer is the bare domain,** `https://auth.acme.com`. `$lumo->issuer()` returns it.
  AAuth is the exception: its issuer keeps the platform form, and `AAuthClient::issuer()`
  returns it.
- **The custom domain wins over `baseUrl`.** The SDK does not use the base URL for any
  request.

The value is a host name or an `https://` origin. A value with a path, a query, a
fragment or credentials throws `LumoAuthConfigError` when the client is created. The
generated client of `api()` cannot use a custom domain: create a second client without
`customDomain` for it.

## Credentials and scopes

| Credential | What it can call |
|---|---|
| Organization API key (`lmk_…`) | Permission checks, Zanzibar checks and the generated admin API. ABAC, agent, approval and JIT calls do not accept API keys. |
| User access token (`tokenProvider`) | Calls made for the signed-in user. Some calls need a scope; see below. |
| Agent credential (`LumoAuthAgent`: a stored enrollment, a private key, a client secret or an API key `agk_…`) | The agent calls, permission checks and Zanzibar checks, limited by the agent's capabilities |
| Client ID and client secret of a confidential application (`clientId`, `clientSecret`) | Only the `poppy` calls, with HTTP Basic. The application needs the `poppy:verify` scope. |

A user access token needs these scopes. The blanket `admin` scope satisfies all of them.

| Call | Scope |
|---|---|
| `permissions->list()`, `permissions->listSlugs()` | `authz:read` |
| ABAC checks and attribute reads | `abac:read` |
| ABAC attribute writes | `abac:write` |
| `jit->pending()` | `jit:approve` |
| `agents->register()` | `admin:agents:write` |

Asking about a user or agent other than the caller needs the `authz:check` scope
on the access token or the organization API key. When you sign
users in and list their permissions, request `authz:read` together with `openid profile email`.

## Namespaces

| Namespace | Example |
|---|---|
| `permissions` | `check('document.edit')`, `check('document.edit', userId: $sub)`, `checkAny([...])`, `checkAll([...])`, `checkBulk([...])`, `listSlugs()` |
| `zanzibar` | `check('document:1', 'viewer', 'user:bob')`, `isOwner(...)`, `expand('document:1', 'viewer')` |
| `abac` | `isAllowed('document', 'read', 'd1', ['pep' => ['ip' => $ip]])`, `checkBulk([...], $environment)`, `myAttributes()`, `setUserAttribute(...)` |
| `agents` | `ask('email:send', $ctx)`, `isAllowed(...)`, `me()`, `capabilities()`, `budget()`, `reportUsage($tokens, $costUsd)`, `register(...)`, `authorizeMcpTool($serverId, $tool)` |
| `approvals` | `require(taskId: …, reason: …, call: ['name' => …, 'arguments' => …])` (returns only for an approval whose use LumoAuth counted), `requestAndWait(...)->isApproved()`, `redeem($token)`, `create()`, `status()`, `wait()` |
| `jit` | `createTask(...)`, `request($taskId, $authorizationDetails)`, `status($id)`, `token($id)`, `redeem(token: …)` or `redeem(grantId: …)`, `completeTask($taskId)` |
| `auth` | `authorizationUrl(...)`, `exchangeCode(...)`, `refreshToken(...)`, `clientCredentials(...)`, `tokenExchange(...)`, `revoke(...)`, `userinfo()` |
| `delegation` | `exchange($subjectToken, $actorToken, resource: 'https://api.example.com')`, `Delegation::parseActorChain($jwt)` |
| `mcp` | `getToken('https://mcp.example.com/mcp')`, `authorizeTool(serverId: 'mcp_…', subjectType: 'user', subjectId: $sub, tool: 'search')` |
| `poppy` | `verifyRequest($method, $url, $headers, requiredScope: 'orders:read')`, `guard($publicOrigin)->verify(...)`, `getSessionStatus($personalAgent, $sid)`, `endSession($personalAgent, $sid)` |

**Checks about another subject.** The permission checks take `userId:` (the LumoAuth user
ID, a UUID: the `sub` of the user's tokens) or `agentId:` (an `agt_…` ID). The SDK sends
it as `subject: {"type": "user"|"agent", "id": …}`. Without `authz:check` the server
answers 403 `INSUFFICIENT_PERMISSIONS`. An unknown ID throws `LumoAuthNotFoundError`
(`SUBJECT_NOT_FOUND`).

**ABAC environment.** The SDK sends the ABAC context as the policy `environment`. A bulk
check uses one environment for every entry, so pass it once as the second argument of
`checkBulk()`. Entries with different contexts throw `LumoAuthValidationError`.

In ABAC and `agents->ask()` contexts, the server sets `ip`, `userAgent`, `requestMethod`
and `requestPath` from the request that it received. Values that you pass under those
names are kept under `pep`.

**Token exchange.** `auth->tokenExchange()` declares the type of each token with
`Auth::ACCESS_TOKEN_TYPE` (the default), `Auth::JWT_TOKEN_TYPE`, `Auth::ID_TOKEN_TYPE` or
`Auth::REFRESH_TOKEN_TYPE`. The server answers a type mismatch with `invalid_grant`. A
refresh token cannot be the subject when an agent acts for a user. The `resource`
argument (an RFC 8707 https URL) becomes the token's `aud`; LumoAuth does not set `aud`
from `audience`.

**MCP tokens.** `mcp->getToken($serverId)` sends the server ID as `resource`, so the token's
`aud` names the MCP server. The server ID must be the MCP server's https URL, such as
`https://mcp.example.com/mcp`. Any other value, such as `urn:mcp:finance`, throws
`LumoAuthValidationError` before a request is sent. The token works only at that one MCP
server, and LumoAuth's own API rejects it. A server that requires DPoP needs a DPoP-bound
exchange.

**MCP tool checks.** An MCP server calls `mcp->authorizeTool()` with its own client
credentials token (scope `mcp:authorize`). It never forwards the caller's token. It
passes the `sub` of the verified MCP token as the subject. An agent can ask about itself
with `agents->authorizeMcpTool($serverId, $tool)`. `$serverId` is the registered `mcp_…`
ID. When LumoAuth denies the tool, both methods return a decision with `allowed` set to
`false` and do not throw.

## Verify requests from personal agents

A personal agent is an AI assistant that acts for one person, and it sends a
`Poppy-Session` header to your API, as the Personal Agent Protocol defines. The `poppy`
namespace asks LumoAuth to verify that header. The answer says who the request is from:
the personal agent, the user, the Session and the account.

These calls authenticate with HTTP Basic as a confidential application of your
organization. They never send the API key or a bearer token. The application needs the
`poppy:verify` scope among its allowed scopes.

```php
use LumoAuth\Error\LumoAuthError;
use LumoAuth\LumoAuth;

$lumo = new LumoAuth(
    orgId: 'acme-corp',
    clientId: getenv('LUMOAUTH_CLIENT_ID'),
    clientSecret: getenv('LUMOAUTH_CLIENT_SECRET'),
);

try {
    $who = $lumo->poppy->verifyRequest(
        method: $_SERVER['REQUEST_METHOD'],
        url: 'https://shop.example.com' . $_SERVER['REQUEST_URI'],   // the origin from your configuration
        headers: getallheaders(),
        requiredScope: 'orders:read',
    );
} catch (LumoAuthError $e) {
    error_log($e->getMessage());   // about your own application: never send it to the personal agent
    http_response_code(502);
    exit;
}

if (!$who->active) {
    $who->response->send();   // the status, the headers and the body that LumoAuth gave
    exit;
}

header('Content-Type: application/json');
echo json_encode(['account' => $who->account->sub, 'agent' => $who->clientId]);
```

- **The public origin comes from your configuration.** Never build the URL from the
  `Host` header. `$lumo->poppy->guard($publicOrigin)` returns a `PoppyGuard`. Its
  `verify($method, $target, $headers)` builds the URL from the origin and the raw request
  target.
- **Only five headers are sent to LumoAuth:** `Poppy-Session`, `Poppy-Version`,
  `Poppy-Extensions`, `Authorization` and `DPoP`. Pass all the headers of the request.
- **A rejection is a result.** `active` is `false`, and `response` holds the status, the
  headers and the body for the personal agent. Relay it unchanged with `send()` or
  `toPsrResponse()`.
- **An SDK error is never relayed.** It is about your own application or about the
  connection. Answer the personal agent with a 5xx status.
- **Sessions.** `getSessionStatus($who->clientId, $who->session->sid)` returns the state
  of a Session, and `endSession(...)` ends it.

In Symfony, use the `#[RequirePoppySession]` attribute of `lumoauth/symfony-bundle`. In
Laravel, use the `lumoauth.poppy` middleware of `lumoauth/laravel`. The
[full guide](https://github.com/lumoauth/sdk-php#verify-requests-from-personal-agents)
has both examples, and the LumoAuth documentation describes the endpoints:
[Session verification](https://docs.lumoauth.dev/agents/personal-agent-protocol-verify).

## Agents

`LumoAuthAgent` is the client of an agent. Enroll the machine once from the command
line, as the user that runs the agent. The call prints a link and a code, and a person
approves the agent in the portal:

```php
// enroll.php: run it once with `LUMOAUTH_ORG_ID=acme-corp php enroll.php`
LumoAuth\LumoAuthAgent::enroll(capabilities: ['wires:send']);
```

The key of the enrollment is a file under `~/.lumoauth`, with mode `0600`. Keep that
directory outside the web root, or set `LUMOAUTH_HOME` to a directory that the web
server never serves. After the enrollment the agent gets its access token with the
stored key, renews the token before it expires, and sends it with every call:

```php
use LumoAuth\LumoAuthAgent;

$agent = new LumoAuthAgent();   // the enrollment of this machine, or LUMOAUTH_AGENT_* from the environment

if ($agent->isAllowed('wires:send')) {
    $agent->approvals->require(
        taskId: 'wire-7741',
        reason: 'Wire $4,500 to vendor INV-7741',
        onBehalfOf: 'ada@acme.com',
        impact: 'high',
    );
    sendWire();   // runs only after the person approved
}
```

`isAllowed()` is true only when LumoAuth answered with `allowed` as the boolean `true`.
`approvals->require()` polls until the person answers or 90 seconds pass, and it returns
only for an approval. Before it returns it redeems one use of the approval, and
`$result->redemption` holds LumoAuth's answer. Pass `call:` with the name and the
arguments of the tool call, and the approval is good for that call only. A denial throws
`LumoAuthApprovalDeniedError`. An expired request, and a wait that ends first, throw
`LumoAuthApprovalTimeoutError`. To read the outcome as a value, call `requestAndWait()`,
test `$result->isApproved()`, and call `redeem()` before the action.

When the person has no enrolled device, LumoAuth sends no push prompt. It emails a plain
notice and answers 202, or it answers 428 when the email fails. `require()` then throws
`LumoAuthApprovalNotDeliveredError` with `reason` set to `email_fallback_sent` or
`no_enrolled_device`. After a 202, `create()` returns `status` `email_fallback_sent` and
`approval_token` `null`.

An agent that was registered in the portal passes one credential instead:
`LUMOAUTH_AGENT_CLIENT_ID` with `LUMOAUTH_AGENT_PRIVATE_KEY` or
`LUMOAUTH_AGENT_CLIENT_SECRET`, or `LUMOAUTH_AGENT_API_KEY`. The
[full guide](https://github.com/lumoauth/sdk-php#agents) describes enrollment, usage
tracking (`trackUsage()`), tool-call receipts (`reportToolCalls()`) and a user's
approval of one action (`requireUserAuthorization()`).

The client sends its credential only to the origin of its base URL or custom domain,
and it follows no redirect. This includes a Symfony or Guzzle client that you pass. For
another PSR-18 client, use one that follows no redirect.

## Errors

Every exception extends `LumoAuth\Error\LumoAuthError` and has `errorCode`. API errors
also have `statusCode` and the decoded `body`.

| Class | When |
|---|---|
| `LumoAuthAuthenticationError` | 401: the credential is missing, wrong or expired |
| `LumoAuthPermissionDeniedError` | 403: not allowed. `requiredScopes` lists missing scopes. |
| `LumoAuthNotFoundError` | 404 |
| `LumoAuthRateLimitError` | 429. `retryAfter` is the wait in seconds. |
| `LumoAuthApiError` | any other error status |
| `LumoAuthValidationError` | bad input, caught before the request |
| `LumoAuthConfigError` | a missing `orgId`, a custom domain with a path, a missing `ext-sodium`, or a `poppy` call without a client ID and client secret |
| `LumoAuthNetworkError` | no response (DNS, TLS, timeout) |
| `LumoAuthApprovalNotDeliveredError` | no push prompt was sent. `reason` is `email_fallback_sent` or `no_enrolled_device`. |

```php
use LumoAuth\Error\LumoAuthPermissionDeniedError;

try {
    $slugs = $lumo->permissions->listSlugs();
} catch (LumoAuthPermissionDeniedError $e) {
    $missing = $e->requiredScopes;   // ['authz:read']
}
```

## AAuth (agent identity)

```php
use LumoAuth\AAuth\AAuthClient;
use LumoAuth\AAuth\Signer;

[$pem, $jwks] = Signer::generateKeypair();      // publish $jwks at your agent's JWKS URL
$aauth = new AAuthClient($pem, $lumo->http(), orgId: 'acme-corp');
$grant = $aauth->requestAuthorization($resourceToken, 'read write', agentToken: $agentJwt);
$resp  = $aauth->signedRequest('GET', 'https://rs.example/docs', $grant['access_token']);
```

Signing uses RFC 9421 with Ed25519. Its output matches the test vector that is shared by
every LumoAuth SDK.

## Full REST API

```php
$users = $lumo->apiClient(\LumoAuth\ApiClient\Api\AdminUsersApi::class);   // needs lumoauth/api-client
```

## Licence

MIT
