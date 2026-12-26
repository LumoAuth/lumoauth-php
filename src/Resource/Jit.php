<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\CallDigest;
use LumoAuth\Error\LumoAuthApprovalDeniedError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Http\HttpClient;
use LumoAuth\Input;
use LumoAuth\Routes;

/** Just-in-time permissions: task lifecycle, RFC 9396 permission requests, short-lived tokens. */
final class Jit
{
    /** Maximum TTL the server honours (15 min). */
    public const MAX_TTL = 900;

    public function __construct(private readonly HttpClient $http)
    {
    }

    /**
     * Start a task. $parentTaskId is the task ID of the agent that handed this work
     * over: LumoAuth records the new task below it, so the audit log shows both tasks
     * as one chain. The answer holds `task_id`, and `parent_task_id` as LumoAuth
     * recorded it.
     *
     * @return array<string, mixed>
     */
    public function createTask(?string $name = null, ?string $taskType = null, ?string $onBehalfOf = null, ?string $parentTaskId = null): array
    {
        $body = [];
        if ($name) {
            $body['name'] = $name;
        }
        if ($taskType) {
            $body['type'] = $taskType;
        }
        if (Input::given($onBehalfOf, 'onBehalfOf') !== null) {
            $body['on_behalf_of'] = $onBehalfOf;
        }
        if ($parentTaskId !== null && $parentTaskId !== '') {
            $body['parent_task_id'] = $parentTaskId;
        }

        return (array) $this->http->call(Routes::JIT_CREATE_TASK, json: $body);
    }

    public function completeTask(string $taskId): mixed
    {
        return $this->http->call(Routes::JIT_COMPLETE_TASK, ['taskId' => $taskId]);
    }

    /** @return array<string, mixed> */
    public function evaluateTask(string $taskId, string $result = 'completed', ?string $notes = null): array
    {
        $body = ['result' => $result];
        if ($notes) {
            $body['notes'] = $notes;
        }

        return (array) $this->http->call(Routes::JIT_EVALUATE_TASK, ['taskId' => $taskId], json: $body);
    }

    /** @param array<string, mixed> $authorizationDetails @return array<string, mixed> */
    public function request(string $taskId, array $authorizationDetails, ?string $justification = null, int $ttl = 300): array
    {
        $body = ['task_id' => $taskId, 'authorization_details' => $authorizationDetails, 'requested_ttl' => min($ttl, self::MAX_TTL)];
        if ($justification) {
            $body['justification'] = $justification;
        }

        return (array) $this->http->call(Routes::JIT_REQUEST, json: $body);
    }

    /** @return array<string, mixed> */
    public function status(string $requestId): array
    {
        return (array) $this->http->call(Routes::JIT_REQUEST_STATUS, ['requestId' => $requestId]);
    }

    /**
     * The short-lived token of an approved request. LumoAuth answers with an error
     * for a request that is not approved, and this method throws it. An answer without
     * an access token is an error too, so the method never returns an empty token.
     *
     * @return array<string, mixed> `access_token`, `expires_in`, …
     *
     * @throws LumoAuthValidationError for a 2xx answer that holds no access token
     */
    public function token(string $requestId): array
    {
        if ($requestId === '') {
            throw new LumoAuthValidationError('requestId is required.');
        }
        $answer = $this->http->call(Routes::JIT_TOKEN, ['requestId' => $requestId]);
        if (!is_array($answer) || !is_string($answer['access_token'] ?? null) || $answer['access_token'] === '') {
            throw new LumoAuthValidationError('Unexpected answer to a JIT token request: no access_token. The request gives no access.');
        }

        return $answer;
    }

    /**
     * Redeem one use of a JIT grant, right before the action. LumoAuth counts the use
     * and checks the facts of the grant against what you send. Run the action only
     * after this call returned (sdk-contract/vectors/jit-redeem.json).
     *
     * There are two forms:
     *
     *     // The code that holds the JIT token, for example an API that received it:
     *     $lumo->jit->redeem(token: $jitToken, call: ['name' => 'create_refund', 'arguments' => $arguments]);
     *
     *     // The agent itself, with the ID of the grant:
     *     $agent->jit->redeem(grantId: $grantId, amount: '50.00', currency: 'USD');
     *
     * With $token the JIT token is the credential of the request. The request carries
     * no credential of this client and no DPoP proof, and it goes only to LumoAuth.
     * Without $token the client's own credential is used, and $grantId is required.
     *
     * Pass the digest of the call as $callSha256 (CallDigest::of()), or the call itself
     * as $call and the SDK computes the digest. Write an amount as a string, such as
     * `'50.00'`, with its currency.
     *
     * The call returns only when LumoAuth answered 200 with `redeemed` as the boolean
     * true. Every other answer throws, and the action must not run:
     *
     * - the usual error class for an error status, with the body's `error` as
     *   `$e->errorCode`: `call_required`, `amount_required`, `call_mismatch`,
     *   `amount_mismatch`, `grant_used`, `grant_not_active`, `invalid_token`;
     * - LumoAuthLimitExceededError when a limit rule refuses the use;
     * - LumoAuthApprovalDeniedError for a 2xx answer without `redeemed: true`;
     * - LumoAuthNetworkError when LumoAuth cannot be reached.
     *
     * The SDK sends one request and never repeats it, because a second request could
     * spend a second use.
     *
     * @param array{name: string, arguments?: mixed}|null $call the name and the arguments of the call
     * @param string|int|float|null $amount a string; a number throws, because a number has more than one spelling
     *
     * @throws LumoAuthValidationError before any request: no token and no grant ID, a digest that is not 64
     *                                 lower-case hex characters, an amount that is a number or has no currency
     */
    public function redeem(#[\SensitiveParameter] ?string $token = null, ?string $grantId = null, ?string $callSha256 = null, string|int|float|null $amount = null, ?string $currency = null, ?array $call = null): JitRedemption
    {
        if ($token !== null && trim($token) === '') {
            throw new LumoAuthValidationError('The JIT token is empty.');
        }
        if ($token === null && ($grantId === null || $grantId === '')) {
            throw new LumoAuthValidationError('Pass the JIT token (token:), or the ID of the grant (grantId:) with the credential of the agent.');
        }
        if ($call !== null) {
            [, $digest] = CallDigest::ofCall($call);
            if ($callSha256 !== null && $callSha256 !== $digest) {
                throw new LumoAuthValidationError('callSha256 is not the digest of call. Pass one of the two.');
            }
            $callSha256 = $digest;
        }
        if ($callSha256 !== null && !CallDigest::isDigest($callSha256)) {
            throw new LumoAuthValidationError('callSha256 is 64 lower-case hexadecimal characters: the value of CallDigest::of().');
        }
        if ($amount !== null && !is_string($amount)) {
            throw new LumoAuthValidationError("amount must be a string, such as '50.00', exactly as the grant states it.");
        }
        if ($currency !== null && preg_match('/\A[A-Z]{3}\z/', $currency) !== 1) {
            throw new LumoAuthValidationError("currency is an ISO 4217 code in upper case, such as 'USD'.");
        }
        if ($amount !== null && $currency === null) {
            throw new LumoAuthValidationError('An amount needs its currency.');
        }
        $body = array_filter(
            ['grant_id' => $grantId, 'call_sha256' => $callSha256, 'amount' => $amount, 'currency' => $currency],
            static fn (?string $value): bool => $value !== null && $value !== '',
        );
        [$method, $path] = $this->http->route(Routes::JIT_REDEEM);
        $headers = ['Content-Type' => 'application/json'];
        if ($token !== null) {
            // The JIT token is the credential. Nothing of this client goes with it.
            $headers['Authorization'] = 'Bearer ' . $token;
        }
        // An empty body is the JSON object {}, never the list [].
        $response = $this->http->request($method, $path, headers: $headers, auth: $token === null, raw: true, rawBody: json_encode((object) $body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), maxBody: HttpClient::MAX_BODY_BYTES);
        $answer = $this->http->handle($response);
        if ($response->getStatusCode() !== 200 || !is_array($answer) || ($answer['redeemed'] ?? null) !== true) {
            throw new LumoAuthApprovalDeniedError('LumoAuth did not confirm the redemption of the grant. Do not run the action.');
        }

        return JitRedemption::fromArray($answer);
    }

    /** Requests waiting for a human reviewer. Needs a browser session or a user access token with the `jit:approve` scope. @return list<array<string, mixed>> */
    public function pending(): array
    {
        // Reply: {"pending_requests": [...], "count": n, "data": [...], "pagination": {...}}
        $reply = $this->http->call(Routes::JIT_PENDING);
        if (!is_array($reply)) {
            return [];
        }
        foreach (['data', 'pending_requests'] as $key) {
            if (isset($reply[$key]) && is_array($reply[$key])) {
                return array_values($reply[$key]);
            }
        }

        return [];
    }
}
