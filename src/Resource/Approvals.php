<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\CallDigest;
use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthApprovalDeniedError;
use LumoAuth\Error\LumoAuthApprovalNotDeliveredError;
use LumoAuth\Error\LumoAuthApprovalTimeoutError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Http\HttpClient;
use LumoAuth\Input;
use LumoAuth\Routes;

/**
 * Push approval for actions (sdk-contract/vectors/approval-require.json).
 *
 * require() is the call to put in front of an action: it returns only when a person
 * approved, and every other outcome throws. requestAndWait() returns the outcome as a
 * value. create(), status() and wait() are the single steps.
 */
final class Approvals
{
    private const IMPACTS = ['low', 'medium', 'high', 'critical'];
    /** Seconds that require() and requestAndWait() wait when the caller names no time. */
    public const DEFAULT_TIMEOUT = 90.0;
    /** The most characters of the name of `call`: LumoAuth's limit for `authorization_details.type`. */
    public const MAX_CALL_NAME_CHARACTERS = 128;

    /** @var \Closure(float): void */
    private \Closure $sleep;
    /** @var \Closure(): float */
    private \Closure $clock;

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
     * Create an approval request. A portal test token is refused with 403
     * `test_token_not_accepted`.
     *
     * Without $onBehalfOf (null) the request goes to the agent's
     * owner, and no `on_behalf_of` member is sent. The answer then holds `delivery` (a
     * list such as `['inbox', 'push']`) and `approval_url`, the page where the owner
     * answers. With $onBehalfOf (the e-mail address or ID of a user) the request goes to
     * that user's phone.
     *
     * $authorizationDetails states the action as facts: one object with `type`,
     * `actions`, `identifier`, `amount`, `currency`, `max_uses`, `call_sha256`. The SDK
     * sends it unchanged, so write an amount as a string (`'50.00'`). LumoAuth checks
     * it and answers 400 `invalid_authorization_details` with the `field`. $expiresIn is
     * the number of seconds that the request stays open.
     *
     * The answer is LumoAuth's: `approval_token`, `status`, `task_id`, `expires_in`, and
     * when present `delivery`, `approval_url`, `max_uses` and `authorization_details`.
     *
     * When a named user has no enrolled device, the server emails a plain notice (no
     * approval link) and answers 202. This method then returns
     * `['status' => 'email_fallback_sent', 'approval_token' => null, …]`: there is
     * nothing to poll, so tell the user to enrol a device. The server gives the same
     * answer for an unknown user. When the email cannot be sent either, the server
     * answers 428 and this method throws LumoAuthApprovalNotDeliveredError with
     * reason `no_enrolled_device`.
     *
     * @param array<string, mixed>|null $meta
     * @param array<string, mixed>|null $authorizationDetails one object, never a list
     * @return array<string, mixed>
     *
     * @throws LumoAuthValidationError before any request for an empty task ID, reason or $onBehalfOf, an unknown impact,
     *                                 $authorizationDetails that is a list, or $expiresIn below 1
     * @throws LumoAuthApprovalNotDeliveredError on 428
     */
    public function create(string $taskId, string $reason, ?string $onBehalfOf = null, string $impact = 'medium', ?array $meta = null, ?array $authorizationDetails = null, ?int $expiresIn = null): array
    {
        if ($taskId === '') {
            throw new LumoAuthValidationError('taskId is required');
        }
        if ($reason === '') {
            throw new LumoAuthValidationError('reason is required');
        }
        if (!in_array($impact, self::IMPACTS, true)) {
            throw new LumoAuthValidationError("invalid impact: '$impact'");
        }
        if ($authorizationDetails !== null && ($authorizationDetails === [] || array_is_list($authorizationDetails))) {
            throw new LumoAuthValidationError('authorizationDetails must be one object (an array with string keys), such as [\'type\' => \'refunds\', \'actions\' => [\'create\']].');
        }
        if ($expiresIn !== null && $expiresIn < 1) {
            throw new LumoAuthValidationError('expiresIn must be a positive number of seconds.');
        }
        $body = ['task_id' => $taskId, 'reason' => $reason, 'impact' => $impact];
        if (Input::given($onBehalfOf, 'onBehalfOf') !== null) {
            // Without the member LumoAuth asks the agent's owner.
            $body['on_behalf_of'] = $onBehalfOf;
        }
        if ($meta) {
            $body['meta'] = $meta;
        }
        if ($expiresIn !== null) {
            $body['expires_in'] = $expiresIn;
        }
        if ($authorizationDetails !== null) {
            $body['authorization_details'] = $authorizationDetails;
        }

        try {
            $created = (array) $this->http->call(Routes::APPROVALS_CREATE, json: $body);
        } catch (LumoAuthApiError $e) {
            if ($e->statusCode === 428) {
                throw new LumoAuthApprovalNotDeliveredError(
                    $e->getMessage() !== 'HTTP 428' ? $e->getMessage() : 'The user has no enrolled device, and the email notice could not be sent.',
                    LumoAuthApprovalNotDeliveredError::REASON_NO_ENROLLED_DEVICE,
                    $taskId,
                    $e->body,
                    $e,
                );
            }
            throw $e;
        }
        if (($created['status'] ?? null) === LumoAuthApprovalNotDeliveredError::REASON_EMAIL_FALLBACK_SENT) {
            $created['approval_token'] = null;
        }

        return $created;
    }

    /** @return array<string, mixed> */
    public function status(#[\SensitiveParameter] string $token): array
    {
        return (array) $this->http->call(Routes::APPROVALS_STATUS, ['token' => $token]);
    }

    /**
     * Poll until the approval leaves `pending` or the timeout elapses. The status is
     * read at least once. This call returns the answer as a value: check `status`
     * yourself, and treat every value other than `approved` as "not approved".
     *
     * @return array<string, mixed> the last status (`status` stays `pending` on timeout)
     */
    public function wait(#[\SensitiveParameter] string $token, float $pollIntervalS = 1.5, float $timeoutS = 90.0): array
    {
        if ($token === '') {
            throw new LumoAuthValidationError('The approval token is empty.');
        }
        $deadline = ($this->clock)() + $timeoutS;
        do {
            ($this->sleep)($pollIntervalS);
            $last = $this->status($token);
        } while (($last['status'] ?? null) === 'pending' && ($this->clock)() < $deadline);

        return $last;
    }

    /**
     * Ask a person to approve an action, wait for the answer, and return only when the
     * person approved. Put it in front of the action: the next line runs only after an
     * approval.
     *
     *     $approval = $agent->approvals->require('wire-7741', 'Wire $4,500 to vendor INV-7741', 'ada@acme.com', 'high');
     *     sendWire();   // runs only after an approval
     *
     * Every other outcome throws, so a forgotten check cannot let the action run:
     *
     * - LumoAuthApprovalDeniedError: the person denied the request, or LumoAuth answered
     *   with a status that this SDK does not know (the message names it).
     * - LumoAuthApprovalTimeoutError: the request expired, or $timeoutS passed while it
     *   was still pending. `$e->approval->status` is `expired` or `pending`.
     * - LumoAuthApprovalNotDeliveredError: no push prompt was sent (reason
     *   `email_fallback_sent` or `no_enrolled_device`). Nothing is polled.
     * - LumoAuthValidationError: the answer has no approval token.
     * - The usual error of a failed call (LumoAuthApiError and its subclasses,
     *   LumoAuthNetworkError). A failed call is never retried into a result.
     *
     * To read the outcome as a value, call requestAndWait().
     *
     * Without $onBehalfOf the request goes to the agent's owner. $authorizationDetails,
     * $expiresIn and the members of the answer are those of create(). The wait lasts
     * $timeoutS seconds: 90 by default, or $expiresIn and 5 seconds more when you give
     * $expiresIn. $onCreated is called once with the answer of the create step, before
     * the wait: use it to show `approval_url` to the person.
     *
     * $call binds the approval to one exact call. Pass the name and the arguments of
     * the tool call that you are about to make:
     *
     *     $agent->approvals->require('refund-8841', 'Refund order 8841', call: ['name' => 'create_refund', 'arguments' => $arguments]);
     *     createRefund($arguments);   // the same arguments
     *
     * The SDK computes the digest of the call (LumoAuth\CallDigest) and sends it as
     * `authorization_details.call_sha256`, so the approval is good for that call only.
     * The name has 1 to 128 characters, and the arguments are a JSON object.
     *
     * After the approval, require() redeems one use before it returns: LumoAuth counts
     * the use, and `$result->redemption` holds its answer. An approval is therefore
     * bound to the call and counts as used, without a second call from you. When the
     * redemption is refused or fails, require() throws as redeem() does, and the
     * action does not run. Pass `redeem: false` for an approval with more than one
     * use, and for code that runs the action in another process: you then call
     * redeem() right before each run.
     *
     * @param array<string, mixed>|null $meta
     * @param array<string, mixed>|null $authorizationDetails one object that states the action as facts
     * @param (callable(array<string, mixed>): void)|null $onCreated
     * @param array{name: string, arguments?: mixed}|null $call the one call that the approval is for
     * @param bool $redeem false: do not redeem a use before the call returns
     */
    public function require(string $taskId, string $reason, ?string $onBehalfOf = null, string $impact = 'medium', ?array $meta = null, float $pollIntervalS = 1.5, ?float $timeoutS = null, ?array $authorizationDetails = null, ?int $expiresIn = null, ?callable $onCreated = null, ?array $call = null, bool $redeem = true): ApprovalResult
    {
        $timeoutS ??= $expiresIn !== null ? $expiresIn + 5.0 : self::DEFAULT_TIMEOUT;
        [$authorizationDetails, $digest] = self::bindCall($authorizationDetails, $call);

        return $this->http->traced(function () use ($taskId, $reason, $onBehalfOf, $impact, $meta, $pollIntervalS, $timeoutS, $authorizationDetails, $expiresIn, $onCreated, $digest, $redeem): ApprovalResult {
            [$token, $last, $created] = $this->createAndWait($taskId, $reason, $onBehalfOf, $impact, $meta, $pollIntervalS, $timeoutS, $authorizationDetails, $expiresIn, $onCreated);
            $status = $last['status'] ?? null;
            $result = self::result(is_string($status) ? $status : '', $last, $created, $token, $taskId, $digest);
            if ($status === ApprovalResult::APPROVED) {
                if (!$redeem) {
                    return $result;
                }
                // One request, never repeated. A refusal throws, and the action does not run.
                $amount = $digest === null ? ($authorizationDetails['amount'] ?? null) : null;
                $currency = $digest === null ? ($authorizationDetails['currency'] ?? null) : null;
                $redemption = $this->redeem($token, $digest, is_string($amount) ? $amount : null, is_string($currency) ? $currency : null);

                return self::result($status, $last, $created, $token, $taskId, $digest, $redemption);
            }
            if ($status === ApprovalResult::DENIED) {
                throw new LumoAuthApprovalDeniedError('The approval request was denied.', $result);
            }
            if ($status === ApprovalResult::EXPIRED) {
                throw new LumoAuthApprovalTimeoutError('The approval request expired before anybody answered it.', $result);
            }
            if ($status === ApprovalResult::PENDING) {
                throw new LumoAuthApprovalTimeoutError(sprintf('Nobody answered the approval request within %s seconds. It is still pending.', rtrim(rtrim(number_format($timeoutS, 1, '.', ''), '0'), '.')), $result);
            }

            // An unknown status is never approval.
            throw new LumoAuthApprovalDeniedError(sprintf('The approval request was not approved: LumoAuth answered with %s.', self::describeStatus($status)), $result);
        });
    }

    /**
     * The same two steps as require(), with the outcome as a value: create the request,
     * wait, and return the last status. You must check it before you act:
     *
     *     $result = $agent->approvals->requestAndWait('wire-7741', 'Wire $4,500 to vendor INV-7741', 'ada@acme.com', 'high');
     *     if (!$result->isApproved()) { return; }   // denied, expired or still pending
     *
     * `$result->status` is `approved`, `denied`, `expired`, or `pending` when $timeoutS
     * ended first. isApproved() is true only for `approved`. For any other status the
     * call throws LumoAuthValidationError, because the SDK returns no value that you
     * would have to interpret. Everything else throws as in require(): no delivery, an
     * API error, a transport error. The arguments are those of require(), without
     * `redeem`: this call never redeems a use. Call redeem() right before the action,
     * with `$result->callSha256` when you passed $call.
     *
     * @param array<string, mixed>|null $meta
     * @param array<string, mixed>|null $authorizationDetails one object that states the action as facts
     * @param (callable(array<string, mixed>): void)|null $onCreated
     * @param array{name: string, arguments?: mixed}|null $call the one call that the approval is for
     */
    public function requestAndWait(string $taskId, string $reason, ?string $onBehalfOf = null, string $impact = 'medium', ?array $meta = null, float $pollIntervalS = 1.5, ?float $timeoutS = null, ?array $authorizationDetails = null, ?int $expiresIn = null, ?callable $onCreated = null, ?array $call = null): ApprovalResult
    {
        $timeoutS ??= $expiresIn !== null ? $expiresIn + 5.0 : self::DEFAULT_TIMEOUT;
        [$authorizationDetails, $digest] = self::bindCall($authorizationDetails, $call);

        return $this->http->traced(function () use ($taskId, $reason, $onBehalfOf, $impact, $meta, $pollIntervalS, $timeoutS, $authorizationDetails, $expiresIn, $onCreated, $digest): ApprovalResult {
            [$token, $last, $created] = $this->createAndWait($taskId, $reason, $onBehalfOf, $impact, $meta, $pollIntervalS, $timeoutS, $authorizationDetails, $expiresIn, $onCreated);
            $status = $last['status'] ?? null;
            if (!is_string($status) || !in_array($status, ApprovalResult::STATUSES, true)) {
                throw new LumoAuthValidationError(sprintf('Unexpected answer to an approval status request: %s. Treat the request as not approved.', self::describeStatus($status)));
            }

            return self::result($status, $last, $created, $token, $taskId, $digest);
        });
    }

    /**
     * Redeem one use of an approved request, right before the action. LumoAuth counts
     * the use and checks the facts of the approval against what you send:
     *
     *     $approval = $agent->approvals->require('refund-order-8841', 'Damaged item', authorizationDetails: $facts);
     *     $agent->approvals->redeem($approval->token, amount: '50.00', currency: 'USD');
     *     refund();   // runs only after LumoAuth recorded the use
     *
     * The call returns only when LumoAuth answered 200 with `redeemed` as the boolean
     * true. Every other answer throws, and the action must not run:
     *
     * - the usual error class for an error status, with the body's `error` as
     *   `$e->errorCode`: `not_approved`, `call_mismatch`, `amount_mismatch`, `grant_used`,
     *   `grant_not_active`, `call_required`, `amount_required`;
     * - LumoAuthLimitExceededError when a limit rule refuses the use;
     * - LumoAuthApprovalDeniedError for a 2xx answer without `redeemed: true`;
     * - LumoAuthNetworkError when LumoAuth cannot be reached.
     *
     * The SDK never repeats this call by itself, because a second call spends a second
     * use. After an error, ask for the status (status()) before you decide.
     *
     * @param string|null $callSha256 the digest of the call that was approved (CallDigest::of()), when the approval names one
     * @param string|int|float|null $amount write the amount as a string, such as '50.00'; a number throws,
     *                              because a number has more than one spelling
     * @param array{name: string, arguments?: mixed}|null $call the call itself, in place of $callSha256: the SDK computes the digest
     *
     * @throws LumoAuthValidationError before any request for an empty token and for an amount that is a number
     */
    public function redeem(#[\SensitiveParameter] string $token, ?string $callSha256 = null, string|int|float|null $amount = null, ?string $currency = null, ?array $call = null): ApprovalRedemption
    {
        if ($token === '') {
            throw new LumoAuthValidationError('The approval token is empty.');
        }
        if ($amount !== null && !is_string($amount)) {
            throw new LumoAuthValidationError("amount must be a string, such as '50.00', exactly as the approval states it.");
        }
        if ($call !== null) {
            [, $digest] = CallDigest::ofCall($call, self::MAX_CALL_NAME_CHARACTERS);
            if ($callSha256 !== null && $callSha256 !== '' && $callSha256 !== $digest) {
                throw new LumoAuthValidationError('callSha256 is not the digest of call. Pass one of the two.');
            }
            $callSha256 = $digest;
        }
        $body = [];
        foreach (['call_sha256' => $callSha256, 'amount' => $amount, 'currency' => $currency] as $name => $value) {
            if ($value !== null && $value !== '') {
                $body[$name] = $value;
            }
        }
        [$method, $path] = $this->http->route(Routes::APPROVALS_REDEEM, ['token' => $token]);
        // An empty body is the JSON object {}, never the list [].
        $response = $this->http->request($method, $path, headers: ['Content-Type' => 'application/json'], raw: true, rawBody: json_encode((object) $body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), maxBody: HttpClient::MAX_BODY_BYTES);
        $answer = $this->http->handle($response);
        if ($response->getStatusCode() !== 200 || !is_array($answer) || ($answer['redeemed'] ?? null) !== true) {
            throw new LumoAuthApprovalDeniedError('LumoAuth did not confirm the redemption of the approval. Do not run the action.');
        }

        return ApprovalRedemption::fromArray($answer);
    }

    /**
     * The authorization details that bind a request to $call, and the digest of the
     * call. The caller's array is never changed: a copy gets `call_sha256`.
     *
     * @param array<string, mixed>|null $authorizationDetails
     * @param array<array-key, mixed>|null $call
     * @return array{0: array<string, mixed>|null, 1: string|null} the details to send, and the digest that the request is bound to
     *
     * @throws LumoAuthValidationError before any request
     */
    private static function bindCall(?array $authorizationDetails, ?array $call): array
    {
        $own = $authorizationDetails['call_sha256'] ?? null;
        if ($call === null) {
            // A digest that the caller wrote binds the request too.
            return [$authorizationDetails, is_string($own) && $own !== '' ? $own : null];
        }
        [$name, $digest] = CallDigest::ofCall($call, self::MAX_CALL_NAME_CHARACTERS);
        if ($authorizationDetails === null) {
            return [['type' => $name, 'call_sha256' => $digest], $digest];
        }
        if ($own !== null && $own !== $digest) {
            throw new LumoAuthValidationError('authorizationDetails holds a call_sha256 that is not the digest of call. Leave it out: the SDK writes the digest of call.');
        }

        return [$authorizationDetails + ['call_sha256' => $digest], $digest];
    }

    /**
     * @param array<string, mixed>|null $meta
     * @param array<string, mixed>|null $authorizationDetails
     * @param (callable(array<string, mixed>): void)|null $onCreated
     * @return array{0: string, 1: array<string, mixed>, 2: array<string, mixed>} the approval token, the last status answer, the create answer
     */
    private function createAndWait(string $taskId, string $reason, ?string $onBehalfOf, string $impact, ?array $meta, float $pollIntervalS, float $timeoutS, ?array $authorizationDetails, ?int $expiresIn, ?callable $onCreated): array
    {
        $created = $this->create($taskId, $reason, $onBehalfOf, $impact, $meta, $authorizationDetails, $expiresIn);
        if (($created['status'] ?? null) === LumoAuthApprovalNotDeliveredError::REASON_EMAIL_FALLBACK_SENT) {
            throw new LumoAuthApprovalNotDeliveredError(
                is_string($created['message'] ?? null) && $created['message'] !== ''
                    ? $created['message']
                    : 'No push prompt was sent: the user has no enrolled device. An email notice without an approval link was sent.',
                LumoAuthApprovalNotDeliveredError::REASON_EMAIL_FALLBACK_SENT,
                is_string($created['task_id'] ?? null) ? $created['task_id'] : $taskId,
                $created,
            );
        }
        $token = $created['approval_token'] ?? null;
        if (!is_string($token) || $token === '') {
            // Never poll with an empty token, and never return.
            throw new LumoAuthValidationError('Unexpected answer to an approval request: no approval_token. Nothing was approved.');
        }

        if ($onCreated !== null) {
            $onCreated($created);
        }

        return [$token, $this->wait($token, $pollIntervalS, $timeoutS), $created];
    }

    /**
     * @param array<string, mixed> $last    the last status answer
     * @param array<string, mixed> $created the create answer
     */
    private static function result(string $status, array $last, array $created, #[\SensitiveParameter] string $token, string $taskId, ?string $callSha256 = null, ?ApprovalRedemption $redemption = null): ApprovalResult
    {
        $text = static fn (array $from, string $key): ?string => is_string($from[$key] ?? null) && $from[$key] !== '' ? $from[$key] : null;
        $int = static fn (array $from, string $key): ?int => is_int($from[$key] ?? null) ? $from[$key] : null;
        $details = $last['authorization_details'] ?? $created['authorization_details'] ?? null;
        $delivery = is_array($created['delivery'] ?? null) ? array_values(array_filter($created['delivery'], 'is_string')) : [];

        return new ApprovalResult(
            status: $status,
            // The token that was created and polled: an answer cannot replace it.
            token: $token,
            taskId: $text($last, 'task_id') ?? $text($created, 'task_id') ?? $taskId,
            impact: $text($last, 'impact'),
            reason: $text($last, 'reason'),
            respondedAt: $text($last, 'responded_at'),
            approvedBy: self::approverId($last['approved_by'] ?? null),
            delivery: $delivery,
            approvalUrl: $text($created, 'approval_url'),
            maxUses: $int($last, 'max_uses') ?? $int($created, 'max_uses'),
            usesRemaining: $int($last, 'uses_remaining'),
            redeemableUntil: $text($last, 'redeemable_until'),
            authorizationDetails: is_array($details) && $details !== [] && !array_is_list($details) ? $details : null,
            callSha256: $callSha256,
            redemption: $redemption,
        );
    }

    private static function describeStatus(mixed $status): string
    {
        if (is_string($status)) {
            // A status is a short word. Anything else is cut and stripped of control characters.
            return sprintf('the status "%s"', substr((string) preg_replace('/[^\x20-\x7e]/', '?', $status), 0, 40));
        }

        return $status === null ? 'no status' : 'a status that is not text';
    }

    /** `approved_by` is `{"user_id": <int>}` (null unless approved); a bare scalar is accepted too. */
    private static function approverId(mixed $approvedBy): ?string
    {
        if (is_array($approvedBy)) {
            $approvedBy = $approvedBy['user_id'] ?? null;
        }

        return is_scalar($approvedBy) && $approvedBy !== '' && !is_bool($approvedBy) ? (string) $approvedBy : null;
    }
}
