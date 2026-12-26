<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthApprovalDeniedError;
use LumoAuth\Error\LumoAuthApprovalNotDeliveredError;
use LumoAuth\Error\LumoAuthApprovalTimeoutError;
use LumoAuth\CallDigest;
use LumoAuth\Error\LumoAuthError;
use LumoAuth\Error\LumoAuthLimitExceededError;
use LumoAuth\Error\LumoAuthNetworkError;
use LumoAuth\Error\LumoAuthRateLimitError;
use LumoAuth\Error\LumoAuthTooManyPendingApprovalsError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\LumoAuth;
use LumoAuth\Resource\ApprovalRedemption;
use LumoAuth\Resource\ApprovalResult;
use LumoAuth\Tests\Support\ContractFiles;
use LumoAuth\Tests\Support\FakeHttpClient;
use LumoAuth\Tests\Support\FakeTransportException;
use LumoAuth\TraceContext;

/** sdk-contract/vectors/approval-require.json: what the approval calls return and raise. */
final class ApprovalRequireTest extends TestCase
{
    /** @return array<string, mixed> */
    private function vector(): array
    {
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }

        return ContractFiles::load('vectors/approval-require.json');
    }

    /** A client whose polls do not wait. $timeAfterPoll moves the clock after every sleep. */
    private function lumo(float $secondsPerSleep = 0.0): LumoAuth
    {
        $this->fake = new FakeHttpClient();
        $now = 1_000.0;

        return $this->client(
            sleep: static function (float $s) use (&$now, $secondsPerSleep): void { $now += $secondsPerSleep; },
            clock: static function () use (&$now): float { return $now; },
        );
    }

    /** @param array<string, mixed> $case */
    private function queueCase(array $case): void
    {
        $this->fake->queue($case['create']['status'], $case['create']['body']);
        foreach ($case['polls'] as $poll) {
            if (($poll['transport_error'] ?? false) === true) {
                $this->fake->fail(new FakeTransportException('connection refused'));
            } else {
                $this->fake->queue($poll['status'], $poll['body']);
            }
        }
    }

    public function testRequireReturnsOnlyAnApprovedResult(): void
    {
        foreach ($this->vector()['cases'] as $case) {
            $name = $case['name'];
            $lumo = $this->lumo();
            $this->queueCase($case);
            $timeout = ($case['wait_ends'] ?? false) ? 0.0 : 90.0;
            $expected = $case['require'];
            if (isset($expected['returns'])) {
                // require() redeems one use before it returns.
                $this->fake->queue(200, ['redeemed' => true, 'use' => 1, 'max_uses' => 1, 'uses_remaining' => 0]);
            }
            try {
                $result = $lumo->approvals->require('wire-1', 'Wire $4,500 to vendor INV-7741', 'ada@acme.com', 'high', timeoutS: $timeout);
            } catch (LumoAuthError $e) {
                self::assertArrayHasKey('raises', $expected, "$name: require() threw " . $e::class . ': ' . $e->getMessage());
                self::assertInstanceOf('LumoAuth\\Error\\' . $expected['raises'], $e, $name);
                if (isset($expected['reason'])) {
                    self::assertInstanceOf(LumoAuthApprovalNotDeliveredError::class, $e);
                    self::assertSame($expected['reason'], $e->reason, $name);
                }
                if ($e instanceof LumoAuthApprovalDeniedError || $e instanceof LumoAuthApprovalTimeoutError) {
                    self::assertInstanceOf(ApprovalResult::class, $e->approval, "$name: the error carries the last result");
                    self::assertFalse($e->approval->isApproved(), $name);
                }
                // One create request and exactly the polls of the case: nothing is retried.
                self::assertCount(1 + count($case['polls']), $this->fake->requests, $name);
                continue;
            }
            self::assertArrayHasKey('returns', $expected, "$name: require() returned, but the case raises");
            self::assertSame(ApprovalResult::APPROVED, $result->status, $name);
            self::assertTrue($result->isApproved(), $name);
            self::assertSame($expected['returns']['token'], $result->token, $name);
            self::assertSame($expected['returns']['task_id'], $result->taskId, $name);
            self::assertSame('high', $result->impact);
            self::assertSame('2026-12-24T10:00:00Z', $result->respondedAt);
            self::assertSame('7', $result->approvedBy);
            // The create request, the polls of the case and one redemption with an empty object.
            self::assertCount(2 + count($case['polls']), $this->fake->requests, $name);
            self::assertStringEndsWith('/agents/me/approvals/' . $result->token . '/redeem', $this->fake->last()->getUri()->getPath(), $name);
            self::assertSame('{}', (string) $this->fake->last()->getBody(), $name);
            self::assertSame(1, $result->redemption?->use, $name);
            self::assertSame(0, $result->redemption?->usesRemaining, $name);
        }
    }

    public function testEveryCallCaseOfTheVector(): void
    {
        $redeemed = ['redeemed' => true, 'use' => 1, 'max_uses' => 1, 'uses_remaining' => 0, 'expires_at' => '2026-12-24T15:20:00+00:00'];
        foreach ($this->vector()['call_cases'] as $case) {
            $name = $case['name'];
            $in = $case['input'] ?? ['task_id' => 't', 'reason' => 'r'];
            $call = $in['call'] ?? null;
            if (isset($call['name_length'])) {
                $call = ['name' => str_repeat('n', $call['name_length']), 'arguments' => $call['arguments']];
            }
            $details = $in['authorization_details'] ?? null;
            $run = function (string $method) use ($case, $in, $call, $details, $redeemed) {
                $lumo = $this->lumo();
                if (isset($case['create_answer'])) {
                    $this->fake->queue($case['create_answer']['status'], $case['create_answer']['body'], $case['create_answer']['headers'] ?? []);
                } else {
                    $this->fake->queue(201, ['approval_token' => 'apt_1', 'status' => 'pending'])->queue(200, ['status' => 'approved']);
                    isset($case['redeem_answer'])
                        ? $this->fake->queue($case['redeem_answer']['status'], $case['redeem_answer']['body'])
                        : $this->fake->queue(200, $redeemed);
                }

                return $method === 'require'
                    ? $lumo->approvals->require($in['task_id'], $in['reason'], authorizationDetails: $details, call: $call, redeem: $in['redeem'] ?? true)
                    : $lumo->approvals->requestAndWait($in['task_id'], $in['reason'], authorizationDetails: $details, call: $call);
            };

            if (isset($case['raises'])) {
                try {
                    $run('require');
                    self::fail("$name: require() must raise");
                } catch (LumoAuthError $e) {
                    self::assertInstanceOf('LumoAuth\\Error\\' . $case['raises'], $e, $name);
                    if (isset($case['requests'])) {
                        self::assertCount($case['requests'], $this->fake->requests, $name);
                    }
                    if (isset($case['code'])) {
                        self::assertSame($case['code'], $e->errorCode, $name);
                        // The create request, one poll and one redemption: the redemption is not repeated.
                        self::assertCount(3, $this->fake->requests, $name);
                    }
                    if (isset($case['retry_after'])) {
                        self::assertInstanceOf(LumoAuthRateLimitError::class, $e, "$name: a catch for the rate-limit error still works");
                        self::assertSame((float) $case['retry_after'], $e->retryAfter, $name);
                        self::assertSame($case['create_answer']['body']['error_description'], $e->getMessage(), $name);
                        self::assertSame(429, $e->statusCode, $name);
                    }
                    if ($e instanceof LumoAuthLimitExceededError) {
                        self::assertSame($case['limit_id'], $e->limitId(), $name);
                        self::assertSame($case['create_answer']['body']['limit'], $e->limit, $name);
                    }
                    if ($e instanceof LumoAuthTooManyPendingApprovalsError) {
                        self::assertSame(['agent', 10, 10], [$e->scope, $e->maxPending, $e->pending], $name);
                    }
                }
                continue;
            }

            $before = $details;
            $result = $run('require');
            self::assertSame($before, $details, "$name: the caller's object is not changed");
            self::assertTrue($result->isApproved(), $name);
            $created = json_decode((string) $this->fake->requests[0]->getBody(), true);
            if (array_key_exists('create_body_authorization_details', $case)) {
                self::assertSame($case['create_body_authorization_details'], $created['authorization_details'] ?? null, $name);
            } else {
                self::assertSame($details, $created['authorization_details'] ?? null, $name);
            }
            if (isset($case['digest'])) {
                self::assertSame($case['digest'], $result->callSha256, $name);
                self::assertSame($case['digest'], CallDigest::of($call['name'], $call['arguments']), $name);
            }
            if (($case['redeem_requests'] ?? null) === 0) {
                self::assertCount(2, $this->fake->requests, "$name: no redemption");
                self::assertNull($result->redemption, $name);
                continue;
            }
            self::assertCount(3, $this->fake->requests, $name);
            self::assertStringEndsWith('/agents/me/approvals/apt_1/redeem', $this->fake->last()->getUri()->getPath(), $name);
            self::assertSame($case['redeem_body'] === [] ? '{}' : json_encode($case['redeem_body']), (string) $this->fake->last()->getBody(), $name);
            self::assertSame([1, 1, 0, '2026-12-24T15:20:00+00:00'], [$result->redemption?->use, $result->redemption?->maxUses, $result->redemption?->usesRemaining, $result->redemption?->expiresAt], $name);

            // requestAndWait sends the same create body and never redeems.
            $value = $run('requestAndWait');
            self::assertSame($created, json_decode((string) $this->fake->requests[0]->getBody(), true), $name);
            self::assertCount(2, $this->fake->requests, "$name: requestAndWait never redeems");
            self::assertNull($value->redemption, $name);
            self::assertSame($result->callSha256, $value->callSha256, $name);
        }
    }

    public function testACallIsCheckedBeforeAnyRequest(): void
    {
        $lumo = $this->lumo();
        foreach ([
            'no name' => ['arguments' => []],
            'an empty name' => ['name' => ''],
            'a name that is not text' => ['name' => 7],
            'another member' => ['name' => 'n', 'args' => []],
            'arguments that are a list' => ['name' => 'n', 'arguments' => ['a', 'b']],
            'arguments that are text' => ['name' => 'n', 'arguments' => 'x'],
            'a number without a canonical form' => ['name' => 'n', 'arguments' => ['x' => NAN]],
        ] as $what => $call) {
            foreach (['require', 'requestAndWait'] as $method) {
                try {
                    $lumo->approvals->{$method}('t', 'r', call: $call);
                    self::fail("$what must be refused by $method()");
                } catch (LumoAuthValidationError) {
                }
            }
        }
        self::assertSame([], $this->fake->requests);
        // 128 characters are allowed, counted in characters and not in bytes.
        $this->fake->queue(201, ['approval_token' => 'apt_1', 'status' => 'pending'])->queue(200, ['status' => 'approved']);
        $name = str_repeat('ä', 128);
        $result = $lumo->approvals->requestAndWait('t', 'r', call: ['name' => $name]);
        self::assertSame(CallDigest::of($name), $result->callSha256);
        self::assertSame(['type' => $name, 'call_sha256' => CallDigest::of($name, [])], json_decode((string) $this->fake->requests[0]->getBody(), true)['authorization_details']);
    }

    public function testADigestThatTheCallerWroteIsRedeemedAndARefusedRedemptionStopsTheAction(): void
    {
        $digest = CallDigest::of('create_refund', ['order_id' => 'order_8841']);
        $lumo = $this->lumo();
        $this->fake->queue(201, ['approval_token' => 'apt_1', 'status' => 'pending'])->queue(200, ['status' => 'approved'])
            ->queue(200, ['redeemed' => true, 'use' => 1]);
        $result = $lumo->approvals->require('t', 'r', authorizationDetails: ['type' => 'refunds', 'call_sha256' => $digest, 'amount' => '50.00', 'currency' => 'USD']);
        self::assertSame(json_encode(['call_sha256' => $digest]), (string) $this->fake->last()->getBody());
        self::assertSame($digest, $result->callSha256);

        // A redemption that LumoAuth does not confirm, and one that cannot be sent: no result, no second request.
        foreach ([[200, ['redeemed' => 'true']], [201, ['redeemed' => true]], null] as $answer) {
            $lumo = $this->lumo();
            $this->fake->queue(201, ['approval_token' => 'apt_1', 'status' => 'pending'])->queue(200, ['status' => 'approved']);
            $answer === null ? $this->fake->fail(new FakeTransportException('connection reset')) : $this->fake->queue($answer[0], $answer[1]);
            try {
                $lumo->approvals->require('t', 'r');
                self::fail('require() must not return without a confirmed redemption');
            } catch (LumoAuthApprovalDeniedError|LumoAuthNetworkError $e) {
                self::assertSame($answer === null, $e instanceof LumoAuthNetworkError);
            }
            self::assertCount(3, $this->fake->requests);
        }
    }

    public function testRequireNamesAnUnknownStatusAndTellsExpiredFromPending(): void
    {
        $cases = array_column($this->vector()['cases'], null, 'name');

        $lumo = $this->lumo();
        $this->queueCase($cases['unknown_status']);
        try {
            $lumo->approvals->require('t', 'r', 'ada@acme.com');
            self::fail('an unknown status is never approval');
        } catch (LumoAuthApprovalDeniedError $e) {
            self::assertStringContainsString('"APPROVED"', $e->getMessage());
            self::assertSame('APPROVED', $e->approval->status);
            self::assertFalse($e->approval->isApproved());
        }

        $lumo = $this->lumo();
        $this->queueCase($cases['missing_status']);
        try {
            $lumo->approvals->require('t', 'r', 'ada@acme.com');
            self::fail('a missing status is never approval');
        } catch (LumoAuthApprovalDeniedError $e) {
            self::assertStringContainsString('no status', $e->getMessage());
        }

        $lumo = $this->lumo();
        $this->queueCase($cases['expired']);
        try {
            $lumo->approvals->require('t', 'r', 'ada@acme.com');
            self::fail('expected a timeout');
        } catch (LumoAuthApprovalTimeoutError $e) {
            self::assertSame('expired', $e->approval->status);
        }

        $lumo = $this->lumo();
        $this->queueCase($cases['wait_ends_while_pending']);
        try {
            $lumo->approvals->require('t', 'r', 'ada@acme.com', timeoutS: 0.0);
            self::fail('expected a timeout');
        } catch (LumoAuthApprovalTimeoutError $e) {
            self::assertSame('pending', $e->approval->status);
            self::assertSame('apt_4', $e->approval->token);
        }
    }

    public function testRequestAndWaitReturnsTheOutcomeAsAValue(): void
    {
        foreach ($this->vector()['cases'] as $case) {
            $name = $case['name'];
            $lumo = $this->lumo();
            $this->queueCase($case);
            $timeout = ($case['wait_ends'] ?? false) ? 0.0 : 90.0;
            $expected = $case['requestAndWait'];
            try {
                $result = $lumo->approvals->requestAndWait('wire-1', 'Wire $4,500 to vendor INV-7741', 'ada@acme.com', 'high', timeoutS: $timeout);
            } catch (LumoAuthError $e) {
                self::assertArrayHasKey('raises', $expected, "$name: requestAndWait() threw " . $e::class . ': ' . $e->getMessage());
                self::assertInstanceOf('LumoAuth\\Error\\' . $expected['raises'], $e, $name);
                if (isset($expected['reason'])) {
                    self::assertSame($expected['reason'], $e instanceof LumoAuthApprovalNotDeliveredError ? $e->reason : null, $name);
                }
                self::assertCount(1 + count($case['polls']), $this->fake->requests, $name);
                continue;
            }
            self::assertArrayHasKey('returns', $expected, "$name: requestAndWait() returned, but the case raises");
            self::assertSame($expected['returns']['status'], $result->status, $name);
            self::assertSame($expected['returns']['approved'], $result->isApproved(), $name);
        }
    }

    public function testTheWaitStopsAtTheTimeoutAndPollsAtTheInterval(): void
    {
        $lumo = $this->lumo(secondsPerSleep: 2.0);
        $this->fake->queue(201, ['approval_token' => 'apt_1', 'status' => 'pending']);
        for ($i = 0; $i < 10; $i++) {
            $this->fake->queue(200, ['status' => 'pending']);
        }
        try {
            $lumo->approvals->require('t', 'r', 'ada@acme.com', pollIntervalS: 2.0, timeoutS: 6.0);
            self::fail('expected a timeout');
        } catch (LumoAuthApprovalTimeoutError $e) {
            self::assertStringContainsString('6 seconds', $e->getMessage());
        }
        // Three polls in six seconds, then the wait ends.
        self::assertCount(4, $this->fake->requests);
    }

    public function testCreateValidatesBeforeAnyRequest(): void
    {
        $lumo = $this->lumo();
        $calls = [
            static fn () => $lumo->approvals->require('', 'r', 'ada@acme.com'),
            static fn () => $lumo->approvals->require('t', '', 'ada@acme.com'),
            static fn () => $lumo->approvals->require('t', 'r', 'ada@acme.com', 'extreme'),
            static fn () => $lumo->approvals->requestAndWait('', 'r'),
            static fn () => $lumo->approvals->requestAndWait('t', 'r', impact: 'urgent'),
            static fn () => $lumo->approvals->create('t', 'r', authorizationDetails: ['refunds']),
            static fn () => $lumo->approvals->create('t', 'r', authorizationDetails: []),
            static fn () => $lumo->approvals->create('t', 'r', expiresIn: 0),
            static fn () => $lumo->approvals->wait(''),
        ];
        foreach ($calls as $i => $call) {
            try {
                $call();
                self::fail("call $i: expected LumoAuthValidationError");
            } catch (LumoAuthValidationError) {
            }
        }
        self::assertCount(0, $this->fake->requests);
    }

    public function testCreateCases(): void
    {
        foreach ($this->vector()['create_cases'] as $case) {
            $name = $case['name'];
            $in = $case['input'];
            $lumo = $this->lumo();
            if (!isset($case['body']) && is_string($in['authorization_details'] ?? null)) {
                // A string cannot be passed for the array parameter (a TypeError). A list is the PHP
                // form of "not an object": testCreateValidatesBeforeAnyRequest() covers it.
                continue;
            }
            if (isset($case['answer'])) {
                $this->fake->queue($case['answer_status'], $case['answer']);
            } else {
                $this->fake->queue(201, ['approval_token' => 'tok', 'status' => 'pending']);
            }
            if (($in['on_behalf_of'] ?? null) === '') {
                // An empty text is a value of its own in PHP: it is refused, and null means "not given".
                try {
                    $lumo->approvals->create($in['task_id'], $in['reason'], $in['on_behalf_of']);
                    self::fail("$name must be refused");
                } catch (LumoAuthValidationError) {
                    self::assertSame([], $this->fake->requests, $name);
                }
                continue;
            }
            $created = $lumo->approvals->create(
                $in['task_id'],
                $in['reason'],
                $in['on_behalf_of'] ?? null,
                $in['impact'] ?? 'medium',
                authorizationDetails: $in['authorization_details'] ?? null,
                expiresIn: $in['expires_in'] ?? null,
            );
            $sent = $this->fake->lastJson();
            if (isset($case['body'])) {
                self::assertSame($case['body'], $sent, $name);
            } else {
                self::assertArrayNotHasKey('on_behalf_of', $sent, "$name: no user is named");
            }
            foreach (is_array($case['result'] ?? null) ? $case['result'] : [] as $member => $value) {
                self::assertSame($value, $created[$member === 'token' ? 'approval_token' : $member], "$name: $member");
            }
        }
    }

    public function testOwnerApprovalGivesTheAnswerOfTheCreateStepToTheCallerAndTheResult(): void
    {
        $case = array_column($this->vector()['create_cases'], null, 'name')['owner approval: no on_behalf_of'];
        $lumo = $this->lumo();
        $this->fake->queue(201, $case['answer'])
            ->queue(200, ['status' => 'approved', 'max_uses' => 1, 'uses_remaining' => 1, 'redeemable_until' => '2026-12-24T15:20:00+00:00'])
            ->queue(200, ['redeemed' => true, 'use' => 1, 'max_uses' => 1, 'uses_remaining' => 0]);
        $seen = null;
        $result = $lumo->approvals->require(
            $case['input']['task_id'],
            $case['input']['reason'],
            onCreated: static function (array $created) use (&$seen): void { $seen = $created; },
        );
        self::assertSame($case['body'], json_decode((string) $this->fake->requests[0]->getBody(), true));
        self::assertSame($case['result']['approval_url'], $seen['approval_url']);
        self::assertSame($case['result']['token'], $result->token);
        self::assertSame($case['result']['delivery'], $result->delivery);
        self::assertSame($case['result']['approval_url'], $result->approvalUrl);
        self::assertSame(1, $result->maxUses);
        self::assertSame(1, $result->usesRemaining);
        self::assertSame('2026-12-24T15:20:00+00:00', $result->redeemableUntil);
    }

    public function testExpiresInSetsTheDefaultWait(): void
    {
        $lumo = $this->lumo(secondsPerSleep: 100.0);
        $this->fake->queue(201, ['approval_token' => 'tok', 'status' => 'pending'])
            ->queue(200, ['status' => 'pending'])->queue(200, ['status' => 'pending'])->queue(200, ['status' => 'pending'])
            ->queue(200, ['status' => 'expired']);
        try {
            $lumo->approvals->require('t', 'r', expiresIn: 300);
            self::fail('expected a timeout');
        } catch (LumoAuthApprovalTimeoutError $e) {
            // 90 seconds would have ended the wait after the first poll.
            self::assertSame('expired', $e->approval->status);
        }
        self::assertSame(300, json_decode((string) $this->fake->requests[0]->getBody(), true)['expires_in']);
    }

    public function testRedeemCases(): void
    {
        foreach ($this->vector()['redeem_cases'] as $case) {
            $name = $case['name'];
            $lumo = $this->lumo();
            $in = $case['input'];
            $expected = $case['result'];
            if (($case['transport_error'] ?? false) === true) {
                $this->fake->fail(new FakeTransportException('connection refused'));
            } elseif (isset($case['answer_text'])) {
                $this->fake->queue($case['answer_status'], $case['answer_text']);
            } elseif (isset($case['answer'])) {
                $this->fake->queue($case['answer_status'], $case['answer']);
            }
            try {
                $redemption = $lumo->approvals->redeem($case['token'], $in['call_sha256'] ?? null, $in['amount'] ?? null, $in['currency'] ?? null);
            } catch (LumoAuthError $e) {
                self::assertIsString($expected, "$name: redeem() threw " . $e::class . ': ' . $e->getMessage());
                if (str_contains($expected, 'before any request')) {
                    self::assertInstanceOf(LumoAuthValidationError::class, $e, $name);
                    self::assertCount(0, $this->fake->requests, $name);
                    continue;
                }
                // Never a second request: a second call would spend a second use.
                self::assertCount(1, $this->fake->requests, $name);
                if (preg_match('/error code (\w+)/', $expected, $m) === 1) {
                    self::assertInstanceOf(LumoAuthApiError::class, $e, $name);
                    self::assertSame($m[1], $e->errorCode, $name);
                    self::assertSame($case['answer_status'], $e->statusCode, $name);
                }
                if (str_contains($expected, 'LumoAuthRateLimitError')) {
                    self::assertInstanceOf(LumoAuthRateLimitError::class, $e, $name);
                }
                if (str_contains($expected, 'LumoAuthNetworkError')) {
                    self::assertInstanceOf(LumoAuthNetworkError::class, $e, $name);
                }
                if (($case['answer_status'] ?? null) === 200) {
                    self::assertTrue($e instanceof LumoAuthApprovalDeniedError || $e instanceof LumoAuthValidationError, "$name: " . $e::class);
                }
                if (($case['answer_status'] ?? null) === 503) {
                    self::assertInstanceOf(LumoAuthApiError::class, $e, $name);
                }
                continue;
            }
            self::assertIsArray($expected, "$name: redeem() returned, but the case raises");
            self::assertInstanceOf(ApprovalRedemption::class, $redemption);
            $request = $this->fake->last();
            self::assertSame($case['request']['method'], $request->getMethod(), $name);
            self::assertStringEndsWith($case['request']['path_suffix'], $request->getUri()->getPath(), $name);
            self::assertSame($case['request']['body'] === [] ? '{}' : json_encode($case['request']['body']), (string) $request->getBody(), $name);
            $actual = ['use' => $redemption->use, 'max_uses' => $redemption->maxUses, 'uses_remaining' => $redemption->usesRemaining, 'expires_at' => $redemption->expiresAt];
            foreach ($expected as $member => $value) {
                self::assertSame($value, $actual[$member], "$name: $member");
            }
            self::assertSame($case['answer']['amount'] ?? null, $redemption->amount, $name);
            self::assertSame($case['answer']['call_sha256'] ?? null, $redemption->callSha256, $name);
        }
    }

    public function testAllowedAnswers(): void
    {
        $helpers = [
            'agents->isAllowed' => static fn (LumoAuth $l): bool => $l->agents->isAllowed('refunds:issue'),
            'permissions->check' => static fn (LumoAuth $l): bool => $l->permissions->check('documents.edit'),
            'permissions->checkAny' => static fn (LumoAuth $l): bool => $l->permissions->checkAny(['documents.edit']),
            'permissions->checkAll' => static fn (LumoAuth $l): bool => $l->permissions->checkAll(['documents.edit']),
            'abac->isAllowed' => static fn (LumoAuth $l): bool => $l->abac->isAllowed('document', 'read', 'doc-1'),
            'zanzibar->check' => static fn (LumoAuth $l): bool => $l->zanzibar->check('document:1', 'viewer', 'user:ada'),
            'agents->authorizeMcpTool' => static fn (LumoAuth $l): bool => $l->agents->authorizeMcpTool('mcp_1', 'search')->allowed,
            'mcp->authorizeTool' => static fn (LumoAuth $l): bool => $l->mcp->authorizeTool('mcp_1', 'agent', 'agt_1', 'search')->allowed,
        ];
        foreach ($this->vector()['allowed_answers']['cases'] as $i => $case) {
            // An empty JSON object and an empty JSON list are the same PHP value: send both.
            $bodies = array_key_exists('body', $case) && $case['body'] === [] ? ['{}', '[]'] : [$case['body'] ?? null];
            foreach ($bodies as $body) {
                foreach ($helpers as $name => $helper) {
                    $lumo = $this->lumo();
                    if (($case['transport_error'] ?? false) === true) {
                        $this->fake->fail(new FakeTransportException('connection refused'));
                    } else {
                        $this->fake->queue($case['status'], $body);
                    }
                    $label = "$name, case $i " . json_encode($body);
                    try {
                        $answer = $helper($lumo);
                    } catch (LumoAuthError $e) {
                        self::assertSame('raise', $case['helper'], "$label threw " . $e::class);
                        continue;
                    }
                    self::assertNotSame('raise', $case['helper'], "$label must raise");
                    self::assertSame($case['helper'], $answer, $label);
                }
            }
        }
    }

    public function testATokenAnswerWithoutATokenIsAnError(): void
    {
        $lumo = $this->lumo();
        $this->fake->queue(200, ['status' => 'pending']);
        try {
            $lumo->jit->token('req_1');
            self::fail('a JIT request that is not approved gives no token');
        } catch (LumoAuthValidationError) {
        }
        $this->fake->queue(200, ['access_token' => 'jit.token', 'expires_in' => 300]);
        self::assertSame('jit.token', $lumo->jit->token('req_1')['access_token']);

        $lumo = $this->client(clientId: 'client_1', clientSecret: 'secret', sleep: static function (float $s): void {}, clock: static fn (): float => 1000.0);
        $this->fake->queue(200, ['token_type' => 'Bearer']);
        $this->expectException(LumoAuthValidationError::class);
        $lumo->auth->pollDeviceToken('device-code', interval: 1);
    }

    public function testTheRequestsOfOneRequireCallShareOneTraceId(): void
    {
        $lumo = $this->lumo();
        $this->fake->queue(201, ['approval_token' => 'apt_1', 'status' => 'pending'])
            ->queue(200, ['status' => 'pending'])->queue(200, ['status' => 'approved'])->queue(200, ['redeemed' => true]);
        $lumo->approvals->require('t', 'r', 'ada@acme.com');
        $ids = array_map(static fn ($r): ?string => TraceContext::traceIdOf($r->getHeaderLine('traceparent')), $this->fake->requests);
        // The create request, two polls and the redemption.
        self::assertCount(4, $ids);
        self::assertNotNull($ids[0]);
        self::assertSame([$ids[0], $ids[0], $ids[0], $ids[0]], $ids);

        $this->fake->queue(201, ['approval_token' => 'apt_2', 'status' => 'pending'])->queue(200, ['status' => 'approved'])->queue(200, ['redeemed' => true]);
        $lumo->approvals->require('t2', 'r', 'ada@acme.com');
        self::assertNotSame($ids[0], TraceContext::traceIdOf($this->fake->last()->getHeaderLine('traceparent')), 'a second call starts a second trace');
    }
}
