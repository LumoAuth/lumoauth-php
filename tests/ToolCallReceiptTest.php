<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Resource\ToolCallReceipt;
use LumoAuth\Tests\Support\ContractFiles;
use LumoAuth\TraceContext;

/** sdk-contract/vectors/tool-call-receipts.json */
final class ToolCallReceiptTest extends TestCase
{
    /** The vector as objects, so that `{}` and `[]` stay apart. */
    private \stdClass $vector;
    /** @var array<string, mixed> */
    private array $assoc;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract is not checked out next to sdk-php.');
        }
        $json = (string) file_get_contents(ContractFiles::dir() . '/vectors/tool-call-receipts.json');
        $this->vector = json_decode($json, false, 512, JSON_THROW_ON_ERROR);
        $this->assoc = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
    }

    public function testEveryDigestCaseOfTheVector(): void
    {
        foreach ($this->vector->digest_cases as $i => $case) {
            $arguments = property_exists($case, 'arguments_json')
                ? json_decode($case->arguments_json, false, 512, JSON_THROW_ON_ERROR)
                : $case->arguments;
            self::assertSame($case->canonical, ToolCallReceipt::canonicalJson($arguments), "case $i");
            self::assertSame($case->sha256, ToolCallReceipt::argumentsSha256($arguments), "case $i");
        }
    }

    public function testPhpArraysAndNumbers(): void
    {
        // An associative array is an object, a list is an array, and no arguments are the empty object.
        self::assertSame('{"a":[1,2],"b":{"c":null}}', ToolCallReceipt::canonicalJson(['b' => ['c' => null], 'a' => [1, 2]]));
        self::assertSame('{}', ToolCallReceipt::canonicalJson([]));
        self::assertSame('{}', ToolCallReceipt::canonicalJson(null));
        self::assertSame('{"e":{},"l":[]}', ToolCallReceipt::canonicalJson(['l' => [], 'e' => new \stdClass()]));
        // Numbers as ECMAScript writes them.
        foreach ([
            [4500.0, '4500'], [0.5, '0.5'], [-0.0, '0'], [1e21, '1e+21'], [1e20, '100000000000000000000'],
            [1.5e-7, '1.5e-7'], [0.000001, '0.000001'], [0.1 + 0.2, '0.30000000000000004'], [-12.25, '-12.25'],
            [123456789012345680000.0, '123456789012345680000'], [5e-324, '5e-324'],
            // RFC 8785 reads every number as a double: an integer outside ±2^53 has the text of its nearest double.
            [9007199254740991, '9007199254740991'], [-9007199254740992, '-9007199254740992'], [PHP_INT_MAX, '9223372036854776000'],
        ] as [$number, $text]) {
            self::assertSame('{"n":' . $text . '}', ToolCallReceipt::canonicalJson(['n' => $number]), $text);
        }
        // Keys are sorted by UTF-16 code unit: a character outside the BMP sorts before U+FFFF.
        self::assertSame("{\"\u{1F600}\":1,\"\u{FFFF}\":2}", ToolCallReceipt::canonicalJson(["\u{FFFF}" => 2, "\u{1F600}" => 1]));
        // "/" and non-ASCII text are not escaped; the line separators are kept as they are.
        self::assertSame("{\"u\":\"a/b \u{2028}\"}", ToolCallReceipt::canonicalJson(['u' => "a/b \u{2028}"]));
    }

    public function testArgumentsWithoutAJsonFormGiveTheFixedDigest(): void
    {
        $expected = $this->assoc['unserializable'];
        $digest = is_array($expected) ? ($expected['sha256'] ?? null) : null;
        $cycle = new \stdClass();
        $cycle->self = $cycle;
        $stream = fopen('php://memory', 'r');
        foreach ([['n' => NAN], ['n' => INF], ['s' => "\xff\xfe"], ['c' => $cycle], ['r' => $stream], ['f' => static fn () => 1]] as $i => $arguments) {
            self::assertSame('"[unserializable]"', ToolCallReceipt::canonicalJson($arguments), "case $i");
            self::assertSame('1d40244adc9651aca3db1a227cfb887d7e89ef3acdc7b99fec4dfc88967140f2', ToolCallReceipt::argumentsSha256($arguments));
        }
        if (is_string($digest)) {
            self::assertSame($digest, ToolCallReceipt::argumentsSha256(['n' => NAN]));
        }
    }

    public function testTheBodyCaseOfTheVector(): void
    {
        $case = $this->assoc['body_case'];
        $this->fake->queue(200, $case['answer']);
        $recorded = $this->client()->agents->reportToolCalls($case['input']);
        self::assertSame($case['result'], $recorded);
        $request = $this->fake->last();
        self::assertSame('POST', $request->getMethod());
        self::assertSame('https://auth.acme.test/orgs/acme-corp/api/v1/agents/me/tool-calls', (string) $request->getUri());
        self::assertEquals($case['body'], $this->fake->lastJson());
        // The arguments themselves are not in the request, and no member is null.
        $text = (string) $request->getBody();
        self::assertStringNotContainsString('acme/api', $text);
        self::assertStringNotContainsString('"arguments"', $text);
        self::assertStringNotContainsString('null', $text);
        self::assertTrue(TraceContext::isValidTraceparent($request->getHeaderLine('traceparent')));
    }

    public function testTheLinkedCaseOfTheVector(): void
    {
        $case = $this->assoc['linked_case'];
        $this->fake->queue(200, ['recorded' => 1]);
        self::assertSame(1, $this->client()->agents->reportToolCalls($case['input']));
        self::assertEquals($case['body'], $this->fake->lastJson());

        // The same receipt as an object, with the twelve fields.
        $receipt = new ToolCallReceipt(
            tool: 'create_refund',
            decision: 'approved',
            serverId: 'billing',
            outcome: 'failed',
            durationMs: 12,
            argumentsSha256: ToolCallReceipt::argumentsSha256(['amount' => 40]),
            auditId: '9f2c4e6a8b0d1f35',
            occurredAt: '2026-12-24T10:00:00Z',
            errorCode: 'card.declined',
            actionId: 'act_0123456789abcdef01234567',
            taskId: 'task_a1b2c3d4e5f6g7h8',
            traceparent: '00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01',
        );
        self::assertSame(
            ['tool', 'server_id', 'decision', 'outcome', 'duration_ms', 'arguments_sha256', 'audit_id', 'occurred_at', 'error_code', 'action_id', 'task_id', 'traceparent'],
            array_keys($receipt->toArray()),
        );
        self::assertSame('00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01', $receipt->toArray()['traceparent']);
    }

    public function testEveryInvalidReceiptOfTheVectorIsRefusedBeforeAnyRequest(): void
    {
        $agents = $this->client()->agents;
        foreach ($this->assoc['invalid_receipts'] as $case) {
            try {
                $agents->reportToolCalls([['tool' => 'ok', 'decision' => 'allowed'], $case['receipt']]);
                self::fail($case['why'] . ' must be refused');
            } catch (LumoAuthValidationError) {
            }
        }
        foreach ([
            'a tool name of 201 characters' => ['tool' => str_repeat('t', 201), 'decision' => 'allowed'],
            'a duration over one day' => ['tool' => 't', 'decision' => 'allowed', 'duration_ms' => 86_400_001],
            'arguments and a digest together' => ['tool' => 't', 'decision' => 'allowed', 'arguments' => [], 'arguments_sha256' => str_repeat('a', 64)],
            'a result' => ['tool' => 't', 'decision' => 'allowed', 'result' => 'the customer list'],
            'an upper-case audit_id' => ['tool' => 't', 'decision' => 'allowed', 'audit_id' => '9F2C4E6A8B0D1F35'],
            'a task_id of 101 characters' => ['tool' => 't', 'decision' => 'allowed', 'task_id' => str_repeat('a', 101)],
            'an error_code of 65 characters' => ['tool' => 't', 'decision' => 'allowed', 'error_code' => str_repeat('e', 65)],
            'a time that is not RFC 3339' => ['tool' => 't', 'decision' => 'allowed', 'occurred_at' => 'yesterday'],
        ] as $what => $receipt) {
            try {
                $agents->reportToolCalls([$receipt]);
                self::fail($what . ' must be refused');
            } catch (LumoAuthValidationError) {
            }
        }
        self::assertSame([], $this->fake->requests);
    }

    public function testDefaults(): void
    {
        // A call that was not allowed did not run; the time is now, in UTC.
        foreach (ToolCallReceipt::NOT_RUN_DECISIONS as $decision) {
            self::assertSame('not_run', (new ToolCallReceipt('t', $decision))->outcome);
        }
        $allowed = new ToolCallReceipt('t', 'allowed');
        self::assertNull($allowed->outcome);
        self::assertMatchesRegularExpression('/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\z/', $allowed->occurredAt);
        self::assertSame(['tool', 'decision', 'occurred_at'], array_keys($allowed->toArray()));
    }

    public function testChunksOfFiftyInOrderAndNoRetry(): void
    {
        $case = $this->assoc['chunking'];
        $receipts = [];
        for ($i = 0; $i < $case['receipts']; $i++) {
            $receipts[] = new ToolCallReceipt('tool_' . $i, 'allowed', occurredAt: '2026-12-24T10:00:00Z');
        }
        foreach ($case['answers'] as $answer) {
            $this->fake->queue(200, $answer);
        }
        $agents = $this->client()->agents;
        self::assertSame($case['result'], $agents->reportToolCalls($receipts));
        $sizes = [];
        $tools = [];
        $traces = [];
        foreach ($this->fake->requests as $request) {
            $calls = json_decode((string) $request->getBody(), true)['calls'];
            $sizes[] = count($calls);
            $tools = [...$tools, ...array_column($calls, 'tool')];
            $traces[] = TraceContext::traceIdOf($request->getHeaderLine('traceparent'));
        }
        self::assertSame($case['requests'], $sizes);
        self::assertSame(array_map(static fn (int $i): string => 'tool_' . $i, range(0, 119)), $tools);
        // One public call, one trace ID.
        self::assertCount(1, array_unique($traces));

        // An empty list makes no request.
        $before = count($this->fake->requests);
        self::assertSame(0, $agents->reportToolCalls([]));
        self::assertCount($before, $this->fake->requests);

        // A failed request is not sent again.
        $this->fake->queue(503, ['error' => 'unavailable']);
        try {
            $agents->reportToolCalls([$receipts[0]]);
            self::fail('A failed report must throw.');
        } catch (LumoAuthApiError) {
        }
        self::assertCount($before + 1, $this->fake->requests);
    }
}
