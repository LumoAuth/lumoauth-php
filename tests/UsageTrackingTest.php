<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\LumoAuthAgent;
use LumoAuth\Tests\Support\ContractFiles;
use LumoAuth\Tests\Support\FakeTransportException;
use LumoAuth\UsageTracker;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\RequestInterface;

/** sdk-contract/vectors/usage-tracking.json */
final class UsageTrackingTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $vector;
    private float $now = 0.0;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract is not checked out next to sdk-php.');
        }
        $this->vector = ContractFiles::load('vectors/usage-tracking.json');
        $this->now = 0.0;
        putenv('LUMOAUTH_REPORT_USAGE');
    }

    #[\Override]
    protected function tearDown(): void
    {
        putenv('LUMOAUTH_REPORT_USAGE');
    }

    /** An agent that holds a token already, so that only usage reports are requests. */
    private function agent(?bool $reportUsage = null): LumoAuthAgent
    {
        $factory = new Psr17Factory();
        $this->fake->queue(200, ['access_token' => 'at-1', 'token_type' => 'Bearer', 'expires_in' => 86400]);
        $agent = new LumoAuthAgent(
            clientId: 'agt_1',
            clientSecret: 'agent-secret',
            baseUrl: 'https://auth.acme.test',
            orgId: 'acme-corp',
            httpClient: $this->fake,
            requestFactory: $factory,
            streamFactory: $factory,
            clock: fn (): float => $this->now,
            reportUsage: $reportUsage,
        );
        $agent->authenticate();
        $this->fake->requests = [];

        return $agent;
    }

    /** @return list<RequestInterface> */
    private function reports(): array
    {
        return array_values(array_filter($this->fake->requests, static fn (RequestInterface $r): bool => str_ends_with($r->getUri()->getPath(), '/agents/me/usage')));
    }

    public function testTokensFromEveryCaseOfTheVector(): void
    {
        foreach ($this->vector['tokens_from_cases'] as $i => $case) {
            self::assertSame($case['tokens'], UsageTracker::tokensFrom($case['answer']), "case $i as an array");
            // An object of a model SDK reads the same as a map.
            $object = json_decode((string) json_encode($case['answer']), false);
            self::assertSame($case['tokens'], UsageTracker::tokensFrom($object), "case $i as an object");
        }
        self::assertSame(0, UsageTracker::tokensFrom('text'));
        self::assertSame(0, UsageTracker::tokensFrom(['usage' => ['input_tokens' => 5.5, 'output_tokens' => 1]]));
    }

    public function testTheTimedSequenceOfTheVector(): void
    {
        $agent = $this->agent(reportUsage: true);
        foreach ($this->vector['sequence']['steps'] as $i => $step) {
            $this->now = (float) $step['t'];
            $before = count($this->reports());
            if (isset($step['answer_status'])) {
                $this->fake->queue($step['answer_status'], $step['answer_status'] === 200 ? ['recorded' => ['tokens' => 1], 'budget' => []] : ['error' => 'unavailable']);
            }
            if (preg_match('/^track\((\d+)\)$/', $step['call'], $m) === 1) {
                // track() never throws for a failed report.
                $agent->trackUsage((int) $m[1]);
            } else {
                $agent->flushUsage();
            }
            $sent = array_slice($this->reports(), $before);
            if ($step['request'] === null) {
                self::assertSame([], $sent, "step $i sent a request");
            } else {
                self::assertCount(1, $sent, "step $i");
                self::assertEquals($step['request'], json_decode((string) $sent[0]->getBody(), true), "step $i");
                self::assertSame('Bearer at-1', $sent[0]->getHeaderLine('Authorization'));
            }
            self::assertSame($step['pending_tokens'], $this->pending($agent), "step $i");
        }
    }

    private function pending(LumoAuthAgent $agent): int
    {
        $tracker = (new \ReflectionProperty($agent, 'usage'))->getValue($agent);
        self::assertInstanceOf(UsageTracker::class, $tracker);

        return $tracker->pendingTokens();
    }

    public function testTrackingIsOffByDefault(): void
    {
        $agent = $this->agent();
        $agent->trackUsage(500_000, costUsd: 3.5);
        $agent->trackUsage(['usage' => ['total_tokens' => 10]]);
        $this->now = 4000.0;
        $agent->trackUsage(1);
        self::assertNull($agent->flushUsage());
        $agent->close();
        self::assertSame([], $this->fake->requests);
        self::assertSame(0, $this->pending($agent));
        // A value that is not valid is refused also while tracking is off.
        foreach ([[-1, 0.0], [1, -0.5], [1, NAN]] as [$tokens, $cost]) {
            try {
                $agent->trackUsage($tokens, $cost);
                self::fail('A negative count or cost must be refused.');
            } catch (LumoAuthValidationError) {
            }
        }
    }

    public function testTheSwitchOfTheEnvironment(): void
    {
        foreach (['1' => true, 'true' => true, 'TRUE' => true, 'True' => true, 'yes' => false, 'on' => false, '0' => false, 'false' => false, 'tRUE' => false, ' 1' => false] as $value => $on) {
            putenv('LUMOAUTH_REPORT_USAGE=' . $value);
            $agent = $this->agent();
            $agent->trackUsage(100_000);
            self::assertCount($on ? 1 : 0, $this->reports(), var_export((string) $value, true));
            $this->fake->requests = [];
        }
        // The option wins over the environment.
        putenv('LUMOAUTH_REPORT_USAGE=1');
        $agent = $this->agent(reportUsage: false);
        $agent->trackUsage(100_000);
        self::assertSame([], $this->reports());
    }

    public function testThresholdCostAndModelAnswers(): void
    {
        $agent = $this->agent(reportUsage: true);
        $agent->trackUsage(['usage' => ['input_tokens' => 60_000, 'output_tokens' => 30_000]], costUsd: 0.25);
        self::assertSame([], $this->reports());
        $this->fake->queue(200, ['recorded' => [], 'budget' => ['exhausted' => false]]);
        // 100000 pending tokens are reported at once.
        $agent->trackUsage(10_000, costUsd: 0.5);
        self::assertCount(1, $this->reports());
        self::assertEquals(['tokens' => 100_000, 'cost_usd' => 0.75], json_decode((string) $this->reports()[0]->getBody(), true));
        self::assertSame(0, $this->pending($agent));

        // Nothing is tracked for an answer without a count, and 0/0 is never sent.
        $agent->trackUsage(['choices' => []]);
        self::assertNull($agent->flushUsage());
        self::assertCount(1, $this->reports());

        // A cost alone is usage too.
        $agent->trackUsage(0, costUsd: 0.1);
        $this->fake->queue(200, ['recorded' => [], 'budget' => []]);
        self::assertSame(['recorded' => [], 'budget' => []], $agent->flushUsage());
        self::assertEquals(['tokens' => 0, 'cost_usd' => 0.1], json_decode((string) $this->reports()[1]->getBody(), true));
    }

    public function testAFailedReportKeepsTheTotalAndA400DropsIt(): void
    {
        $agent = $this->agent(reportUsage: true);
        $agent->trackUsage(100);
        // A transport error: track() does not throw, the total is kept, and no retry follows for 60 seconds.
        $this->now = 61.0;
        $this->fake->fail(new FakeTransportException('connection refused'));
        $agent->trackUsage(1);
        self::assertCount(1, $this->reports());
        self::assertSame(101, $this->pending($agent));
        $this->now = 100.0;
        $agent->trackUsage(1);
        self::assertCount(1, $this->reports());
        // After 60 seconds the next track() tries again.
        $this->now = 121.0;
        $this->fake->queue(200, ['recorded' => [], 'budget' => []]);
        $agent->trackUsage(1);
        self::assertCount(2, $this->reports());
        self::assertSame(0, $this->pending($agent));

        // flush() throws, and it always tries. A 400 drops the total: the same body would be refused again.
        $agent->trackUsage(7);
        $this->fake->queue(400, ['error' => 'invalid_request']);
        try {
            $agent->flushUsage();
            self::fail('flushUsage() must throw for a refused report.');
        } catch (LumoAuthApiError) {
        }
        self::assertSame(0, $this->pending($agent));
    }

    public function testClosingTheAgentReportsTheRest(): void
    {
        $agent = $this->agent(reportUsage: true);
        $agent->trackUsage(42);
        $this->fake->queue(503, ['error' => 'unavailable']);
        // A failure is not thrown from close().
        $agent->close();
        self::assertCount(1, $this->reports());
        $this->fake->queue(200, ['recorded' => [], 'budget' => []]);
        $agent->close();
        self::assertCount(2, $this->reports());
        self::assertEquals(['tokens' => 42, 'cost_usd' => 0], json_decode((string) $this->reports()[1]->getBody(), true));
        $agent->close();
        self::assertCount(2, $this->reports());
    }
}
