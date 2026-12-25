<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Tests\Support\ContractFiles;
use LumoAuth\TraceContext;
use OpenTelemetry\API\Trace\Span;
use OpenTelemetry\API\Trace\SpanContext;
use OpenTelemetry\API\Trace\TraceFlags;

/** sdk-contract/vectors/trace-context.json */
final class TraceContextTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $vector;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract is not checked out next to sdk-php.');
        }
        $this->vector = ContractFiles::load('vectors/trace-context.json');
    }

    #[\Override]
    protected function tearDown(): void
    {
        TraceContext::$openTelemetrySpanClass = 'OpenTelemetry\\API\\Trace\\Span';
    }

    /**
     * Run $call inside an OpenTelemetry span with the given context.
     *
     * @param array{trace_id: string, span_id: string, sampled: bool}|null $span
     */
    private function inSpan(?array $span, \Closure $call): mixed
    {
        if ($span === null) {
            return $call();
        }
        if (!class_exists(Span::class)) {
            self::markTestSkipped('open-telemetry/api is not installed.');
        }
        $context = SpanContext::create($span['trace_id'], $span['span_id'], $span['sampled'] ? TraceFlags::SAMPLED : TraceFlags::DEFAULT);
        $scope = Span::wrap($context)->activate();
        try {
            return $call();
        } finally {
            $scope->detach();
        }
    }

    public function testValidAndInvalidValuesOfTheVector(): void
    {
        self::assertSame('traceparent', TraceContext::HEADER);
        self::assertSame('traceparent', $this->vector['header']);
        foreach ($this->vector['valid'] as $case) {
            self::assertTrue(TraceContext::isValidTraceparent($case['value']), $case['value']);
            self::assertSame($case['trace_id'], TraceContext::traceIdOf($case['value']));
            self::assertSame($case['sent_as'] ?? trim($case['value']), TraceContext::normalize($case['value']));
        }
        foreach ([...$this->vector['invalid'], null, 12, ['00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01']] as $value) {
            self::assertFalse(TraceContext::isValidTraceparent($value), var_export($value, true));
            self::assertNull(TraceContext::traceIdOf($value));
            self::assertNull(TraceContext::normalize($value));
        }
    }

    public function testANewTraceIsRandomAndNotSampled(): void
    {
        $first = TraceContext::newTraceparent();
        $second = TraceContext::newTraceparent();
        self::assertMatchesRegularExpression('/' . $this->vector['started']['pattern'] . '/', $first);
        self::assertTrue(TraceContext::isValidTraceparent($first));
        self::assertNotSame(TraceContext::traceIdOf($first), TraceContext::traceIdOf($second));
    }

    public function testTheValueOfAnOpenTelemetrySpan(): void
    {
        foreach ($this->vector['from_span'] as $case) {
            self::assertSame($case['header'], TraceContext::fromSpan($case['trace_id'], $case['span_id'], $case['sampled']));
            $read = $this->inSpan($case, static fn (): ?string => TraceContext::fromOpenTelemetry());
            self::assertSame($case['header'], $read);
        }
        // No span is active: nothing is read, and a trace is started.
        self::assertNull(TraceContext::fromOpenTelemetry());
        self::assertMatchesRegularExpression('/' . $this->vector['started']['pattern'] . '/', TraceContext::resolve());
    }

    public function testThePrecedenceCasesOfTheVectorOnARealRequest(): void
    {
        foreach ($this->vector['precedence_cases'] as $i => $case) {
            $provider = $case['provider'];
            $lumo = $this->client(traceparentProvider: $provider === null ? null : static fn (): string => $provider);
            $this->fake->queue(200, ['allowed' => true]);
            $this->inSpan($case['span'], static fn () => $lumo->agents->ask('refunds:issue', traceparent: $case['call_argument']));
            $sent = $this->fake->last()->getHeaderLine('traceparent');
            if ($case['sent_trace_id'] === 'new') {
                self::assertMatchesRegularExpression('/' . $this->vector['started']['pattern'] . '/', $sent, "case $i");
            } else {
                self::assertSame($case['sent_trace_id'], TraceContext::traceIdOf($sent), "case $i");
            }
            // A value that is not valid is never sent.
            self::assertTrue(TraceContext::isValidTraceparent($sent), "case $i");
        }
    }

    public function testWithoutTheOpenTelemetryPackageATraceIsStarted(): void
    {
        // What the SDK sees when open-telemetry/api is not installed.
        TraceContext::$openTelemetrySpanClass = 'LumoAuth\\Tests\\NoSuchPackage\\Span';
        $span = ['trace_id' => '55555555555555555555555555555555', 'span_id' => '6666666666666666', 'sampled' => true];
        $value = $this->inSpan($span, static fn (): string => TraceContext::resolve());
        self::assertNotSame($span['trace_id'], TraceContext::traceIdOf($value));
        self::assertMatchesRegularExpression('/' . $this->vector['started']['pattern'] . '/', $value);
        // The package is not a requirement of the SDK.
        $composer = json_decode((string) file_get_contents(dirname(__DIR__) . '/composer.json'), true);
        self::assertArrayNotHasKey('open-telemetry/api', $composer['require']);
        self::assertArrayHasKey('open-telemetry/api', $composer['suggest']);
    }

    public function testAProviderThatFailsOrAnswersBadlyIsIgnored(): void
    {
        foreach ([static fn () => throw new \RuntimeException('no tracer'), static fn () => 'not-a-traceparent', static fn () => null, static fn () => 42] as $provider) {
            $this->fake->queue(200, []);
            $this->client(traceparentProvider: $provider)->agents->ask('doc:read');
            self::assertTrue(TraceContext::isValidTraceparent($this->fake->last()->getHeaderLine('traceparent')));
        }
    }

    public function testAHeaderThatTheCallerSetIsKeptAsItIs(): void
    {
        $own = '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01';
        $http = $this->client(traceparentProvider: static fn (): string => '00-33333333333333333333333333333333-4444444444444444-01')->http();
        $this->fake->queue(200, [])->queue(200, []);
        $http->request('GET', '/orgs/acme-corp/api/v1/agents/me', headers: ['Traceparent' => $own]);
        self::assertSame($own, $this->fake->last()->getHeaderLine('traceparent'));
        self::assertCount(1, $this->fake->last()->getHeader('traceparent'));
        $http->request('GET', '/orgs/acme-corp/api/v1/agents/me', headers: ['traceparent' => 'vendor-format']);
        self::assertSame('vendor-format', $this->fake->last()->getHeaderLine('traceparent'));
    }

    public function testEveryRequestToLumoAuthCarriesTheHeader(): void
    {
        // Token endpoint calls build their own requests: they carry the header too.
        $lumo = $this->client(clientId: 'client_1', clientSecret: 's3cret');
        $this->fake->queue(200, ['access_token' => 'at'])->queue(200, ['active' => false])->queue(200, ['keys' => []]);
        $lumo->auth->clientCredentials('client_1', 's3cret');
        self::assertTrue(TraceContext::isValidTraceparent($this->fake->last()->getHeaderLine('traceparent')));
        $lumo->auth->introspect('some-token');
        self::assertTrue(TraceContext::isValidTraceparent($this->fake->last()->getHeaderLine('traceparent')));
        // The header is not part of a DPoP proof.
        $this->fake->queue(200, ['access_token' => 'at', 'token_type' => 'DPoP']);
        $lumo->auth->clientCredentials('client_1', 's3cret', dpop: \LumoAuth\Dpop\DpopProofSigner::generate());
        $proof = \LumoAuth\Jose\Jws::split($this->fake->last()->getHeaderLine('DPoP'))['payload'];
        self::assertArrayNotHasKey('traceparent', $proof);
        self::assertTrue($this->fake->last()->hasHeader('traceparent'));
    }
}
