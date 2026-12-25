<?php

declare(strict_types=1);

namespace LumoAuth;

/**
 * W3C Trace Context for the requests of the SDK (sdk-contract/vectors/trace-context.json).
 *
 * Every request that the SDK sends to LumoAuth carries a `traceparent` header, so that
 * LumoAuth's audit entries hold the trace ID of the work that caused the request. The
 * value comes from the first of these sources that gives a valid value:
 *
 *  1. the `traceparent` argument of the call, where the call has one;
 *  2. the `traceparentProvider` function of the client, called for each request;
 *  3. the current span of the OpenTelemetry API (`open-telemetry/api`), when the
 *     application has installed that package;
 *  4. a new trace that the SDK starts.
 *
 *     $traceparent = TraceContext::newTraceparent();          // one trace for several calls
 *     $agent->ask('refunds:issue', traceparent: $traceparent);
 *     $traceId = TraceContext::traceIdOf($traceparent);        // 32 hex characters
 */
final class TraceContext
{
    public const HEADER = 'traceparent';

    private const PATTERN = '/\A([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})\z/';

    /**
     * The class of the OpenTelemetry API that holds the current span. Tests point it at
     * a class that does not exist to run the SDK as it runs without the package.
     *
     * @internal
     */
    public static string $openTelemetrySpanClass = 'OpenTelemetry\\API\\Trace\\Span';

    /**
     * A new trace: version `00`, a random trace ID, a random parent ID and the flags
     * `00`. Nothing records the span, so the SDK does not say that it is sampled.
     */
    public static function newTraceparent(): string
    {
        do {
            $traceId = bin2hex(random_bytes(16));
        } while ($traceId === str_repeat('0', 32));
        do {
            $parentId = bin2hex(random_bytes(8));
        } while ($parentId === str_repeat('0', 16));

        return '00-' . $traceId . '-' . $parentId . '-00';
    }

    /**
     * The value as the SDK sends it (trimmed, lower case), or null when it is not a
     * valid `traceparent`: another form, the version `ff`, a trace ID of zeros or a
     * parent ID of zeros.
     */
    public static function normalize(mixed $traceparent): ?string
    {
        if (!is_string($traceparent)) {
            return null;
        }
        $value = strtolower(trim($traceparent, " \t"));
        if (preg_match(self::PATTERN, $value, $m) !== 1) {
            return null;
        }
        if ($m[1] === 'ff' || $m[2] === str_repeat('0', 32) || $m[3] === str_repeat('0', 16)) {
            return null;
        }

        return $value;
    }

    public static function isValidTraceparent(mixed $traceparent): bool
    {
        return self::normalize($traceparent) !== null;
    }

    /** The trace ID of a valid `traceparent` (32 lower-case hex characters), or null. */
    public static function traceIdOf(mixed $traceparent): ?string
    {
        $value = self::normalize($traceparent);

        return $value === null ? null : substr($value, 3, 32);
    }

    /**
     * The `traceparent` of a span context: version `00`, the trace ID, the span ID as
     * parent ID, and the flags `01` for a sampled span, else `00`. Null when the IDs are
     * not valid, as for the span context that OpenTelemetry returns when no span is active.
     */
    public static function fromSpan(string $traceId, string $spanId, bool $sampled): ?string
    {
        return self::normalize('00-' . $traceId . '-' . $spanId . '-' . ($sampled ? '01' : '00'));
    }

    /**
     * The `traceparent` of the current OpenTelemetry span, or null: when the package
     * `open-telemetry/api` is not installed, when no span is active, and when the API
     * fails. The SDK builds the value itself and does not use the configured propagator.
     */
    public static function fromOpenTelemetry(): ?string
    {
        $class = self::$openTelemetrySpanClass;
        if (!class_exists($class) || !method_exists($class, 'getCurrent')) {
            return null;
        }
        try {
            $context = $class::getCurrent()->getContext();
            if (!$context->isValid()) {
                return null;
            }

            return self::fromSpan((string) $context->getTraceId(), (string) $context->getSpanId(), (bool) $context->isSampled());
        } catch (\Throwable) {
            // Tracing must never stop a request.
            return null;
        }
    }

    /**
     * The value for one request, from the sources in their order: the caller's value,
     * the provider, the OpenTelemetry span, a new trace. An invalid value from a source
     * is ignored and the next source is asked.
     *
     * @param (callable(): ?string)|null $provider
     */
    public static function resolve(mixed $callArgument = null, ?callable $provider = null): string
    {
        $value = self::normalize($callArgument);
        if ($value !== null) {
            return $value;
        }
        if ($provider !== null) {
            try {
                $value = self::normalize($provider());
            } catch (\Throwable) {
                $value = null;
            }
            if ($value !== null) {
                return $value;
            }
        }

        return self::fromOpenTelemetry() ?? self::newTraceparent();
    }
}
