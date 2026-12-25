<?php

declare(strict_types=1);

namespace LumoAuth;

use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthValidationError;

/**
 * Adds up the model usage of an agent and reports the total to LumoAuth
 * (sdk-contract/vectors/usage-tracking.json). LumoAuth does not see an agent's model
 * calls, so its token and cost budgets count only what the agent reports.
 *
 * Tracking is off unless the developer switches it on (the `reportUsage` option of
 * LumoAuthAgent, or LUMOAUTH_REPORT_USAGE=1). While it is off, track() keeps no total
 * and nothing is sent.
 *
 * The tracker keeps whole numbers of tokens and a cost. It never keeps the text of a
 * prompt or of an answer, and it holds no reference to a model answer.
 */
final class UsageTracker
{
    /** The pending total is reported when its first usage is this many seconds old. */
    public const REPORT_AFTER_SECONDS = 60.0;
    /** The pending total is reported when it reaches this many tokens. */
    public const REPORT_AT_TOKENS = 100_000;
    /** After a failed report, track() does not try again for this many seconds. */
    public const RETRY_AFTER_SECONDS = 60.0;

    private int $tokens = 0;
    private float $costUsd = 0.0;
    private ?float $pendingSince = null;
    private ?float $failedAt = null;
    /** @var \Closure(int, float): array<string, mixed> */
    private readonly \Closure $report;
    /** @var \Closure(): float */
    private readonly \Closure $clock;

    /**
     * @param callable(int, float): array<string, mixed> $report sends one report (Agents::reportUsage)
     * @param (callable(): float)|null $clock
     */
    public function __construct(public readonly bool $enabled, callable $report, ?callable $clock = null)
    {
        $this->report = \Closure::fromCallable($report);
        $this->clock = $clock === null ? static fn (): float => microtime(true) : \Closure::fromCallable($clock);
    }

    /**
     * Add usage to the pending total: a token count, or a model answer from which
     * tokensFrom() reads the count. A failed report never throws from here, so usage
     * reporting cannot stop the agent's work.
     *
     * @param int|array<mixed>|object|null $usage
     *
     * @throws LumoAuthValidationError for a negative count or cost, also while tracking is off
     */
    public function track(int|array|object|null $usage, float $costUsd = 0.0): void
    {
        $tokens = is_int($usage) ? $usage : self::tokensFrom($usage);
        if ($tokens < 0) {
            throw new LumoAuthValidationError('The token count must not be negative.');
        }
        if ($costUsd < 0 || !is_finite($costUsd)) {
            throw new LumoAuthValidationError('The cost must be a number that is not negative.');
        }
        if (!$this->enabled || ($tokens === 0 && $costUsd === 0.0)) {
            return;
        }
        $now = ($this->clock)();
        $this->pendingSince ??= $now;
        $this->tokens += $tokens;
        $this->costUsd += $costUsd;
        $due = $now - $this->pendingSince >= self::REPORT_AFTER_SECONDS || $this->tokens >= self::REPORT_AT_TOKENS;
        if (!$due || ($this->failedAt !== null && $now - $this->failedAt < self::RETRY_AFTER_SECONDS)) {
            return;
        }
        try {
            $this->send();
        } catch (\Throwable) {
            // The total is kept (or dropped after a 400) and goes out with a later report.
        }
    }

    /**
     * Report the pending total now.
     *
     * @return array<string, mixed>|null the answer of LumoAuth; null when nothing is pending or tracking is off
     *
     * @throws \LumoAuth\Error\LumoAuthError when the report fails
     */
    public function flush(): ?array
    {
        if (!$this->enabled || ($this->tokens === 0 && $this->costUsd === 0.0)) {
            return null;
        }

        return $this->send();
    }

    /** The tokens that are not reported yet. */
    public function pendingTokens(): int
    {
        return $this->tokens;
    }

    /** The cost in US dollars that is not reported yet. */
    public function pendingCostUsd(): float
    {
        return $this->costUsd;
    }

    /**
     * The total token count of a model answer of a common shape, or 0 when it has
     * none. It reads, in this order: `usage.total_tokens`; `usage.input_tokens` +
     * `usage.output_tokens`; `usage.prompt_tokens` + `usage.completion_tokens`;
     * `usageMetadata.totalTokenCount`; `usage_metadata.total_tokens`;
     * `usage_metadata.input_tokens` + `usage_metadata.output_tokens`. The answer may be
     * an array or an object. Only whole numbers that are not negative count.
     */
    public static function tokensFrom(mixed $answer): int
    {
        $forms = [
            ['usage', ['total_tokens']],
            ['usage', ['input_tokens', 'output_tokens']],
            ['usage', ['prompt_tokens', 'completion_tokens']],
            ['usageMetadata', ['totalTokenCount']],
            ['usage_metadata', ['total_tokens']],
            ['usage_metadata', ['input_tokens', 'output_tokens']],
        ];
        foreach ($forms as [$holder, $members]) {
            $usage = self::member($answer, $holder);
            $sum = 0;
            foreach ($members as $name) {
                $value = self::member($usage, $name);
                if (!is_int($value) || $value < 0) {
                    continue 2;
                }
                $sum += $value;
            }

            return $sum;
        }

        return 0;
    }

    /** @return array<string, mixed> */
    private function send(): array
    {
        try {
            $answer = ($this->report)($this->tokens, $this->costUsd);
        } catch (\Throwable $e) {
            $this->failedAt = ($this->clock)();
            if ($e instanceof LumoAuthApiError && $e->statusCode === 400) {
                // The same body would be refused again.
                $this->reset();
            }
            throw $e;
        }
        $this->failedAt = null;
        $this->reset();

        return $answer;
    }

    private function reset(): void
    {
        $this->tokens = 0;
        $this->costUsd = 0.0;
        $this->pendingSince = null;
    }

    private static function member(mixed $holder, string $name): mixed
    {
        if (is_array($holder)) {
            return $holder[$name] ?? null;
        }
        if ($holder instanceof \ArrayAccess) {
            return isset($holder[$name]) ? $holder[$name] : null;
        }
        if (is_object($holder)) {
            return isset($holder->{$name}) ? $holder->{$name} : null;
        }

        return null;
    }
}
