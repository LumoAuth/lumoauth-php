<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use LumoAuth\CallDigest;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\TraceContext;

/**
 * One tool-call receipt: which tool the agent called and how the call was decided
 * (sdk-contract/vectors/tool-call-receipts.json). Send receipts with
 * Agents::reportToolCalls().
 *
 * A receipt never holds arguments or results. It can hold a SHA-256 digest of the
 * arguments, which argumentsSha256() computes:
 *
 *     $receipt = new ToolCallReceipt(
 *         tool: 'github__create_issue',
 *         decision: 'approved',
 *         outcome: 'succeeded',
 *         argumentsSha256: ToolCallReceipt::argumentsSha256($arguments),
 *     );
 *
 * The constructor checks every value and throws LumoAuthValidationError for one that
 * LumoAuth would refuse.
 */
final class ToolCallReceipt
{
    public const DECISIONS = ['allowed', 'approved', 'denied', 'refused', 'expired', 'blocked'];
    public const OUTCOMES = ['succeeded', 'failed', 'not_run'];
    /** The decisions after which the call did not run. */
    public const NOT_RUN_DECISIONS = ['denied', 'refused', 'expired', 'blocked'];
    public const MAX_DURATION_MS = 86_400_000;
    private const FIELDS = ['tool', 'server_id', 'decision', 'outcome', 'duration_ms', 'arguments_sha256', 'audit_id', 'occurred_at', 'error_code', 'action_id', 'task_id', 'traceparent'];
    private const UNSERIALIZABLE = '"[unserializable]"';

    public readonly ?string $outcome;
    public readonly string $occurredAt;
    public readonly ?string $traceparent;

    /**
     * @param string      $tool            the tool's name, at most 200 characters
     * @param string      $decision        allowed, approved, denied, refused, expired or blocked
     * @param string|null $serverId        the MCP server or tool group of the tool
     * @param string|null $outcome         succeeded, failed or not_run; not_run by default for a call that was not allowed
     * @param int|null    $durationMs      0 to 86400000
     * @param string|null $argumentsSha256 the value of argumentsSha256()
     * @param string|null $auditId         the `audit_id` of the Ask answer that decided the call: 16 lower-case hex characters
     * @param string|null $occurredAt      RFC 3339 time in UTC; default: now
     * @param string|null $errorCode       a short code for a failed call (letters, digits, `_ . : -`), never a message
     * @param string|null $actionId        the `action_id` of the LumoAuth decision: `act_` and 24 lower-case hex characters
     * @param string|null $taskId          the task of the call: 1 to 100 letters, digits, `_ . : -`
     * @param string|null $traceparent     the W3C traceparent of this one call
     *
     * @throws LumoAuthValidationError
     */
    public function __construct(
        public readonly string $tool,
        public readonly string $decision,
        public readonly ?string $serverId = null,
        ?string $outcome = null,
        public readonly ?int $durationMs = null,
        public readonly ?string $argumentsSha256 = null,
        public readonly ?string $auditId = null,
        ?string $occurredAt = null,
        public readonly ?string $errorCode = null,
        public readonly ?string $actionId = null,
        public readonly ?string $taskId = null,
        ?string $traceparent = null,
    ) {
        if ($tool === '' || self::length($tool) > 200) {
            throw new LumoAuthValidationError('A tool-call receipt needs the tool name: 1 to 200 characters.');
        }
        if (!in_array($decision, self::DECISIONS, true)) {
            throw new LumoAuthValidationError('The decision of a tool-call receipt is one of: ' . implode(', ', self::DECISIONS) . '.');
        }
        if ($outcome !== null && !in_array($outcome, self::OUTCOMES, true)) {
            throw new LumoAuthValidationError('The outcome of a tool-call receipt is one of: ' . implode(', ', self::OUTCOMES) . '.');
        }
        if (in_array($decision, self::NOT_RUN_DECISIONS, true)) {
            if ($outcome !== null && $outcome !== 'not_run') {
                throw new LumoAuthValidationError(sprintf('A call with the decision "%s" did not run: its outcome is not_run.', $decision));
            }
            $outcome = 'not_run';
        }
        if ($serverId === '') {
            throw new LumoAuthValidationError('server_id must not be empty. Leave it out when the tool has no server.');
        }
        if ($durationMs !== null && ($durationMs < 0 || $durationMs > self::MAX_DURATION_MS)) {
            throw new LumoAuthValidationError('duration_ms is a whole number of milliseconds from 0 to 86400000.');
        }
        $formats = [
            'arguments_sha256' => [$argumentsSha256, '/\A[0-9a-f]{64}\z/', '64 lower-case hex characters'],
            'audit_id' => [$auditId, '/\A[0-9a-f]{16}\z/', '16 lower-case hex characters'],
            'action_id' => [$actionId, '/\Aact_[0-9a-f]{24}\z/', 'act_ and 24 lower-case hex characters'],
            'task_id' => [$taskId, '/\A[A-Za-z0-9_.:-]{1,100}\z/', '1 to 100 letters, digits, "_", ".", ":" or "-"'],
            'error_code' => [$errorCode, '/\A[A-Za-z0-9_.:-]{1,64}\z/', 'a short code of 1 to 64 letters, digits, "_", ".", ":" or "-", not a message'],
        ];
        foreach ($formats as $name => [$value, $pattern, $form]) {
            if ($value !== null && preg_match($pattern, $value) !== 1) {
                throw new LumoAuthValidationError(sprintf('%s of a tool-call receipt is %s.', $name, $form));
            }
        }
        if ($traceparent !== null) {
            $normalized = TraceContext::normalize($traceparent);
            if ($normalized === null) {
                throw new LumoAuthValidationError('traceparent of a tool-call receipt is not a valid W3C traceparent.');
            }
            $traceparent = $normalized;
        }
        if ($occurredAt !== null && preg_match('/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})\z/', $occurredAt) !== 1) {
            throw new LumoAuthValidationError('occurred_at is an RFC 3339 time, such as 2026-12-24T10:00:00Z.');
        }
        $this->outcome = $outcome;
        $this->occurredAt = $occurredAt ?? gmdate('Y-m-d\TH:i:s\Z');
        $this->traceparent = $traceparent;
    }

    /**
     * A receipt from an array with the field names of the API (`server_id`,
     * `duration_ms`, …). The array may hold `arguments`: the receipt then gets their
     * digest, and the arguments themselves are not kept. Any other member is refused.
     *
     * @param array<string, mixed> $receipt
     *
     * @throws LumoAuthValidationError
     */
    public static function fromArray(array $receipt): self
    {
        $digest = $receipt['arguments_sha256'] ?? null;
        if (array_key_exists('arguments', $receipt)) {
            if ($digest !== null) {
                throw new LumoAuthValidationError('Pass arguments or arguments_sha256, not both.');
            }
            $digest = self::argumentsSha256($receipt['arguments']);
            unset($receipt['arguments']);
        }
        $unknown = array_diff(array_keys($receipt), self::FIELDS);
        if ($unknown !== []) {
            throw new LumoAuthValidationError('A tool-call receipt has no member ' . implode(', ', array_map('strval', $unknown)) . '. A receipt never holds arguments or results.');
        }
        $string = static function (string $name) use ($receipt): ?string {
            $value = $receipt[$name] ?? null;
            if ($value !== null && !is_string($value)) {
                throw new LumoAuthValidationError(sprintf('%s of a tool-call receipt is a string.', $name));
            }

            return $value;
        };
        $duration = $receipt['duration_ms'] ?? null;
        if ($duration !== null && !is_int($duration)) {
            throw new LumoAuthValidationError('duration_ms is a whole number of milliseconds from 0 to 86400000.');
        }
        if ($digest !== null && !is_string($digest)) {
            throw new LumoAuthValidationError('arguments_sha256 of a tool-call receipt is 64 lower-case hex characters.');
        }

        return new self(
            (string) ($string('tool') ?? ''),
            (string) ($string('decision') ?? ''),
            $string('server_id'),
            $string('outcome'),
            $duration,
            $digest,
            $string('audit_id'),
            $string('occurred_at'),
            $string('error_code'),
            $string('action_id'),
            $string('task_id'),
            $string('traceparent'),
        );
    }

    /**
     * The member of the request body: only the fields that have a value.
     *
     * @return array<string, int|string>
     */
    public function toArray(): array
    {
        return array_filter([
            'tool' => $this->tool,
            'server_id' => $this->serverId,
            'decision' => $this->decision,
            'outcome' => $this->outcome,
            'duration_ms' => $this->durationMs,
            'arguments_sha256' => $this->argumentsSha256,
            'audit_id' => $this->auditId,
            'occurred_at' => $this->occurredAt,
            'error_code' => $this->errorCode,
            'action_id' => $this->actionId,
            'task_id' => $this->taskId,
            'traceparent' => $this->traceparent,
        ], static fn ($value): bool => $value !== null);
    }

    /**
     * The lower-case hex SHA-256 digest of the canonical JSON of a tool call's
     * arguments. Every SDK computes the same digest for the same arguments.
     *
     * No arguments (null, or an empty array at the top) count as the empty object. A
     * PHP list is a JSON array, any other array and an object are a JSON object. Write
     * an empty object inside the arguments as `new \stdClass()`.
     */
    public static function argumentsSha256(mixed $arguments): string
    {
        return hash('sha256', self::canonicalJson($arguments));
    }

    /**
     * The canonical JSON text of a tool call's arguments: the keys of every object
     * sorted by UTF-16 code unit, no white space, strings and numbers as ECMAScript's
     * JSON.stringify writes them. A value without a JSON form (a non-finite number, a
     * cycle, a resource, a string that is not UTF-8) gives the text `"[unserializable]"`.
     */
    public static function canonicalJson(mixed $arguments): string
    {
        if ($arguments === null || $arguments === []) {
            return '{}';
        }
        try {
            // The one canonical JSON routine of the SDK (RFC 8785), which the call digest uses too.
            return CallDigest::canonicalJson($arguments);
        } catch (\Throwable) {
            return self::UNSERIALIZABLE;
        }
    }

    private static function length(string $text): int
    {
        $count = preg_match_all('/./us', $text);

        return $count === false ? strlen($text) : $count;
    }
}
