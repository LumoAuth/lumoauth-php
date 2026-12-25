<?php

declare(strict_types=1);

namespace LumoAuth\Enrollment;

/**
 * The answer to one poll of an enrollment (Agents::pollEnrollment()).
 *
 * While nobody has answered, `$pending` is true and `$result` is null. `$slowDown` is
 * true when LumoAuth asked for a longer interval: add 5 seconds before the next poll.
 * After the approval `$pending` is false and `$result` holds the agent: `agent_id`,
 * `issuer`, `token_endpoint`, `key_id`, `capabilities`, … LumoAuth gives the result
 * once, so store it before you do anything else. A denial and an expired code throw.
 */
final class EnrollmentPoll
{
    /** @param array<string, mixed>|null $result */
    public function __construct(
        public readonly bool $pending,
        public readonly bool $slowDown = false,
        public readonly ?array $result = null,
    ) {
    }
}
