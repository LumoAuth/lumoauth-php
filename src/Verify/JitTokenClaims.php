<?php

declare(strict_types=1);

namespace LumoAuth\Verify;

/** A verified LumoAuth JIT token: the approval of one JIT request (JitTokenVerifier::verify()). */
final class JitTokenClaims
{
    /**
     * @param list<array<string, mixed>> $authorizationDetails the approved RFC 9396 entries (`permissions.authorization_details`)
     * @param string $subject `sub`: the user, or `agent_agt_…` for an agent that acts on its own
     * @param string $agentId the agent that the approval was issued to (`agt_…`)
     * @param array<string, mixed> $claims every claim of the token
     */
    public function __construct(
        public readonly array $authorizationDetails,
        public readonly string $subject,
        public readonly string $agentId,
        public readonly int $exp,
        public readonly ?string $jti = null,
        public readonly ?string $taskId = null,
        public readonly ?string $requestId = null,
        public readonly array $claims = [],
    ) {
    }

    /**
     * Whether the approval allows this action: an approved entry covers it when its
     * `type` is the same (or `*`), its `actions` and `locations` hold every requested
     * value (or `*`), and its `identifier` is the same (or `*`).
     *
     * @param list<string>|null $actions
     * @param list<string>|null $locations
     */
    public function covers(string $type, ?array $actions = null, ?array $locations = null, ?string $identifier = null): bool
    {
        $required = ['type' => $type];
        if ($actions) {
            $required['actions'] = array_values($actions);
        }
        if ($locations) {
            $required['locations'] = array_values($locations);
        }
        if ($identifier !== null && $identifier !== '') {
            $required['identifier'] = $identifier;
        }
        foreach ($this->authorizationDetails as $entry) {
            if (self::entryCovers($required, $entry)) {
                return true;
            }
        }

        return false;
    }

    /**
     * One approved entry covers one required entry (RFC 9396 matching, as in the MCP packages).
     *
     * @param array<string, mixed> $required
     * @param array<string, mixed> $granted
     */
    public static function entryCovers(array $required, array $granted): bool
    {
        $type = $required['type'] ?? null;
        if (!is_string($type) || !in_array($granted['type'] ?? null, [$type, '*'], true)) {
            return false;
        }
        foreach (['actions', 'locations'] as $member) {
            $wanted = $required[$member] ?? null;
            if (is_array($wanted) && $wanted !== []) {
                $have = $granted[$member] ?? null;
                if (!is_array($have)) {
                    return false;
                }
                $haveSet = array_map('strval', $have);
                if (!in_array('*', $haveSet, true)) {
                    foreach ($wanted as $value) {
                        if (!in_array((string) $value, $haveSet, true)) {
                            return false;
                        }
                    }
                }
            }
        }
        $identifier = $required['identifier'] ?? null;
        if (is_string($identifier) && $identifier !== '' && !in_array($granted['identifier'] ?? null, [$identifier, '*'], true)) {
            return false;
        }

        return true;
    }
}
