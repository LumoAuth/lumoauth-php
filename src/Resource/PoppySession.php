<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

/** The Session of a verified request ({@see PoppyVerification::$session}). */
final class PoppySession
{
    public function __construct(
        /** LumoAuth's ID of the Session. Store your own Session state under it, such as a cart. */
        public readonly int $id,
        /** The Session ID that the personal agent chose. Pass it to getSessionStatus() and endSession(). */
        public readonly string $sid,
        /** True when this request started the Session. */
        public readonly bool $isNew,
        /** When the Session started, as an ISO 8601 date and time. */
        public readonly string $startedAt,
    ) {
    }
}
