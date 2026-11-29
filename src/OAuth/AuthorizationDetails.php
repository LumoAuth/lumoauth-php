<?php

declare(strict_types=1);

namespace LumoAuth\OAuth;

use LumoAuth\Error\LumoAuthValidationError;

/**
 * Rich authorization requests (RFC 9396): `authorization_details` is a list of objects,
 * each with a `type` (`payment_initiation`, `account_information`, …) and the members
 * that the type defines (`actions`, `locations`, `identifier`, …).
 *
 * The SDK checks only that the value is a list of objects with a non-empty string
 * `type`; LumoAuth checks the types and their members. In a query or form parameter the
 * list travels as a JSON string; in a request object it is a JSON array claim.
 *
 *     $url = $lumo->auth->authorizationUrl($clientId, $redirect, 'openid', $state,
 *         codeChallenge: $challenge,
 *         authorizationDetails: [['type' => 'payment_initiation', 'actions' => ['initiate'], 'instructedAmount' => ['currency' => 'EUR', 'amount' => '123.50']]]);
 *     $granted = AuthorizationDetails::of($tokens);   // what the token response says was granted
 */
final class AuthorizationDetails
{
    /**
     * @param array<mixed> $details
     * @return list<array<string, mixed>> the same list
     *
     * @throws LumoAuthValidationError when it is not a list of objects with a non-empty string `type`
     */
    public static function assertValid(array $details): array
    {
        if (!array_is_list($details)) {
            throw new LumoAuthValidationError('authorization_details must be a list of objects, not one object: wrap it in [ ].');
        }
        foreach ($details as $index => $entry) {
            if (!is_array($entry) || ($entry !== [] && array_is_list($entry))) {
                throw new LumoAuthValidationError(sprintf('authorization_details[%d] must be an object.', $index));
            }
            if (!is_string($entry['type'] ?? null) || trim($entry['type']) === '') {
                throw new LumoAuthValidationError(sprintf('authorization_details[%d] needs a non-empty string "type".', $index));
            }
        }

        /** @var list<array<string, mixed>> $details */
        return $details;
    }

    /**
     * The JSON string of a query or form parameter. Empty objects inside an entry stay
     * objects only when you pass them as `new \stdClass()`.
     *
     * @param array<mixed> $details
     */
    public static function toJson(array $details): string
    {
        return json_encode(self::assertValid($details), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    /**
     * The `authorization_details` of a token response, an introspection answer or a
     * token's claims: a list of objects that have a string `type`, with every other
     * member kept. A JSON string (as some answers carry it) is decoded. Entries that are
     * not objects with a `type` are left out. Empty when the value is missing.
     *
     * @param array<string, mixed> $responseOrClaims
     * @return list<array<string, mixed>>
     */
    public static function of(array $responseOrClaims): array
    {
        return self::entries($responseOrClaims['authorization_details'] ?? null);
    }

    /**
     * @param mixed $value a list, or its JSON string
     * @return list<array<string, mixed>>
     */
    public static function entries(mixed $value): array
    {
        if (is_string($value)) {
            $value = json_decode($value, true);
        }
        if (!is_array($value) || !array_is_list($value)) {
            return [];
        }
        $entries = [];
        foreach ($value as $entry) {
            if (is_array($entry) && ($entry === [] || !array_is_list($entry)) && is_string($entry['type'] ?? null) && $entry['type'] !== '') {
                $entries[] = $entry;
            }
        }

        return $entries;
    }
}
