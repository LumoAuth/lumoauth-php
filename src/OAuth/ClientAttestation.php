<?php

declare(strict_types=1);

namespace LumoAuth\OAuth;

use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Jose\Base64Url;
use LumoAuth\Jose\Jws;
use LumoAuth\Jose\SigningKey;

/**
 * OAuth attestation-based client authentication (draft-ietf-oauth-attestation-based-client-auth,
 * `attest_jwt_client_auth`): the two headers that a client instance sends.
 *
 * - `OAuth-Client-Attestation`: the attestation JWT as the client's attester issued it
 *   (typ `oauth-client-attestation+jwt`, `sub` = client ID, `cnf.jwk` = the instance key).
 * - `OAuth-Client-Attestation-PoP`: a new JWT per request, signed with the instance key:
 *   header `typ: oauth-client-attestation-pop+jwt`, claims `iss` = client ID,
 *   `aud` = the issuer identifier, `jti`, `iat`, `exp` (LumoAuth requires it, at most
 *   10 minutes) and `challenge` when the server gave one.
 */
final class ClientAttestation
{
    public const ATTESTATION_HEADER = 'OAuth-Client-Attestation';
    public const POP_HEADER = 'OAuth-Client-Attestation-PoP';
    public const POP_TYP = 'oauth-client-attestation-pop+jwt';

    /**
     * @param string|null $clientId defaults to the `sub` of the attestation
     * @return array{OAuth-Client-Attestation: string, OAuth-Client-Attestation-PoP: string}
     */
    public static function headers(#[\SensitiveParameter] string $attestation, SigningKey $instanceKey, ?string $clientId, string $audience, ?string $challenge = null, int $lifetime = 60, ?int $now = null): array
    {
        $clientId ??= self::subjectOf($attestation);
        if ($clientId === null || $clientId === '' || $audience === '') {
            throw new LumoAuthValidationError('An attestation proof needs the client ID and the audience (the issuer).');
        }
        if ($lifetime < 1 || $lifetime > ClientAssertionSigner::MAX_LIFETIME) {
            throw new LumoAuthValidationError('The lifetime of an attestation proof is 1 to 600 seconds.');
        }
        $now ??= time();
        $claims = [
            'iss' => $clientId,
            'aud' => $audience,
            'jti' => Base64Url::encode(random_bytes(24)),
            'iat' => $now,
            'exp' => $now + $lifetime,
        ];
        if ($challenge !== null && $challenge !== '') {
            $claims['challenge'] = $challenge;
        }

        return [
            self::ATTESTATION_HEADER => $attestation,
            self::POP_HEADER => Jws::sign(['typ' => self::POP_TYP], $claims, $instanceKey->withKid(null)),
        ];
    }

    /** The `sub` of an attestation JWT, read without checking it (the client's own attestation). */
    public static function subjectOf(#[\SensitiveParameter] string $attestation): ?string
    {
        try {
            $sub = Jws::split($attestation)['payload']['sub'] ?? null;
        } catch (LumoAuthValidationError) {
            return null;
        }

        return is_string($sub) && $sub !== '' ? $sub : null;
    }
}
