<?php

declare(strict_types=1);

namespace LumoAuth\OAuth;

use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Input;
use LumoAuth\Jose\SigningKey;
use LumoAuth\Secret;

/**
 * How an application authenticates at LumoAuth's OAuth endpoints (token, device
 * authorization, pushed authorization requests, backchannel authentication,
 * introspection). One method per request:
 *
 *     ClientAuth::none('client_…')                          // a public client: client_id only
 *     ClientAuth::secretBasic('client_…', $secret)          // HTTP Basic (client_secret_basic)
 *     ClientAuth::secretPost('client_…', $secret)           // client_id + client_secret in the body
 *     ClientAuth::privateKeyJwt('client_…', $signer)        // a signed assertion per request (RFC 7523)
 *     ClientAuth::clientAssertion('client_…', $jwt)         // an assertion that you signed yourself
 *     ClientAuth::attestation('client_…', $attestation, $instanceKey)   // attest_jwt_client_auth
 */
final class ClientAuth
{
    public const NONE = 'none';
    public const CLIENT_SECRET_BASIC = 'client_secret_basic';
    public const CLIENT_SECRET_POST = 'client_secret_post';
    public const PRIVATE_KEY_JWT = 'private_key_jwt';
    public const ATTEST_JWT_CLIENT_AUTH = 'attest_jwt_client_auth';

    private readonly ?Secret $secret;
    private readonly ?Secret $assertion;
    private readonly ?Secret $attestation;

    private function __construct(
        public readonly string $method,
        public readonly string $clientId,
        #[\SensitiveParameter]
        ?string $secret = null,
        private readonly ?ClientAssertionSigner $signer = null,
        #[\SensitiveParameter]
        ?string $assertion = null,
        #[\SensitiveParameter]
        ?string $attestation = null,
        private readonly ?SigningKey $instanceKey = null,
        private readonly ?string $challenge = null,
        private readonly ?string $audience = null,
    ) {
        if ($clientId === '') {
            throw new LumoAuthValidationError('Client authentication needs the client ID.');
        }
        $this->secret = Secret::of($secret);
        $this->assertion = Secret::of($assertion);
        $this->attestation = Secret::of($attestation);
    }

    /** A public client: only `client_id` is sent. */
    public static function none(string $clientId): self
    {
        return new self(self::NONE, $clientId);
    }

    /**
     * HTTP Basic with the client ID and secret. LumoAuth reads the two values as they
     * are (its client IDs and secrets are URL-safe), so they are not form-encoded first.
     */
    public static function secretBasic(string $clientId, #[\SensitiveParameter] string $secret): self
    {
        self::assertSecret($secret);

        return new self(self::CLIENT_SECRET_BASIC, $clientId, $secret);
    }

    /** `client_id` and `client_secret` in the form body. */
    public static function secretPost(string $clientId, #[\SensitiveParameter] string $secret): self
    {
        self::assertSecret($secret);

        return new self(self::CLIENT_SECRET_POST, $clientId, $secret);
    }

    /**
     * A new signed client assertion for every request (`private_key_jwt`). $audience is
     * the `aud` of the assertion when it is not the issuer of the client that sends the
     * request: an enrolled agent signs for the issuer that LumoAuth named at enrollment.
     */
    public static function privateKeyJwt(string $clientId, ClientAssertionSigner $signer, ?string $audience = null): self
    {
        return new self(self::PRIVATE_KEY_JWT, $clientId, signer: $signer, audience: $audience === '' ? null : $audience);
    }

    /** A client assertion that you signed yourself. LumoAuth accepts each assertion once. */
    public static function clientAssertion(string $clientId, #[\SensitiveParameter] string $assertion): self
    {
        if ($assertion === '') {
            throw new LumoAuthValidationError('The client assertion is empty.');
        }

        return new self(self::PRIVATE_KEY_JWT, $clientId, assertion: $assertion);
    }

    /**
     * Attestation-based client authentication: the attestation JWT that the client's
     * attester issued (`OAuth-Client-Attestation`), and a proof of possession signed
     * with the instance key that the attestation names in `cnf.jwk`
     * (`OAuth-Client-Attestation-PoP`, made new for every request). `client_id` goes
     * in the body too.
     */
    public static function attestation(string $clientId, #[\SensitiveParameter] string $attestation, SigningKey $instanceKey, ?string $challenge = null): self
    {
        if ($attestation === '') {
            throw new LumoAuthValidationError('The client attestation is empty.');
        }

        return new self(self::ATTEST_JWT_CLIENT_AUTH, $clientId, attestation: $attestation, instanceKey: $instanceKey, challenge: $challenge);
    }

    /**
     * Add this authentication to a form body and return the headers it needs.
     *
     * @param array<string, string> $form
     * @param string $audience the issuer identifier: the `aud` of an assertion or attestation proof
     * @return array<string, string>
     */
    public function apply(array &$form, string $audience): array
    {
        switch ($this->method) {
            case self::CLIENT_SECRET_BASIC:
                return ['Authorization' => 'Basic ' . base64_encode($this->clientId . ':' . $this->secret?->reveal())];
            case self::CLIENT_SECRET_POST:
                $form['client_id'] = $this->clientId;
                $form['client_secret'] = (string) $this->secret?->reveal();

                return [];
            case self::PRIVATE_KEY_JWT:
                $form['client_id'] = $this->clientId;
                $form['client_assertion_type'] = ClientAssertionSigner::CLIENT_ASSERTION_TYPE;
                $form['client_assertion'] = $this->assertion?->reveal() ?? ($this->signer ?? throw new \LogicException('no signer'))->create($this->clientId, $this->audience ?? $audience);

                return [];
            case self::ATTEST_JWT_CLIENT_AUTH:
                $form['client_id'] = $this->clientId;

                return ClientAttestation::headers((string) $this->attestation?->reveal(), $this->instanceKey ?? throw new \LogicException('no instance key'), $this->clientId, $audience, $this->challenge);
            default:
                $form['client_id'] = $this->clientId;

                return [];
        }
    }

    public function __debugInfo(): array
    {
        return ['method' => $this->method, 'clientId' => $this->clientId];
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \LogicException('A ClientAuth holds a credential and cannot be serialized.');
    }

    private static function assertSecret(#[\SensitiveParameter] string $secret): void
    {
        if ($secret === '') {
            throw new LumoAuthValidationError('The client secret is empty.');
        }
        Input::credential($secret, 'The client secret');
    }
}
