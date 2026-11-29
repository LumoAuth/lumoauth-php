<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Jose\Jws;
use LumoAuth\Jose\SigningKey;
use LumoAuth\OAuth\AuthorizationDetails;
use LumoAuth\OAuth\ClientAuth;
use LumoAuth\Resource\Auth;
use LumoAuth\Verify\AccessTokenVerifier;
use Psr\Http\Message\RequestInterface;

/** RFC 9396 authorization_details in the user flows (pass 3). */
final class AuthorizationDetailsTest extends TestCase
{
    private const ISSUER = 'https://auth.acme.test/orgs/acme-corp/api/v1';
    private const PAYMENT = [
        'type' => 'payment_initiation',
        'actions' => ['initiate', 'status'],
        'locations' => ['https://payments.example.com'],
        'instructedAmount' => ['currency' => 'EUR', 'amount' => '123.50'],
        'creditorName' => 'Merchant A',
    ];

    private function auth(): Auth
    {
        return new Auth($this->client()->http(), 'client_app', null, static function (float $s): void {}, static fn (): float => 1_800_000_000.0);
    }

    /** @return array<string, string> */
    private static function form(RequestInterface $request): array
    {
        parse_str((string) $request->getBody(), $form);

        /** @var array<string, string> $form */
        return $form;
    }

    /** @return array<string, string> */
    private static function query(string $url): array
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $q);

        /** @var array<string, string> $q */
        return $q;
    }

    public function testTheAuthorizationUrlCarriesTheDetailsAsJson(): void
    {
        $url = $this->auth()->authorizationUrl('client_app', 'https://app.example.com/cb', 'openid', 's', codeChallenge: 'ch', authorizationDetails: [self::PAYMENT]);
        $q = self::query($url);
        self::assertSame([self::PAYMENT], json_decode($q['authorization_details'], true));
        self::assertStringNotContainsString('\\/', $q['authorization_details'], 'slashes are not escaped');
        self::assertSame('openid', $q['scope']);

        // Through $extra: a list is serialized, a JSON string is kept as given.
        self::assertSame([self::PAYMENT], json_decode(self::query($this->auth()->authorizationUrl('c', 'https://x/cb', extra: ['authorization_details' => [self::PAYMENT]]))['authorization_details'], true));
        self::assertSame('[{"type":"x"}]', self::query($this->auth()->authorizationUrl('c', 'https://x/cb', extra: ['authorization_details' => '[{"type":"x"}]']))['authorization_details']);
        // None: no parameter.
        self::assertArrayNotHasKey('authorization_details', self::query($this->auth()->authorizationUrl('c', 'https://x/cb', authorizationDetails: [])));

        // The consent URL of a delegation passes them on.
        $consent = $this->client()->delegation->consentUrl('client_app', 'https://app.example.com/cb', ['openid'], 's', 'ch', [['type' => 'documents', 'actions' => ['read']]]);
        self::assertSame([['type' => 'documents', 'actions' => ['read']]], json_decode(self::query($consent)['authorization_details'], true));
    }

    public function testOnlyAListOfObjectsWithATypeIsSent(): void
    {
        $cases = [
            'one object, not a list' => self::PAYMENT,
            'no type' => [['actions' => ['read']]],
            'empty type' => [['type' => ' ']],
            'type not a string' => [['type' => 7]],
            'entry is a list' => [['payment_initiation']],
            'entry is a string' => ['payment_initiation'],
            'twice' => null,
        ];
        foreach ($cases as $name => $details) {
            try {
                if ($details === null) {
                    $this->auth()->authorizationUrl('c', 'https://x/cb', extra: ['authorization_details' => '[]'], authorizationDetails: [['type' => 'x']]);
                } else {
                    $this->auth()->authorizationUrl('c', 'https://x/cb', authorizationDetails: $details);
                }
                self::fail("$name must be refused");
            } catch (LumoAuthValidationError) {
            }
        }
        // Unknown types and members are LumoAuth's to judge: they pass.
        $odd = [['type' => 'com.example.custom', 'anything' => ['nested' => true]]];
        self::assertSame($odd, json_decode(self::query($this->auth()->authorizationUrl('c', 'https://x/cb', authorizationDetails: $odd))['authorization_details'], true));
    }

    public function testPushedRequestAndDeviceAuthorizationSendTheDetails(): void
    {
        $this->fake->queue(201, ['request_uri' => 'urn:x', 'expires_in' => 60])->queue(201, ['request_uri' => 'urn:y', 'expires_in' => 60]);
        $auth = $this->auth();
        $auth->pushAuthorizationRequest(['redirect_uri' => 'https://app.example.com/cb', 'scope' => 'openid'], ClientAuth::none('client_app'), authorizationDetails: [self::PAYMENT]);
        self::assertSame([self::PAYMENT], json_decode(self::form($this->fake->last())['authorization_details'], true));
        $auth->pushAuthorizationRequest(['redirect_uri' => 'https://app.example.com/cb', 'authorization_details' => [self::PAYMENT]], ClientAuth::none('client_app'));
        self::assertSame([self::PAYMENT], json_decode(self::form($this->fake->last())['authorization_details'], true));
        try {
            $auth->pushAuthorizationRequest(['redirect_uri' => 'https://x/cb', 'scope' => ['openid']], ClientAuth::none('client_app'));
            self::fail('an array parameter must be refused');
        } catch (LumoAuthValidationError) {
        }
        try {
            $auth->pushAuthorizationRequest(['authorization_details' => [['type' => 'a']]], ClientAuth::none('client_app'), authorizationDetails: [['type' => 'b']]);
            self::fail('twice must be refused');
        } catch (LumoAuthValidationError) {
        }

        $this->fake->queue(200, ['device_code' => 'd', 'user_code' => 'U', 'verification_uri' => 'https://x', 'expires_in' => 600, 'interval' => 5]);
        $auth->deviceAuthorization('openid', clientAuth: ClientAuth::none('client_cli'), authorizationDetails: [['type' => 'account_information', 'actions' => ['read']]]);
        $form = self::form($this->fake->last());
        self::assertSame([['type' => 'account_information', 'actions' => ['read']]], json_decode($form['authorization_details'], true));
        self::assertSame('openid', $form['scope']);
        self::assertCount(3, $this->fake->requests, 'refused calls send nothing');
    }

    public function testTheRequestObjectCarriesAJsonArrayClaim(): void
    {
        $key = SigningKey::generate('ES256', 'k');
        $claims = Jws::split($this->auth()->createRequestObject(['redirect_uri' => 'https://app.example.com/cb', 'scope' => 'openid'], $key, authorizationDetails: [self::PAYMENT]))['payload'];
        self::assertSame([self::PAYMENT], $claims['authorization_details'], 'an array claim, not a string');
        $fromParams = Jws::split($this->auth()->createRequestObject(['authorization_details' => json_encode([self::PAYMENT])], $key))['payload'];
        self::assertSame([self::PAYMENT], $fromParams['authorization_details'], 'a JSON string parameter becomes the array claim');
        self::assertArrayNotHasKey('authorization_details', Jws::split($this->auth()->createRequestObject([], $key))['payload']);
        foreach ([
            fn () => $this->auth()->createRequestObject(['authorization_details' => '{"type":"x"}'], $key),
            fn () => $this->auth()->createRequestObject(['authorization_details' => 'not json'], $key),
            fn () => $this->auth()->createRequestObject(['authorization_details' => [['type' => 'a']]], $key, authorizationDetails: [['type' => 'b']]),
        ] as $i => $call) {
            try {
                $call();
                self::fail("case $i must be refused");
            } catch (LumoAuthValidationError) {
            }
        }
    }

    public function testTokenRequestsAskForASubsetNoneOrTheWholeGrant(): void
    {
        $this->fake->queue(200, ['access_token' => 'a'])->queue(200, ['access_token' => 'b'])->queue(200, ['access_token' => 'c'])->queue(200, ['access_token' => 'd']);
        $auth = $this->auth();
        $auth->refreshToken('rt', 'client_app', authorizationDetails: [['type' => 'payment_initiation', 'actions' => ['status']]]);
        self::assertSame([['type' => 'payment_initiation', 'actions' => ['status']]], json_decode(self::form($this->fake->last())['authorization_details'], true));
        $auth->refreshToken('rt', 'client_app', authorizationDetails: []);
        self::assertSame('[]', self::form($this->fake->last())['authorization_details'], '[] asks for none');
        $auth->refreshToken('rt', 'client_app');
        self::assertArrayNotHasKey('authorization_details', self::form($this->fake->last()), 'absent: the whole grant');
        $auth->exchangeCode('code', 'https://x/cb', 'client_app', codeVerifier: 'v', authorizationDetails: [['type' => 'account_information']]);
        self::assertSame([['type' => 'account_information']], json_decode(self::form($this->fake->last())['authorization_details'], true));
        $this->expectException(LumoAuthValidationError::class);
        $auth->refreshToken('rt', 'client_app', authorizationDetails: [['actions' => ['status']]]);
    }

    public function testTokenResponsesIntrospectionAndVerifiedTokensExposeTheDetails(): void
    {
        $granted = [self::PAYMENT + ['x-server-note' => 'kept']];
        $this->fake->queue(200, ['access_token' => 'at', 'token_type' => 'Bearer', 'authorization_details' => $granted]);
        $tokens = $this->auth()->exchangeCode('code', 'https://app.example.com/cb', 'client_app', codeVerifier: 'v');
        self::assertSame($granted, $tokens['authorization_details'], 'the token response keeps the list as sent');
        self::assertSame($granted, AuthorizationDetails::of($tokens), 'unknown members are kept');
        self::assertSame($granted, AuthorizationDetails::of(['authorization_details' => json_encode($granted)]), 'a JSON string is decoded');
        self::assertSame([['type' => 'a']], AuthorizationDetails::of(['authorization_details' => [['type' => 'a'], ['no' => 'type'], 'text', ['type' => '']]]), 'entries without a type are left out');
        self::assertSame([], AuthorizationDetails::of(['active' => true]));

        $this->fake->queue(200, ['active' => true, 'sub' => 'u1', 'authorization_details' => $granted]);
        $answer = $this->auth()->introspect('at', clientAuth: ClientAuth::secretBasic('client_app', 'sec'));
        self::assertSame($granted, AuthorizationDetails::of($answer));

        $key = SigningKey::generate('RS256', 'k1');
        $token = Jws::sign(['typ' => 'at+jwt'], ['iss' => self::ISSUER, 'sub' => 'u1', 'aud' => 'https://api.example.com', 'exp' => 1_800_000_300, 'authorization_details' => $granted], $key);
        $claims = (new AccessTokenVerifier(self::ISSUER, 'https://api.example.com', jwks: $key->jwks(), clock: static fn (): float => 1_800_000_000.0))->verify($token);
        self::assertSame($granted, $claims->authorizationDetails());
        $none = Jws::sign(['typ' => 'at+jwt'], ['iss' => self::ISSUER, 'sub' => 'u1', 'aud' => 'https://api.example.com', 'exp' => 1_800_000_300], $key);
        self::assertSame([], (new AccessTokenVerifier(self::ISSUER, 'https://api.example.com', jwks: $key->jwks(), clock: static fn (): float => 1_800_000_000.0))->verify($none)->authorizationDetails());
    }
}
