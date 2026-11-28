<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthApprovalDeniedError;
use LumoAuth\Error\LumoAuthApprovalTimeoutError;
use LumoAuth\Error\LumoAuthAuthenticationError;
use LumoAuth\Error\LumoAuthPermissionDeniedError;
use LumoAuth\Error\LumoAuthTokenError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Jose\Jwk;
use LumoAuth\Jose\Jws;
use LumoAuth\Jose\SigningKey;
use LumoAuth\OAuth\ClientAssertionSigner;
use LumoAuth\OAuth\ClientAuth;
use LumoAuth\OAuth\DeviceAuthorization;
use LumoAuth\Resource\Auth;
use Psr\Http\Message\RequestInterface;

final class OAuthFlowsTest extends TestCase
{
    private const ISSUER = 'https://auth.acme.test/orgs/acme-corp/api/v1';

    /** @var list<float> */
    private array $slept = [];
    private float $now = 1_800_000_000.0;

    private function auth(?string $clientId = null, ?string $clientSecret = null, ?string $customDomain = null): Auth
    {
        $lumo = $this->client(customDomain: $customDomain);

        return new Auth(
            $lumo->http(),
            $clientId,
            $clientSecret,
            function (float $s): void { $this->slept[] = $s; $this->now += $s; },
            fn (): float => $this->now,
        );
    }

    /** @return array<string, string> */
    private static function form(RequestInterface $request): array
    {
        parse_str((string) $request->getBody(), $form);

        /** @var array<string, string> $form */
        return $form;
    }

    // ── Device authorization ─────────────────────────────────────────────

    public function testDeviceAuthorizationOfAPublicClient(): void
    {
        $this->fake->queue(200, [
            'device_code' => 'dev-123', 'user_code' => 'WDJB-MJHT',
            'verification_uri' => 'https://auth.acme.test/orgs/acme-corp/api/v1/oauth/device',
            'verification_uri_complete' => 'https://auth.acme.test/orgs/acme-corp/api/v1/oauth/device?user_code=WDJB-MJHT',
            'expires_in' => 600, 'interval' => 5,
        ]);
        $device = $this->auth()->deviceAuthorization(['openid', 'offline_access'], 'https://api.example.com', ClientAuth::none('client_cli'));

        $request = $this->fake->last();
        self::assertSame('POST', $request->getMethod());
        self::assertSame(self::ISSUER . '/oauth/device_authorization', (string) $request->getUri());
        self::assertSame('application/x-www-form-urlencoded', $request->getHeaderLine('Content-Type'));
        self::assertSame(['scope' => 'openid offline_access', 'resource' => 'https://api.example.com', 'client_id' => 'client_cli'], self::form($request));
        self::assertFalse($request->hasHeader('X-API-Key'), 'the API key never goes to an OAuth endpoint');
        self::assertFalse($request->hasHeader('Authorization'));
        self::assertSame('dev-123', $device->deviceCode);
        self::assertSame('WDJB-MJHT', $device->userCode);
        self::assertSame(5, $device->interval);
        self::assertSame(600, $device->expiresIn);
        self::assertStringEndsWith('user_code=WDJB-MJHT', (string) $device->verificationUriComplete);
        self::assertSame('dev-123', $device->raw['device_code']);
    }

    public function testDeviceAuthorizationOfAConfiguredConfidentialClientUsesBasic(): void
    {
        $this->fake->queue(200, ['device_code' => 'd', 'user_code' => 'U', 'verification_uri' => 'https://x/device', 'expires_in' => 600, 'interval' => 5]);
        $this->auth('client_app', 'sec_1')->deviceAuthorization('openid');

        $request = $this->fake->last();
        self::assertSame('Basic ' . base64_encode('client_app:sec_1'), $request->getHeaderLine('Authorization'));
        self::assertSame(['scope' => 'openid'], self::form($request), 'no secret and no client_id in the body with HTTP Basic');
    }

    public function testDeviceCallsNeedAClient(): void
    {
        $this->expectException(LumoAuthValidationError::class);
        $this->auth()->deviceAuthorization('openid');
    }

    public function testPollDeviceTokenWaitsSlowsDownAndReturnsTheTokens(): void
    {
        $this->fake
            ->queue(400, ['error' => 'authorization_pending', 'error_description' => 'pending'])
            ->queue(400, ['error' => 'slow_down'])
            ->queue(400, ['error' => 'authorization_pending'])
            ->queue(200, ['access_token' => 'at', 'token_type' => 'Bearer', 'expires_in' => 3600]);
        $device = new DeviceAuthorization('dev-123', 'U', 'https://x', null, 600, 5, []);

        $tokens = $this->auth()->pollDeviceToken($device, clientAuth: ClientAuth::none('client_cli'));

        self::assertSame('at', $tokens['access_token']);
        self::assertSame([5.0, 5.0, 10.0, 10.0], $this->slept, 'interval before every request, +5 s after slow_down (RFC 8628 3.5)');
        self::assertCount(4, $this->fake->requests);
        self::assertSame(['grant_type' => Auth::DEVICE_CODE_GRANT, 'device_code' => 'dev-123', 'client_id' => 'client_cli'], self::form($this->fake->last()));
        self::assertSame(self::ISSUER . '/oauth/token', (string) $this->fake->last()->getUri());
    }

    public function testPollDeviceTokenEndsOnDenialExpiryAndDeadline(): void
    {
        $this->fake->queue(400, ['error' => 'access_denied', 'error_description' => 'The user denied the authorization request']);
        try {
            $this->auth()->pollDeviceToken('dev', clientAuth: ClientAuth::none('c'));
            self::fail('access_denied must end the wait');
        } catch (LumoAuthApprovalDeniedError $e) {
            self::assertSame('APPROVAL_DENIED', $e->errorCode);
        }

        $this->fake->queue(400, ['error' => 'expired_token']);
        try {
            $this->auth()->pollDeviceToken('dev', clientAuth: ClientAuth::none('c'));
            self::fail('expired_token must end the wait');
        } catch (LumoAuthApprovalTimeoutError $e) {
            self::assertSame('APPROVAL_TIMEOUT', $e->errorCode);
        }

        // Deadline: 12 s with a 5 s interval allows two requests, then stops without a third.
        $this->fake->requests = [];
        $this->slept = [];
        $this->fake->queue(400, ['error' => 'authorization_pending'])->queue(400, ['error' => 'authorization_pending']);
        try {
            $this->auth()->pollDeviceToken('dev', interval: 5, expiresIn: 12, clientAuth: ClientAuth::none('c'));
            self::fail('the deadline must end the wait');
        } catch (LumoAuthApprovalTimeoutError $e) {
            self::assertStringContainsString('expired', $e->getMessage());
        }
        self::assertCount(2, $this->fake->requests);
        self::assertSame([5.0, 5.0], $this->slept);
    }

    public function testPollingStopsWhenCancelledAndRethrowsOtherErrors(): void
    {
        $calls = 0;
        try {
            $this->auth()->pollDeviceToken('dev', clientAuth: ClientAuth::none('c'), cancelled: static function () use (&$calls): bool { return ++$calls > 0; });
            self::fail('cancelled must stop');
        } catch (LumoAuthApprovalTimeoutError) {
        }
        self::assertSame([], $this->fake->requests);

        $this->fake->queue(400, ['error' => 'invalid_grant', 'error_description' => 'Invalid device code']);
        try {
            $this->auth()->pollDeviceToken('dev', clientAuth: ClientAuth::none('c'));
            self::fail('invalid_grant must be thrown');
        } catch (LumoAuthApiError $e) {
            self::assertSame('invalid_grant', $e->errorCode);
            self::assertNotInstanceOf(LumoAuthApprovalDeniedError::class, $e);
        }
    }

    public function testInvalidClientOn400And401IsTheAuthenticationError(): void
    {
        foreach ([400, 401] as $status) {
            $this->fake->queue($status, ['error' => 'invalid_client', 'error_description' => 'Client authentication failed'], $status === 401 ? ['WWW-Authenticate' => 'Basic realm="OAuth"'] : []);
            try {
                $this->auth('client_app', 'wrong')->deviceAuthorization('openid');
                self::fail('invalid_client must be thrown');
            } catch (LumoAuthAuthenticationError $e) {
                self::assertSame('invalid_client', $e->errorCode);
                self::assertSame($status, $e->statusCode);
            }
        }
        // unauthorized_client and access_denied are the permission error on 400 and on 403.
        foreach (['unauthorized_client', 'access_denied'] as $code) {
            foreach ([400, 403] as $status) {
                $this->fake->queue($status, ['error' => $code]);
                try {
                    $this->auth('client_app')->deviceAuthorization('openid');
                    self::fail("$code must be thrown");
                } catch (LumoAuthPermissionDeniedError $e) {
                    self::assertSame($code, $e->errorCode);
                    self::assertSame($status, $e->statusCode);
                }
            }
        }
    }

    // ── PAR ──────────────────────────────────────────────────────────────

    public function testPushedAuthorizationRequestAndItsUrl(): void
    {
        $this->fake->queue(201, ['request_uri' => 'urn:ietf:params:oauth:request_uri:abc', 'expires_in' => 60]);
        $auth = $this->auth();
        $pushed = $auth->pushAuthorizationRequest([
            'redirect_uri' => 'https://app.example.com/cb', 'scope' => 'openid profile', 'state' => 's1',
            'code_challenge' => 'ch', 'code_challenge_method' => 'S256',
        ], ClientAuth::secretBasic('client_app', 'sec'));

        $request = $this->fake->last();
        self::assertSame(self::ISSUER . '/oauth/par', (string) $request->getUri());
        self::assertSame('Basic ' . base64_encode('client_app:sec'), $request->getHeaderLine('Authorization'));
        self::assertSame([
            'redirect_uri' => 'https://app.example.com/cb', 'scope' => 'openid profile', 'state' => 's1',
            'code_challenge' => 'ch', 'code_challenge_method' => 'S256', 'response_type' => 'code',
        ], self::form($request));
        self::assertSame('urn:ietf:params:oauth:request_uri:abc', $pushed->requestUri);
        self::assertSame(60, $pushed->expiresIn);
        self::assertSame(
            self::ISSUER . '/oauth/authorize?client_id=client_app&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aabc',
            $auth->authorizationUrlForPushedRequest('client_app', $pushed),
        );
        self::assertSame(
            'https://auth.acme.com/api/v1/oauth/authorize?client_id=c&request_uri=urn%3Ax',
            $this->auth(customDomain: 'auth.acme.com')->authorizationUrlForPushedRequest('c', 'urn:x'),
        );
    }

    public function testPushedRequestRefusesRequestUriAndCarriesADpopProof(): void
    {
        try {
            $this->auth()->pushAuthorizationRequest(['request_uri' => 'urn:x'], ClientAuth::none('c'));
            self::fail('request_uri must be refused');
        } catch (LumoAuthValidationError) {
        }
        self::assertSame([], $this->fake->requests);

        $dpop = DpopProofSigner::generate();
        $this->fake->queue(201, ['request_uri' => 'urn:y', 'expires_in' => 60]);
        $this->auth()->pushAuthorizationRequest(['request' => 'eyJ.signed.jwt'], ClientAuth::none('c'), $dpop);
        $proof = Jws::split($this->fake->last()->getHeaderLine('DPoP'));
        self::assertSame('dpop+jwt', $proof['header']['typ']);
        self::assertSame('POST', $proof['payload']['htm']);
        self::assertSame(self::ISSUER . '/oauth/par', $proof['payload']['htu']);
        self::assertArrayNotHasKey('ath', $proof['payload']);
        self::assertSame(['request' => 'eyJ.signed.jwt', 'client_id' => 'c'], self::form($this->fake->last()), 'no response_type next to a request object');
    }

    // ── CIBA ─────────────────────────────────────────────────────────────

    public function testBackchannelAuthorizeAndPoll(): void
    {
        $this->fake->queue(200, ['auth_req_id' => 'req-1', 'expires_in' => 120, 'interval' => 2]);
        $auth = $this->auth('client_desk', 'sec');
        $started = $auth->backchannelAuthorize(['openid', 'profile'], loginHint: 'maya@example.com', bindingMessage: 'Call 4821', requestedExpiry: 120);

        $request = $this->fake->last();
        self::assertSame(self::ISSUER . '/oauth/bc-authorize', (string) $request->getUri());
        self::assertSame('Basic ' . base64_encode('client_desk:sec'), $request->getHeaderLine('Authorization'));
        self::assertSame(['scope' => 'openid profile', 'login_hint' => 'maya@example.com', 'binding_message' => 'Call 4821', 'requested_expiry' => '120'], self::form($request));
        self::assertSame('req-1', $started->authReqId);
        self::assertSame(2, $started->interval);

        $this->fake->queue(400, ['error' => 'authorization_pending'])->queue(400, ['error' => 'slow_down'])->queue(200, ['access_token' => 'at', 'id_token' => 'idt']);
        $tokens = $auth->pollBackchannelToken($started);
        self::assertSame('at', $tokens['access_token']);
        self::assertSame([2.0, 2.0, 7.0], $this->slept);
        self::assertSame(['grant_type' => Auth::CIBA_GRANT, 'auth_req_id' => 'req-1'], self::form($this->fake->last()));

        $this->fake->queue(400, ['error' => 'access_denied']);
        $this->expectException(LumoAuthApprovalDeniedError::class);
        $auth->pollBackchannelToken('req-2');
    }

    public function testBackchannelAuthorizeNeedsExactlyOneHintAndAScope(): void
    {
        $auth = $this->auth('client_desk', 'sec');
        foreach ([
            fn () => $auth->backchannelAuthorize('openid'),
            fn () => $auth->backchannelAuthorize('openid', loginHint: 'a', idTokenHint: 'b'),
            fn () => $auth->backchannelAuthorize('', loginHint: 'a'),
            fn () => $auth->backchannelAuthorize('openid', loginHint: 'a', requestedExpiry: 0),
        ] as $i => $call) {
            try {
                $call();
                self::fail("case $i must be refused");
            } catch (LumoAuthValidationError) {
            }
        }
        self::assertSame([], $this->fake->requests);
    }

    // ── Introspection ────────────────────────────────────────────────────

    public function testIntrospectionWithAPrivateKeyJwt(): void
    {
        $signer = ClientAssertionSigner::generate('PS256', 'app-key');
        $this->fake->queue(200, ['active' => false]);
        $answer = $this->auth()->introspect('tok', 'access_token', ClientAuth::privateKeyJwt('client_api', $signer));

        self::assertSame(['active' => false], $answer, 'an inactive token is a result');
        $form = self::form($this->fake->last());
        self::assertSame(self::ISSUER . '/oauth/introspect', (string) $this->fake->last()->getUri());
        self::assertSame('tok', $form['token']);
        self::assertSame('access_token', $form['token_type_hint']);
        self::assertSame('client_api', $form['client_id']);
        self::assertSame(ClientAssertionSigner::CLIENT_ASSERTION_TYPE, $form['client_assertion_type']);
        $assertion = Jws::split($form['client_assertion']);
        self::assertSame(['alg' => 'PS256', 'typ' => 'client-authentication+jwt', 'kid' => 'app-key'], $assertion['header']);
        self::assertSame('client_api', $assertion['payload']['iss']);
        self::assertSame('client_api', $assertion['payload']['sub']);
        self::assertSame(self::ISSUER, $assertion['payload']['aud'], 'aud is the issuer alone, never the endpoint URL');
        self::assertLessThanOrEqual(600, $assertion['payload']['exp'] - $assertion['payload']['iat']);
        self::assertTrue(Jwk::verify($signer->publicJwk(), 'PS256', $assertion['signingInput'], $assertion['signature']));
    }

    public function testIntrospectionRefusesAPublicClient(): void
    {
        $this->expectException(LumoAuthValidationError::class);
        $this->auth('client_spa')->introspect('tok');
    }

    // ── Dynamic client registration ──────────────────────────────────────

    public function testRegisterClientWithAndWithoutAnInitialAccessToken(): void
    {
        $this->fake->queue(201, ['client_id' => 'lumo_1', 'registration_access_token' => 'rat', 'registration_client_uri' => 'https://x/connect/register/lumo_1']);
        $answer = $this->auth()->registerClient(['client_name' => 'MCP desk', 'redirect_uris' => ['http://127.0.0.1:4431/cb']], 'iat_123');

        $request = $this->fake->last();
        self::assertSame(self::ISSUER . '/connect/register', (string) $request->getUri());
        self::assertSame('Bearer iat_123', $request->getHeaderLine('Authorization'));
        self::assertFalse($request->hasHeader('X-API-Key'));
        self::assertSame(['client_name' => 'MCP desk', 'redirect_uris' => ['http://127.0.0.1:4431/cb']], $this->fake->lastJson());
        self::assertSame('lumo_1', $answer['client_id']);

        // Without an initial access token the client's API key goes (admin:clients:register).
        $this->fake->queue(201, ['client_id' => 'lumo_2']);
        $this->auth()->registerClient(['client_name' => 'x']);
        self::assertSame('lk_test', $this->fake->last()->getHeaderLine('X-API-Key'));
        self::assertFalse($this->fake->last()->hasHeader('Authorization'));

        $this->fake->queue(200, ['client_id' => 'lumo_1', 'client_name' => 'MCP desk']);
        $config = $this->auth()->getClientConfiguration('lumo_1', 'rat');
        self::assertSame('GET', $this->fake->last()->getMethod());
        self::assertSame(self::ISSUER . '/connect/register/lumo_1', (string) $this->fake->last()->getUri());
        self::assertSame('Bearer rat', $this->fake->last()->getHeaderLine('Authorization'));
        self::assertFalse($this->fake->last()->hasHeader('X-API-Key'));
        self::assertSame('MCP desk', $config['client_name']);
    }

    // ── JAR and JARM ─────────────────────────────────────────────────────

    public function testCreateRequestObject(): void
    {
        $key = SigningKey::generate('PS256', 'app-2026');
        $jwt = $this->auth('client_app')->createRequestObject(['redirect_uri' => 'https://app.example.com/cb', 'scope' => 'openid', 'state' => 's', 'response_mode' => 'jwt'], $key);
        $parts = Jws::split($jwt);

        self::assertSame(['alg' => 'PS256', 'typ' => 'oauth-authz-req+jwt', 'kid' => 'app-2026'], $parts['header']);
        $claims = $parts['payload'];
        self::assertSame('code', $claims['response_type']);
        self::assertSame('client_app', $claims['client_id']);
        self::assertSame('client_app', $claims['iss']);
        self::assertSame(self::ISSUER, $claims['aud']);
        self::assertSame('jwt', $claims['response_mode']);
        self::assertSame((int) $this->now, $claims['iat']);
        self::assertSame($claims['iat'], $claims['nbf']);
        self::assertSame($claims['iat'] + 300, $claims['exp']);
        self::assertGreaterThanOrEqual(32, strlen($claims['jti']));
        self::assertTrue(Jwk::verify($key->publicJwk(), 'PS256', $parts['signingInput'], $parts['signature']));

        foreach ([
            fn () => $this->auth('c')->createRequestObject([], SigningKey::generate('EdDSA')),
            fn () => $this->auth('c')->createRequestObject(['aud' => 'x'], $key),
            fn () => $this->auth('c')->createRequestObject([], $key, lifetime: 601),
            fn () => $this->auth()->createRequestObject([], $key),
        ] as $i => $call) {
            try {
                $call();
                self::fail("case $i must be refused");
            } catch (LumoAuthValidationError) {
            }
        }
    }

    public function testVerifyAuthorizationResponse(): void
    {
        $issuerKey = SigningKey::generate('RS256', 'acme-corp-rs256-1');
        $jarm = fn (array $claims, ?SigningKey $key = null, array $header = []): string => Jws::sign($header, $claims + [
            'iss' => self::ISSUER, 'aud' => 'client_app', 'iat' => (int) $this->now, 'exp' => (int) $this->now + 600,
        ], $key ?? $issuerKey);
        $this->fake
            ->queue(200, ['issuer' => self::ISSUER, 'jwks_uri' => self::ISSUER . '/.well-known/jwks.json'])
            ->queue(200, ['keys' => [$issuerKey->publicJwk()]]);
        $auth = $this->auth('client_app');

        $params = $auth->verifyAuthorizationResponse($jarm(['code' => 'c-1', 'state' => 's-1']), expectedState: 's-1');
        self::assertSame(['code' => 'c-1', 'state' => 's-1', 'iss' => self::ISSUER], $params);
        self::assertSame(self::ISSUER . '/.well-known/openid-configuration', (string) $this->fake->requests[0]->getUri());
        self::assertSame(self::ISSUER . '/.well-known/jwks.json', (string) $this->fake->requests[1]->getUri());

        // An error response is returned as parameters.
        self::assertSame('access_denied', $auth->verifyAuthorizationResponse($jarm(['error' => 'access_denied', 'state' => 's-1']))['error']);

        $other = SigningKey::generate('RS256', 'acme-corp-rs256-1');
        $cases = [
            'another client' => $jarm(['code' => 'c', 'aud' => 'client_other']),
            'another issuer' => $jarm(['code' => 'c', 'iss' => 'https://evil.example/orgs/acme-corp/api/v1']),
            'expired' => $jarm(['code' => 'c', 'exp' => (int) $this->now - 61]),
            'forged signature' => $jarm(['code' => 'c'], $other),
            'state mismatch' => $jarm(['code' => 'c', 'state' => 'other']),
            'alg none' => \LumoAuth\Jose\Base64Url::encode('{"alg":"none"}') . '.' . explode('.', $jarm(['code' => 'c', 'state' => 's-1']))[1] . '.AAAA',
            'HS256' => \LumoAuth\Jose\Base64Url::encode('{"alg":"HS256","kid":"acme-corp-rs256-1"}') . '.' . explode('.', $jarm(['code' => 'c', 'state' => 's-1']))[1] . '.AAAA',
            'EdDSA' => $jarm(['code' => 'c'], SigningKey::generate('EdDSA', 'acme-corp-rs256-1')),
            'not a JWT' => 'code=c&state=s',
        ];
        foreach ($cases as $name => $jwt) {
            try {
                $auth->verifyAuthorizationResponse($jwt, expectedState: 's-1');
                self::fail("$name must be refused");
            } catch (LumoAuthTokenError $e) {
                self::assertContains($e->errorCode, ['RESPONSE_INVALID', 'TOKEN_UNKNOWN_KEY'], $name);
            }
        }
    }

    // ── Client attestation ───────────────────────────────────────────────

    public function testClientAttestationHeadersAndTheirUse(): void
    {
        $instance = SigningKey::generate('ES256');
        $attester = SigningKey::generate('ES256', 'attester-1');
        $attestation = Jws::sign(['typ' => 'oauth-client-attestation+jwt'], [
            'iss' => 'https://attester.example', 'sub' => 'client_mobile', 'exp' => (int) $this->now + 3600,
            'cnf' => ['jwk' => $instance->jwkMembers()],
        ], $attester);

        $headers = $this->auth()->clientAttestationHeaders($attestation, $instance, challenge: 'ch-1');
        self::assertSame($attestation, $headers['OAuth-Client-Attestation']);
        $pop = Jws::split($headers['OAuth-Client-Attestation-PoP']);
        self::assertSame(['alg' => 'ES256', 'typ' => 'oauth-client-attestation-pop+jwt'], $pop['header']);
        self::assertSame('client_mobile', $pop['payload']['iss'], 'client ID from the attestation sub');
        self::assertSame(self::ISSUER, $pop['payload']['aud']);
        self::assertSame('ch-1', $pop['payload']['challenge']);
        self::assertSame((int) $this->now, $pop['payload']['iat']);
        self::assertSame((int) $this->now + 60, $pop['payload']['exp'], 'LumoAuth requires exp on the proof');
        self::assertNotEmpty($pop['payload']['jti']);
        self::assertTrue(Jwk::verify($instance->jwkMembers(), 'ES256', $pop['signingInput'], $pop['signature']));

        // As client authentication: both headers, client_id in the body, a new proof per request.
        $this->fake->queue(200, ['active' => true, 'sub' => 'u'])->queue(200, ['active' => true]);
        $auth = $this->auth();
        $clientAuth = ClientAuth::attestation('client_mobile', $attestation, $instance);
        $auth->introspect('tok', clientAuth: $clientAuth);
        $auth->introspect('tok', clientAuth: $clientAuth);
        [$first, $second] = $this->fake->requests;
        self::assertSame($attestation, $first->getHeaderLine('OAuth-Client-Attestation'));
        self::assertSame('client_mobile', self::form($first)['client_id']);
        self::assertNotSame($first->getHeaderLine('OAuth-Client-Attestation-PoP'), $second->getHeaderLine('OAuth-Client-Attestation-PoP'));
    }

    // ── Client credentials with a key, DPoP nonce retry ──────────────────

    public function testClientCredentialsWithAKeyAndADpopNonceRetry(): void
    {
        $dpop = DpopProofSigner::generate();
        $signer = ClientAssertionSigner::generate('ES256', 'agent-key');
        $this->fake
            ->queue(400, ['error' => 'use_dpop_nonce', 'error_description' => 'nonce required'], ['DPoP-Nonce' => 'n-1'])
            ->queue(200, ['access_token' => 'at', 'token_type' => 'DPoP', 'expires_in' => 300]);
        $tokens = $this->auth()->clientCredentials('agt_1', scopes: ['orders:read'], clientAuth: ClientAuth::privateKeyJwt('agt_1', $signer), dpop: $dpop);

        self::assertSame('DPoP', $tokens['token_type']);
        self::assertCount(2, $this->fake->requests, 'one retry with the nonce');
        [$first, $second] = $this->fake->requests;
        self::assertArrayNotHasKey('nonce', Jws::split($first->getHeaderLine('DPoP'))['payload']);
        self::assertSame('n-1', Jws::split($second->getHeaderLine('DPoP'))['payload']['nonce']);
        $form = self::form($second);
        self::assertSame('client_credentials', $form['grant_type']);
        self::assertSame('orders:read', $form['scope']);
        self::assertSame('agt_1', $form['client_id']);
        self::assertArrayNotHasKey('client_secret', $form);
        self::assertNotSame(self::form($first)['client_assertion'], $form['client_assertion'], 'a new assertion per request');

        // A second nonce request is not retried again.
        $this->fake->queue(400, ['error' => 'use_dpop_nonce'], ['DPoP-Nonce' => 'n-2'])->queue(400, ['error' => 'use_dpop_nonce'], ['DPoP-Nonce' => 'n-3']);
        try {
            $this->auth()->clientCredentials('agt_1', 'secret', dpop: $dpop);
            self::fail('the second use_dpop_nonce is thrown');
        } catch (LumoAuthApiError $e) {
            self::assertSame('use_dpop_nonce', $e->errorCode);
        }
        self::assertCount(4, $this->fake->requests);
        self::assertSame('n-3', $dpop->nonceFor(self::ISSUER));
    }

    public function testCodeExchangeAndRefreshWithAKey(): void
    {
        $signer = ClientAssertionSigner::generate('PS256', 'app-key');
        $dpop = DpopProofSigner::generate();
        $this->fake->queue(200, ['access_token' => 'at', 'refresh_token' => 'rt'])->queue(200, ['access_token' => 'at2']);
        $auth = $this->auth();
        $auth->exchangeCode('code-1', 'https://app.example.com/cb', 'client_app', codeVerifier: 'ver', clientAuth: ClientAuth::privateKeyJwt('client_app', $signer), dpop: $dpop);
        $form = self::form($this->fake->last());
        self::assertSame(['grant_type', 'code', 'redirect_uri', 'client_id', 'client_assertion_type', 'client_assertion', 'code_verifier'], array_keys($form));
        self::assertSame('ver', $form['code_verifier']);
        self::assertTrue($this->fake->last()->hasHeader('DPoP'));

        $auth->refreshToken('rt', 'client_app', scopes: ['openid'], clientAuth: ClientAuth::secretBasic('client_app', 'sec'));
        self::assertSame(['grant_type' => 'refresh_token', 'refresh_token' => 'rt', 'scope' => 'openid'], self::form($this->fake->last()));
        self::assertSame('Basic ' . base64_encode('client_app:sec'), $this->fake->last()->getHeaderLine('Authorization'));

        $this->expectException(LumoAuthValidationError::class);
        $auth->exchangeCode('c', 'https://x/cb', 'client_app', 'secret', clientAuth: ClientAuth::none('client_app'));
    }

    public function testClientCredentialsNeedsExactlyOneMethod(): void
    {
        foreach ([
            fn () => $this->auth()->clientCredentials('agt_1'),
            fn () => $this->auth()->clientCredentials('agt_1', 'sec', clientAuth: ClientAuth::secretBasic('agt_1', 'sec')),
            fn () => $this->auth()->clientCredentials('agt_1', clientAuth: ClientAuth::secretBasic('agt_2', 'sec')),
        ] as $i => $call) {
            try {
                $call();
                self::fail("case $i must be refused");
            } catch (LumoAuthValidationError) {
            }
        }
        self::assertSame([], $this->fake->requests);
    }
}
