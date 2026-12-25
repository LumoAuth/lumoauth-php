<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthTokenError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Jose\Base64Url;
use LumoAuth\Jose\Jws;
use LumoAuth\Jose\SigningKey;
use LumoAuth\OAuth\ClientAssertionSigner;
use LumoAuth\OAuth\ClientAuth;
use LumoAuth\Resource\Auth;
use LumoAuth\Tests\Support\ContractFiles;
use LumoAuth\Verify\AccessTokenVerifier;
use LumoAuth\Verify\TransactionTokenVerifier;
use Psr\Http\Message\RequestInterface;

/**
 * sdk-contract/vectors/transaction-tokens.json and identity-assertion.json: two
 * token-endpoint helpers of the auth namespace, and the transaction token verifier.
 */
final class TokenGrantHelpersTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $txn;
    /** @var array<string, mixed> */
    private array $jag;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract is not checked out next to sdk-php.');
        }
        $this->txn = ContractFiles::load('vectors/transaction-tokens.json');
        $this->jag = ContractFiles::load('vectors/identity-assertion.json');
    }

    private function app(): Auth
    {
        return $this->client(apiKey: null, clientId: 'client_app', clientSecret: 'app-SECRET')->auth;
    }

    /** @return array<string, string> */
    private static function form(RequestInterface $request): array
    {
        parse_str((string) $request->getBody(), $form);

        /** @var array<string, string> $form */
        return $form;
    }

    private function assertAppAuthentication(): void
    {
        $request = $this->fake->last();
        self::assertSame('https://auth.acme.test/orgs/acme-corp/api/v1/oauth/token', (string) $request->getUri());
        self::assertSame('Basic ' . base64_encode('client_app:app-SECRET'), $request->getHeaderLine('Authorization'));
        self::assertFalse($request->hasHeader('X-API-Key'));
    }

    // ── Transaction tokens ───────────────────────────────────────────────

    public function testTheConstantsOfTheVectors(): void
    {
        self::assertSame($this->txn['constants']['token_type']['value'], Auth::TRANSACTION_TOKEN_TYPE);
        self::assertSame($this->txn['constants']['typ']['value'], Auth::TRANSACTION_TOKEN_TYP);
        self::assertSame($this->txn['constants']['audience_suffix']['value'], Auth::TRANSACTION_TOKEN_AUDIENCE_SUFFIX);
        self::assertSame($this->jag['constants']['token_type']['value'], Auth::IDENTITY_ASSERTION_TOKEN_TYPE);
        self::assertSame($this->jag['constants']['assertion_type']['value'], Auth::IDENTITY_ASSERTION_TYP);
        self::assertSame($this->jag['constants']['grant_type']['value'], Auth::JWT_BEARER_GRANT);
        self::assertSame($this->jag['constants']['grant_profile']['value'], Auth::IDENTITY_ASSERTION_PROFILE);
    }

    public function testRequestTransactionTokenCasesOfTheVector(): void
    {
        $cases = $this->txn['cases'];
        $case = $cases['request'];
        $this->fake->queue(200, $case['answer']);
        $token = $this->app()->requestTransactionToken($case['input']['subject_token'], purpose: $case['input']['purpose'], scopes: $case['input']['scope']);
        self::assertSame($case['form'], self::form($this->fake->last()));
        $this->assertAppAuthentication();
        self::assertSame($case['result'], ['token' => $token->token, 'expires_in' => $token->expiresIn, 'issued_token_type' => $token->issuedTokenType]);
        // The token is not in a debug form.
        self::assertStringNotContainsString($case['answer']['access_token'], print_r($token, true));

        $this->fake->queue(200, $case['answer']);
        $this->app()->requestTransactionToken($cases['request_minimal']['input']['subject_token']);
        self::assertSame($cases['request_minimal']['form'], self::form($this->fake->last()));

        foreach ([$cases['request_two_scopes']['input']['scope'], 'calendar:read  mail:send'] as $scopes) {
            $this->fake->queue(200, $case['answer']);
            $this->app()->requestTransactionToken('USER_ACCESS_TOKEN', scopes: $scopes);
            $form = self::form($this->fake->last());
            self::assertSame($cases['request_two_scopes']['azd'], json_decode($form['azd'], true));
            // The request names no resource, audience, actor, scope or lifetime.
            self::assertSame([], array_intersect(array_keys($form), ['resource', 'audience', 'actor_token', 'scope', 'requested_token_lifetime']));
        }

        // An answer that is not a transaction token is not a success.
        foreach ([$cases['wrong_issued_type']['answer'], ['issued_token_type' => Auth::TRANSACTION_TOKEN_TYPE], ['access_token' => '', 'issued_token_type' => Auth::TRANSACTION_TOKEN_TYPE]] as $answer) {
            $this->fake->queue(200, $answer);
            try {
                $this->app()->requestTransactionToken('USER_ACCESS_TOKEN');
                self::fail('An answer of another type must be refused.');
            } catch (LumoAuthValidationError $e) {
                self::assertStringNotContainsString('SOME.ACCESS.TOKEN', $e->getMessage());
            }
        }
    }

    public function testRequestTransactionTokenChecksItsInputBeforeAnyRequest(): void
    {
        $auth = $this->app();
        foreach ([
            'an empty token' => static fn () => $auth->requestTransactionToken(''),
            'a refresh token' => static fn () => $auth->requestTransactionToken('t', subjectTokenType: Auth::REFRESH_TOKEN_TYPE),
            'an empty purpose' => static fn () => $auth->requestTransactionToken('t', purpose: ''),
            'a purpose with a space' => static fn () => $auth->requestTransactionToken('t', purpose: 'schedule meeting'),
            'a purpose of 65 characters' => static fn () => $auth->requestTransactionToken('t', purpose: str_repeat('p', 65)),
            'a purpose that is not ASCII' => static fn () => $auth->requestTransactionToken('t', purpose: 'réunion'),
        ] as $what => $call) {
            try {
                $call();
                self::fail($what . ' must be refused');
            } catch (LumoAuthValidationError) {
            }
        }
        // Without a credential: a configuration error, also before any request.
        foreach ([$this->client(apiKey: null)->auth, $this->client(apiKey: 'lk_test', clientId: 'public_app')->auth] as $noCredential) {
            try {
                $noCredential->requestTransactionToken('t');
                self::fail('A client without a credential must be refused.');
            } catch (LumoAuthConfigError) {
            }
        }
        try {
            $auth->requestTransactionToken('t', clientAuth: ClientAuth::none('public_app'));
            self::fail('A public client must be refused.');
        } catch (LumoAuthConfigError) {
        }
        self::assertSame([], $this->fake->requests);

        // The subject may be an ID token or a JWT, and the client may sign an assertion.
        $this->fake->queue(200, $this->txn['cases']['request']['answer']);
        $this->client(apiKey: null)->auth->requestTransactionToken('ID.TOKEN', subjectTokenType: Auth::ID_TOKEN_TYPE, clientAuth: ClientAuth::privateKeyJwt('client_app', ClientAssertionSigner::generate()));
        $form = self::form($this->fake->last());
        self::assertSame(Auth::ID_TOKEN_TYPE, $form['subject_token_type']);
        self::assertSame('client_app', $form['client_id']);
        self::assertArrayHasKey('client_assertion', $form);
    }

    /**
     * @param array<string, mixed> $header
     * @param array<string, mixed> $claims
     */
    private static function sign(array $header, array $claims, SigningKey $key): string
    {
        $input = Base64Url::encode((string) json_encode($header, JSON_UNESCAPED_SLASHES)) . '.' . Base64Url::encode((string) json_encode($claims, JSON_UNESCAPED_SLASHES));

        return $input . '.' . Base64Url::encode($key->sign($input));
    }

    public function testVerifyCasesOfTheVector(): void
    {
        $case = $this->txn['verify_cases'];
        $now = 1_800_000_000;
        $key = SigningKey::generate('ES256', $case['good_header']['kid']);
        $fetches = 0;
        $verifier = new TransactionTokenVerifier(
            $case['issuer'],
            fetch: static function () use (&$fetches): never {
                $fetches++;
                throw new \RuntimeException('no fetch expected');
            },
            jwks: $key->jwks(),
            clock: static fn (): float => (float) $now,
        );
        self::assertSame($case['audience'], $verifier->audience);
        $time = static fn (mixed $value): mixed => match (true) {
            $value === '<now>' => $now,
            is_string($value) && preg_match('/^<now ([+-]) (\d+)>$/', $value, $m) === 1 => $m[1] === '+' ? $now + (int) $m[2] : $now - (int) $m[2],
            default => $value,
        };
        $claims = array_map($time, $case['good_claims']);

        $good = $verifier->verify(self::sign($case['good_header'], $claims, $key));
        self::assertSame($claims['txn'], $good->txn);
        self::assertSame($claims['sub'], $good->sub);
        self::assertSame($claims['purp'], $good->purpose);
        self::assertSame($claims['azd'], $good->azd);
        self::assertSame(['calendar:read'], $good->scopes());
        self::assertTrue($good->hasScope('calendar:read'));
        self::assertSame($claims['req_ctx'], $good->requestContext);
        self::assertSame('gateway-client', $good->requestingWorkload());
        self::assertSame($now, $good->issuedAt);
        self::assertSame($now + 300, $good->expiresAt);

        foreach ($case['refused'] as $refused) {
            $header = $case['good_header'];
            $body = $claims;
            $signer = $key;
            foreach ($refused['change'] as $path => $value) {
                if ($path === 'signature') {
                    // A key with the same kid that the organization does not publish.
                    $signer = SigningKey::generate('ES256', $case['good_header']['kid']);
                } elseif (str_starts_with($path, 'header.')) {
                    $header[substr($path, 7)] = $value;
                } else {
                    $body[substr($path, 7)] = $time($value);
                }
            }
            try {
                $verifier->verify(self::sign($header, $body, $signer));
                self::fail($refused['why'] . ' must be refused');
            } catch (LumoAuthTokenError) {
            }
        }
        foreach ([
            'two parts' => 'a.b',
            'no signature' => substr(self::sign($case['good_header'], $claims, $key), 0, -86),
            'iat in the future' => self::sign($case['good_header'], ['iat' => $now + 120] + $claims, $key),
            'nbf in the future' => self::sign($case['good_header'], ['nbf' => $now + 120] + $claims, $key),
            'no exp' => self::sign($case['good_header'], array_diff_key($claims, ['exp' => 1]), $key),
            'a typ in another letter case' => self::sign(['typ' => 'TXN_TOKEN+JWT'] + $case['good_header'], $claims, $key),
            'an issuer with a trailing slash' => self::sign($case['good_header'], ['iss' => $case['issuer'] . '/'] + $claims, $key),
        ] as $what => $token) {
            try {
                $verifier->verify($token);
                self::fail($what . ' must be refused');
            } catch (LumoAuthTokenError) {
            }
        }
        // At most 60 seconds of leeway, whatever the option says.
        $lenient = new TransactionTokenVerifier($case['issuer'], jwks: $key->jwks(), clockSkew: 3600, clock: static fn (): float => (float) $now);
        self::assertSame(60, $lenient->clockSkew);
        $lenient->verify(self::sign($case['good_header'], ['exp' => $now - 30] + $claims, $key));
        $this->expectException(LumoAuthTokenError::class);
        $lenient->verify(self::sign($case['good_header'], ['exp' => $now - 61] + $claims, $key));
    }

    public function testATransactionTokenIsNotAnAccessToken(): void
    {
        $case = $this->txn['verify_cases'];
        $now = 1_800_000_000;
        $key = SigningKey::generate('ES256', 'key-1');
        $claims = ['iss' => $case['issuer'], 'aud' => $case['audience'], 'sub' => 'u1', 'iat' => $now, 'exp' => $now + 300, 'scope' => 'calendar:read'];
        $verifier = new AccessTokenVerifier($case['issuer'], $case['audience'], jwks: $key->jwks(), clock: static fn (): float => (float) $now);
        $this->expectException(LumoAuthTokenError::class);
        $verifier->verify(self::sign(['alg' => 'ES256', 'typ' => Auth::TRANSACTION_TOKEN_TYP, 'kid' => 'key-1'], $claims, $key));
    }

    // ── Identity assertions (ID-JAG) ─────────────────────────────────────

    public function testRequestIdentityAssertionCasesOfTheVector(): void
    {
        $cases = $this->jag['cases'];
        $case = $cases['request'];
        $this->fake->queue(200, $case['answer']);
        $assertion = $this->app()->requestIdentityAssertion($case['input']['id_token'], $case['input']['audience'], scopes: $case['input']['scope']);
        self::assertSame($case['form'], self::form($this->fake->last()));
        $this->assertAppAuthentication();
        self::assertSame($case['result'], ['assertion' => $assertion->assertion, 'expires_in' => $assertion->expiresIn, 'scope' => $assertion->scope, 'audience' => $assertion->audience]);
        self::assertStringNotContainsString($case['answer']['access_token'], print_r($assertion, true));

        // The audience is sent as given: the trailing slash is kept.
        $with = $cases['request_with_resource'];
        $this->fake->queue(200, ['access_token' => 'ID.JAG.VALUE', 'issued_token_type' => Auth::IDENTITY_ASSERTION_TOKEN_TYPE]);
        $assertion = $this->app()->requestIdentityAssertion($with['input']['id_token'], $with['input']['audience'], resource: $with['input']['resource']);
        self::assertSame($with['form'], self::form($this->fake->last()));
        self::assertSame($with['input']['audience'], $assertion->audience);
        self::assertNull($assertion->scope);

        $this->fake->queue(200, $cases['request_wrong_issued_type']['answer']);
        $this->expectException(LumoAuthValidationError::class);
        $this->app()->requestIdentityAssertion('USER.ID.TOKEN', 'https://auth.wiki-app.example.com');
    }

    public function testRedeemIdentityAssertionCasesOfTheVector(): void
    {
        $cases = $this->jag['cases'];
        $case = $cases['redeem'];
        $this->fake->queue(200, $case['answer']);
        $tokens = $this->app()->redeemIdentityAssertion($case['input']['assertion']);
        self::assertSame($case['form'], self::form($this->fake->last()));
        $this->assertAppAuthentication();
        foreach ($case['result'] as $member => $value) {
            self::assertSame($value, $tokens[$member] ?? null, $member);
        }

        $narrowed = $cases['redeem_narrowed'];
        $this->fake->queue(200, $case['answer']);
        $this->app()->redeemIdentityAssertion(new \LumoAuth\OAuth\IdentityAssertion($narrowed['input']['assertion']), scopes: $narrowed['input']['scope']);
        $form = self::form($this->fake->last());
        self::assertSame($narrowed['form'], $form);
        self::assertArrayNotHasKey('resource', $form);
        self::assertArrayNotHasKey('audience', $form);

        // With a DPoP signer: a proof, and one retry with the same assertion for a server nonce.
        $dpop = DpopProofSigner::generate();
        $this->fake
            ->queue(400, ['error' => 'use_dpop_nonce'], ['DPoP-Nonce' => 'n-1'])
            ->queue(200, ['access_token' => 'bound', 'token_type' => 'DPoP', 'expires_in' => 600]);
        $before = count($this->fake->requests);
        self::assertSame('DPoP', $this->app()->redeemIdentityAssertion('ID.JAG.VALUE', dpop: $dpop)['token_type']);
        self::assertCount($before + 2, $this->fake->requests);
        self::assertSame('ID.JAG.VALUE', self::form($this->fake->requests[$before])['assertion']);
        self::assertSame('ID.JAG.VALUE', self::form($this->fake->last())['assertion']);
        self::assertSame('n-1', Jws::split($this->fake->last()->getHeaderLine('DPoP'))['payload']['nonce']);

        // An assertion works once: a refusal is not sent again, and a 2xx answer without a token is not a success.
        $this->fake->queue(400, ['error' => 'invalid_grant']);
        $before = count($this->fake->requests);
        try {
            $this->app()->redeemIdentityAssertion('ID.JAG.VALUE');
            self::fail('invalid_grant must throw.');
        } catch (LumoAuthApiError $e) {
            self::assertSame('invalid_grant', $e->errorCode);
        }
        self::assertCount($before + 1, $this->fake->requests);
        $this->fake->queue(200, ['token_type' => 'Bearer']);
        $this->expectException(LumoAuthValidationError::class);
        $this->app()->redeemIdentityAssertion('ID.JAG.VALUE');
    }

    public function testIdentityAssertionCallsCheckTheirInputBeforeAnyRequest(): void
    {
        $auth = $this->app();
        foreach ($this->jag['invalid_inputs'] as $case) {
            try {
                $case['call'] === 'request'
                    ? $auth->requestIdentityAssertion($case['input']['id_token'], $case['input']['audience'])
                    : $auth->redeemIdentityAssertion($case['input']['assertion']);
                self::fail($case['why'] . ' must be refused');
            } catch (LumoAuthValidationError) {
            }
        }
        // Both calls need a client credential.
        $none = $this->client(apiKey: 'lk_test')->auth;
        foreach ([
            static fn () => $none->requestIdentityAssertion('USER.ID.TOKEN', 'https://auth.wiki-app.example.com'),
            static fn () => $none->redeemIdentityAssertion('ID.JAG.VALUE'),
        ] as $call) {
            try {
                $call();
                self::fail('A client without a credential must be refused.');
            } catch (LumoAuthConfigError $e) {
                self::assertStringContainsString('LUMOAUTH_CLIENT_SECRET', $e->getMessage());
            }
        }
        self::assertSame([], $this->fake->requests);
    }
}
