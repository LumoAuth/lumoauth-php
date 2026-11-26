<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthError;
use LumoAuth\Error\LumoAuthNetworkError;
use LumoAuth\Error\LumoAuthRateLimitError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\LumoAuth;
use LumoAuth\Resource\Poppy;
use LumoAuth\Resource\PoppyGuard;
use LumoAuth\Resource\PoppyResponse;
use LumoAuth\Resource\PoppySessionStatus;
use LumoAuth\Resource\PoppyVerification;
use LumoAuth\Tests\Support\FakeTransportException;
use LumoAuth\Tests\Support\PoppyVectors;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;

/**
 * Personal Agent Protocol Session verification, against
 * sdk-contract/vectors/poppy-verification.json.
 */
final class PoppyTest extends TestCase
{
    private const CLIENT_ID = 'client_shop_api';
    private const CLIENT_SECRET = 's3cr3t/with+odd:chars%20';
    private const BASE = 'https://auth.acme.test/orgs/acme-corp/api/v1/poppy/sessions/';
    private const AGENT = 'https://agent.example/agent.json';

    /** A client that also holds an API key and a bearer token: neither may be sent on a poppy call. */
    private function lumo(?string $clientId = self::CLIENT_ID, ?string $clientSecret = self::CLIENT_SECRET): LumoAuth
    {
        return $this->client(tokenProvider: static fn (): string => 'user-access-token', clientId: $clientId, clientSecret: $clientSecret);
    }

    private function needVectors(): void
    {
        if (!PoppyVectors::available()) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
    }

    /** What every poppy call must look like on the wire, whatever its body. */
    private function assertCallsAsTheApplication(string $endpoint, string $message = ''): void
    {
        $request = $this->fake->last();
        self::assertSame('POST', $request->getMethod(), $message);
        self::assertSame(self::BASE . $endpoint, (string) $request->getUri(), $message);
        self::assertSame(['Basic ' . base64_encode(self::CLIENT_ID . ':' . self::CLIENT_SECRET)], $request->getHeader('Authorization'), $message);
        self::assertFalse($request->hasHeader('X-API-Key'), "$message: no API key");
        self::assertSame('application/json', $request->getHeaderLine('Content-Type'), $message);
        $raw = (string) $request->getBody();
        self::assertStringNotContainsString('user-access-token', $raw . implode('', array_merge(...array_values($request->getHeaders()))), "$message: no bearer token");
        $body = $this->fake->lastJson();
        self::assertArrayNotHasKey('client_id', $body, $message);
        self::assertArrayNotHasKey('client_secret', $body, $message);
        self::assertStringNotContainsString(self::CLIENT_SECRET, $raw, $message);
    }

    /** The JSON body that was sent, decoded with objects so that `{}` and `[]` differ. */
    private function sentBody(): mixed
    {
        return json_decode((string) $this->fake->last()->getBody(), false, 512, JSON_THROW_ON_ERROR);
    }

    // ── request_cases ────────────────────────────────────────────────────────

    public function testBuildVerifyBodyReproducesEveryRequestCase(): void
    {
        $this->needVectors();
        self::assertSame(PoppyVectors::forwardedHeaders(), Poppy::FORWARDED_HEADERS);
        $cases = PoppyVectors::cases('request_cases');
        self::assertGreaterThanOrEqual(6, count($cases));
        foreach ($cases as $case) {
            $in = $case['incoming'];
            $options = $case['options'];
            $body = Poppy::buildVerifyBody(
                $case['public_origin'],
                $in['method'],
                $in['target'],
                $in['headers'],
                $options['required_scope'] ?? null,
                $options['resource'] ?? null,
                $options['allow_replay'] ?? false,
            );
            self::assertEquals($case['expected_body'], $body, $case['name']);
            self::assertSame(array_keys($case['expected_body']), array_keys($body), $case['name'] . ': nothing else is in the body');
        }
    }

    public function testTheGuardSendsEveryRequestCaseAsTheContractBody(): void
    {
        $this->needVectors();
        foreach (PoppyVectors::cases('request_cases') as $i => $case) {
            $in = $case['incoming'];
            $options = $case['options'];
            $this->fake->queue(200, PoppyVectors::json('answer_cases', 0, 'answer', 'body'));

            $who = $this->lumo()->poppy->guard($case['public_origin'])->verify(
                $in['method'],
                $in['target'],
                $in['headers'],
                requiredScope: $options['required_scope'] ?? null,
                resource: $options['resource'] ?? null,
                allowReplay: $options['allow_replay'] ?? false,
            );

            self::assertTrue($who->active, $case['name']);
            self::assertEquals(json_decode(PoppyVectors::json('request_cases', $i, 'expected_body')), $this->sentBody(), $case['name']);
            $this->assertCallsAsTheApplication('verify', $case['name']);
        }
    }

    public function testVerifyPsrRequestSendsEveryRequestCaseAsTheContractBody(): void
    {
        $this->needVectors();
        foreach (PoppyVectors::cases('request_cases') as $i => $case) {
            $in = $case['incoming'];
            $options = $case['options'];
            // The URI of a server request is built from the Host header: it must not be used.
            // An absolute-form target is the URI of the request as it stands.
            $request = new ServerRequest(
                $in['method'],
                str_contains($in['target'], '://') ? $in['target'] : 'http://internal-7.shop.svc.cluster.local' . $in['target'],
            );
            foreach ($in['headers'] as [$name, $value]) {
                $request = $request->withAddedHeader($name, $value);
            }
            $this->fake->queue(200, PoppyVectors::json('answer_cases', 0, 'answer', 'body'));

            $this->lumo()->poppy->verifyPsrRequest(
                $request,
                $case['public_origin'],
                $options['required_scope'] ?? null,
                $options['resource'] ?? null,
                $options['allow_replay'] ?? false,
            );

            self::assertEquals(json_decode(PoppyVectors::json('request_cases', $i, 'expected_body')), $this->sentBody(), $case['name']);
            $this->assertCallsAsTheApplication('verify', $case['name']);
        }
    }

    public function testVerifyRequestFiltersTheHeadersItself(): void
    {
        $this->fake->queue(200, ['active' => true, 'client_id' => self::AGENT, 'user_id' => 'usr_1', 'session' => ['id' => 1, 'sid' => 's', 'new' => true, 'started_at' => '2026-11-26T10:15:00+00:00']]);
        $this->lumo()->poppy->verifyRequest(
            method: 'post',
            url: 'https://shop.example.com/api/orders?debug=1#top',
            headers: [
                'Host' => 'evil.example',
                'Cookie' => 'sid=abc',
                'X-Api-Key' => 'must-not-leave',
                'POPPY-SESSION' => 'session.jwt',
                'Poppy-Version' => ['1.0'],
                'Poppy-Extensions' => ['a;v="1"', '', 'b;v="2"'],
                'Authorization' => 'Bearer access.token',
                'DPoP' => '',
            ],
            requiredScope: ['orders:read', ' orders:write '],
        );

        self::assertEquals((object) [
            'method' => 'POST',
            'url' => 'https://shop.example.com/api/orders',
            'headers' => (object) [
                'poppy-session' => 'session.jwt',
                'poppy-version' => '1.0',
                'poppy-extensions' => 'a;v="1", b;v="2"',
                'authorization' => 'Bearer access.token',
            ],
            'required_scope' => 'orders:read orders:write',
        ], $this->sentBody());
        $this->assertCallsAsTheApplication('verify');

        // A URL without a path gets "/", and no headers at all is still a JSON object.
        $this->fake->queue(200, ['active' => false, 'error' => 'invalid_session', 'response' => ['status' => 400, 'headers' => [], 'body' => ['error' => 'invalid_session']]]);
        $this->lumo()->poppy->verifyRequest('GET', 'https://shop.example.com', []);
        self::assertEquals((object) ['method' => 'GET', 'url' => 'https://shop.example.com/', 'headers' => new \stdClass()], $this->sentBody());
    }

    public function testTheRequestTargetNeverChangesTheHost(): void
    {
        $url = static fn (string $target): string => Poppy::buildVerifyBody('https://shop.example.com/', 'GET', $target, [])['url'];

        self::assertSame('https://shop.example.com/api/cart', $url('http://evil.example/api/cart?x=1'), 'absolute form: only the path is used');
        self::assertSame('https://shop.example.com/', $url('https://evil.example'));
        self::assertSame('https://shop.example.com/@evil.example/x', $url('@evil.example/x'));
        self::assertSame('https://shop.example.com//evil.example/x', $url('//evil.example/x'));
        self::assertSame('https://shop.example.com/*', $url('*'));
    }

    // ── answer_cases ─────────────────────────────────────────────────────────

    public function testEveryAnswerCase(): void
    {
        $this->needVectors();
        $cases = PoppyVectors::cases('answer_cases');
        self::assertGreaterThanOrEqual(19, count($cases));
        $seen = [];
        foreach ($cases as $i => $case) {
            $name = $case['name'];
            $expect = $case['expect'];
            $seen[$expect['outcome']] = ($seen[$expect['outcome']] ?? 0) + 1;
            $this->fake->queue($case['answer']['status'], PoppyVectors::json('answer_cases', $i, 'answer', 'body'), $case['answer']['headers']);

            try {
                $who = $this->lumo()->poppy->verifyRequest('GET', 'https://shop.example.com/api/orders', ['Poppy-Session' => 'session.jwt', 'Poppy-Version' => '1.0'], 'orders:read');
            } catch (LumoAuthError $e) {
                self::assertSame('error', $expect['outcome'], "$name threw " . $e::class);
                self::assertSame('LumoAuth\\Error\\' . $expect['error_class'], $e::class, $name);
                if (isset($expect['retry_after'])) {
                    self::assertInstanceOf(LumoAuthRateLimitError::class, $e);
                    self::assertSame((float) $expect['retry_after'], $e->retryAfter, $name);
                }
                if ($e instanceof LumoAuthApiError) {
                    self::assertSame($case['answer']['status'], $e->statusCode, $name);
                }
                $this->assertCallsAsTheApplication('verify', $name);
                continue;
            }

            $this->assertCallsAsTheApplication('verify', $name);
            self::assertInstanceOf(PoppyVerification::class, $who);
            if ($expect['outcome'] === 'verified') {
                $this->assertVerified($expect, $who, $name);
            } else {
                self::assertSame('refused', $expect['outcome'], "$name returned a result");
                $this->assertRefused($expect, $who, $name);
            }
        }
        // Every case of the vector was judged, whatever their number.
        self::assertSame(count($cases), array_sum($seen));
        self::assertSame(count(array_filter(PoppyVectors::cases('answer_cases'), static fn (array $c): bool => $c['expect']['outcome'] === 'error')), $seen['error']);
        self::assertGreaterThanOrEqual(2, $seen['verified']);
        self::assertGreaterThanOrEqual(4, $seen['refused']);
    }

    /** @param array<string, mixed> $expect */
    private function assertVerified(array $expect, PoppyVerification $who, string $name): void
    {
        self::assertTrue($who->active, $name);
        self::assertSame($expect['client_id'], $who->clientId, $name);
        self::assertSame($expect['client_name'], $who->clientName, $name);
        self::assertSame($expect['user_id'], $who->userId, $name);
        self::assertSame($expect['agent_id'], $who->agentId, $name);
        self::assertNotNull($who->session);
        self::assertSame($expect['session_id'], $who->session->id, $name);
        self::assertSame($expect['sid'], $who->session->sid, $name);
        self::assertSame($expect['session_new'], $who->session->isNew, $name);
        self::assertSame($expect['started_at'], $who->session->startedAt, $name);
        self::assertSame($expect['signed_in'], $who->signedIn, $name);
        self::assertSame($expect['version'], $who->version, $name);
        self::assertSame($expect['extensions'], $who->extensions, $name);
        if ($expect['account'] === null) {
            self::assertNull($who->account, $name);
        } else {
            self::assertNotNull($who->account, $name);
            self::assertSame($expect['account'], [
                'sub' => $who->account->sub,
                'scope' => $who->account->scope,
                'scopes' => $who->account->scopes,
                'aud' => $who->account->aud,
                'exp' => $who->account->exp,
                'token_type' => $who->account->tokenType,
            ], $name);
        }
        self::assertNull($who->error, $name);
        self::assertNull($who->response, $name);
    }

    /** @param array<string, mixed> $expect */
    private function assertRefused(array $expect, PoppyVerification $who, string $name): void
    {
        self::assertFalse($who->active, $name);
        self::assertSame($expect['error'], $who->error, $name);
        self::assertSame($expect['error_description'], $who->errorDescription, $name);
        self::assertSame($expect['scope'], $who->scope, $name);
        self::assertNull($who->clientId, $name);
        self::assertNull($who->session, $name);
        self::assertNull($who->account, $name);
        self::assertFalse($who->signedIn, $name);
        self::assertNotNull($who->response, $name);
        self::assertRelays($expect['relay'], $who->response, $name);
    }

    /**
     * The relay data of a refusal: what a framework helper sends to the personal agent.
     *
     * @param array{status: int, headers: array<string, string>, content_type: ?string, body: ?array<string, mixed>} $relay
     */
    public static function assertRelays(array $relay, PoppyResponse $response, string $name): void
    {
        self::assertSame($relay['status'], $response->status, $name);
        self::assertSame($relay['headers'], $response->headers, $name);
        self::assertSame($relay['body'], $response->body, $name);
        self::assertSame($relay['content_type'], $response->contentType(), $name);

        $expectedHeaders = $relay['headers'] + ($relay['content_type'] === null ? [] : ['Content-Type' => $relay['content_type']]);
        self::assertSame($expectedHeaders, $response->relayHeaders(), "$name: every header and nothing else");
        if ($relay['body'] === null) {
            self::assertSame('', $response->content(), $name);
        } else {
            self::assertSame($relay['body'], json_decode($response->content(), true, 512, JSON_THROW_ON_ERROR), $name);
        }

        $factory = new Psr17Factory();
        $psr = $response->toPsrResponse($factory, $factory);
        self::assertSame($relay['status'], $psr->getStatusCode(), $name);
        self::assertSame(array_map(static fn (string $value): array => [$value], $expectedHeaders), $psr->getHeaders(), $name);
        self::assertSame($response->content(), (string) $psr->getBody(), $name);
    }

    public function testA200AnswerOfAnotherShapeIsNeverAVerifiedResult(): void
    {
        $session = ['id' => 4821, 'sid' => 'Yx2b7Qd', 'new' => false, 'started_at' => '2026-11-26T10:15:00+00:00'];
        $verified = ['active' => true, 'client_id' => self::AGENT, 'user_id' => 'usr_1', 'session' => $session];
        $refusal = ['active' => false, 'error' => 'invalid_session', 'response' => ['status' => 400, 'headers' => ['Cache-Control' => 'no-store'], 'body' => ['error' => 'invalid_session']]];
        $malformed = [
            'not JSON' => 'OK',
            'a list' => [1, 2],
            'active is 1' => ['active' => 1] + $verified,
            'active is null' => ['active' => null] + $verified,
            'no client_id' => array_diff_key($verified, ['client_id' => 0]),
            'empty user_id' => ['user_id' => ''] + $verified,
            'session id is a string' => ['session' => ['id' => '4821'] + $session] + $verified,
            'session without sid' => ['session' => array_diff_key($session, ['sid' => 0])] + $verified,
            'signed in without an account' => $verified + ['signed_in' => true, 'account' => null],
            'account without sub' => $verified + ['signed_in' => true, 'account' => ['scope' => 'orders:read']],
            'account while signed out' => $verified + ['signed_in' => false, 'account' => ['sub' => 'u-1']],
            'refusal without error' => array_diff_key($refusal, ['error' => 0]),
            'refusal that is a success' => ['response' => ['status' => 200] + $refusal['response']] + $refusal,
            'refusal with a string status' => ['response' => ['status' => '400'] + $refusal['response']] + $refusal,
            'refusal with a header injection' => ['response' => ['headers' => ['X-A' => "a\r\nSet-Cookie: x=1"]] + $refusal['response']] + $refusal,
            'refusal with text as headers' => ['response' => ['headers' => 'Cache-Control: no-store'] + $refusal['response']] + $refusal,
            'refusal with a list as headers value' => ['response' => ['headers' => ['X-A' => ['a']]] + $refusal['response']] + $refusal,
            'refusal with a text body' => ['response' => ['body' => 'denied'] + $refusal['response']] + $refusal,
            'refusal with a list body' => ['response' => ['body' => ['a', 'b']] + $refusal['response']] + $refusal,
        ];
        foreach ($malformed as $what => $answer) {
            $this->fake->queue(200, $answer);
            try {
                $this->lumo()->poppy->verifyRequest('GET', 'https://shop.example.com/', ['Poppy-Session' => 'jwt']);
                self::fail("accepted: $what");
            } catch (LumoAuthError $e) {
                self::assertSame(LumoAuthError::class, $e::class, $what);
                self::assertStringNotContainsString('jwt', $e->getMessage());
            }
        }

        // The smallest well-formed answers are accepted.
        $this->fake->queue(200, $verified)->queue(200, $refusal);
        $who = $this->lumo()->poppy->verifyRequest('GET', 'https://shop.example.com/', []);
        self::assertTrue($who->active);
        self::assertFalse($who->signedIn);
        self::assertSame([], $who->extensions);
        self::assertFalse($this->lumo()->poppy->verifyRequest('GET', 'https://shop.example.com/', [])->active);
    }

    public function testATransportFailureIsAnError(): void
    {
        $this->fake->fail(new FakeTransportException('connection refused'));
        $this->expectException(LumoAuthNetworkError::class);
        $this->lumo()->poppy->verifyRequest('GET', 'https://shop.example.com/', []);
    }

    // ── session_status_cases and end_session_cases ───────────────────────────

    public function testEverySessionStatusCase(): void
    {
        $this->needVectors();
        $cases = PoppyVectors::cases('session_status_cases');
        self::assertGreaterThanOrEqual(2, count($cases));
        foreach ($cases as $i => $case) {
            $this->fake->queue($case['answer']['status'], PoppyVectors::json('session_status_cases', $i, 'answer', 'body'));
            $status = $this->lumo()->poppy->getSessionStatus($case['request']['personal_agent'], $case['request']['sid']);

            self::assertInstanceOf(PoppySessionStatus::class, $status);
            self::assertSame($case['expect'], [
                'status' => $status->status,
                'user_id' => $status->userId,
                'agent_id' => $status->agentId,
                'account' => $status->account,
                'signed_in' => $status->signedIn,
                'last_seen_at' => $status->lastSeenAt,
            ], $case['name']);
            self::assertSame($case['expect']['status'] === 'active', $status->isActive());
            self::assertSame($case['request'], $this->fake->lastJson(), $case['name']);
            $this->assertCallsAsTheApplication('status', $case['name']);
        }
    }

    public function testEveryEndSessionCase(): void
    {
        $this->needVectors();
        $cases = PoppyVectors::cases('end_session_cases');
        self::assertGreaterThanOrEqual(3, count($cases));
        foreach ($cases as $i => $case) {
            $this->fake->queue($case['answer']['status'], PoppyVectors::json('end_session_cases', $i, 'answer', 'body'));
            try {
                $ended = $this->lumo()->poppy->endSession($case['request']['personal_agent'], $case['request']['sid']);
                self::assertArrayHasKey('ended', $case['expect'], $case['name'] . ' returned a result');
                self::assertSame($case['expect']['ended'], $ended, $case['name']);
            } catch (LumoAuthApiError $e) {
                self::assertSame('LumoAuth\\Error\\' . ($case['expect']['error_class'] ?? 'none'), $e::class, $case['name']);
                self::assertSame(404, $e->statusCode);
            }
            self::assertSame($case['request'], $this->fake->lastJson(), $case['name']);
            $this->assertCallsAsTheApplication('end', $case['name']);
        }
    }

    public function testSessionCallsFailClosedOnAnUnknownAnswer(): void
    {
        $this->fake->queue(200, ['ended' => 'yes'])->queue(200, ['signed_in' => true]);
        foreach (['endSession', 'getSessionStatus'] as $method) {
            try {
                $this->lumo()->poppy->{$method}(self::AGENT, 'sid-1');
                self::fail("$method accepted the answer");
            } catch (LumoAuthError $e) {
                self::assertSame(LumoAuthError::class, $e::class);
            }
        }
    }

    // ── arguments and credentials ────────────────────────────────────────────

    public function testEmptyArgumentsAreRefusedBeforeAnyRequest(): void
    {
        $poppy = $this->lumo()->poppy;
        $bad = [
            static fn () => $poppy->getSessionStatus('', 'sid-1'),
            static fn () => $poppy->getSessionStatus(self::AGENT, ''),
            static fn () => $poppy->endSession('', 'sid-1'),
            static fn () => $poppy->endSession(self::AGENT, ''),
            static fn () => $poppy->verifyRequest('', 'https://shop.example.com/', []),
            static fn () => $poppy->verifyRequest('GET', '/api/orders', []),
            static fn () => $poppy->verifyRequest('GET', 'https://user:pw@shop.example.com/api', []),
            static fn () => $poppy->verifyRequest('GET', 'https://shop.example.com/', [], [42]),
            static fn () => Poppy::buildVerifyBody('shop.example.com', 'GET', '/', []),
            static fn () => Poppy::buildVerifyBody('https://shop.example.com?x=1', 'GET', '/', []),
            static fn () => Poppy::buildVerifyBody('', 'GET', '/', []),
        ];
        foreach ($bad as $i => $call) {
            try {
                $call();
                self::fail("call $i was accepted");
            } catch (LumoAuthValidationError) {
            }
        }
        self::assertSame([], $this->fake->requests, 'nothing is sent');
    }

    public function testMissingCredentialsAreAConfigErrorBeforeAnyRequest(): void
    {
        self::assertFalse(getenv('LUMOAUTH_CLIENT_ID'), 'this test needs LUMOAUTH_CLIENT_ID to be unset');
        self::assertFalse(getenv('LUMOAUTH_CLIENT_SECRET'), 'this test needs LUMOAUTH_CLIENT_SECRET to be unset');
        foreach ([[null, null], [self::CLIENT_ID, null], [null, self::CLIENT_SECRET], ['a:b', self::CLIENT_SECRET]] as [$id, $secret]) {
            $poppy = $this->lumo($id, $secret)->poppy;
            $calls = [
                static fn () => $poppy->verifyRequest('GET', 'https://shop.example.com/', ['Poppy-Session' => 'jwt']),
                static fn () => $poppy->getSessionStatus(self::AGENT, 'sid-1'),
                static fn () => $poppy->endSession(self::AGENT, 'sid-1'),
            ];
            foreach ($calls as $call) {
                try {
                    $call();
                    self::fail('a call without credentials was sent');
                } catch (LumoAuthConfigError $e) {
                    if ($id !== 'a:b') {
                        self::assertStringContainsString('poppy:verify', $e->getMessage());
                    }
                    self::assertStringNotContainsString(self::CLIENT_SECRET, $e->getMessage());
                }
            }
        }
        self::assertSame([], $this->fake->requests, 'nothing is sent, and the API key is not used instead');
    }

    public function testCredentialsFallBackToTheEnvironment(): void
    {
        putenv('LUMOAUTH_CLIENT_ID=client_from_env');
        putenv('LUMOAUTH_CLIENT_SECRET=secret_from_env');
        try {
            $this->fake->queue(200, ['ended' => true]);
            self::assertTrue($this->lumo(null, null)->poppy->endSession(self::AGENT, 'sid-1'));
            self::assertSame('Basic ' . base64_encode('client_from_env:secret_from_env'), $this->fake->last()->getHeaderLine('Authorization'));
        } finally {
            putenv('LUMOAUTH_CLIENT_ID');
            putenv('LUMOAUTH_CLIENT_SECRET');
        }
    }

    public function testOtherNamespacesStillSendTheClientsOwnCredential(): void
    {
        $this->fake->queue(200, ['allowed' => true]);
        $this->lumo()->permissions->check('document.edit');
        self::assertSame('Bearer user-access-token', $this->fake->last()->getHeaderLine('Authorization'));
    }

    // ── the framework-free helper ────────────────────────────────────────────

    public function testAGuardNeedsAPublicOriginWhenItIsCreated(): void
    {
        $poppy = $this->lumo()->poppy;
        foreach ([null, '', '   ', 'shop.example.com', '/shop', 'ftp://shop.example.com', 'https://shop.example.com/?a=1', 'https://shop.example.com/#top', 'https://user@shop.example.com'] as $origin) {
            try {
                $poppy->guard($origin);
                self::fail('accepted ' . var_export($origin, true));
            } catch (LumoAuthConfigError) {
            }
        }
        self::assertSame([], $this->fake->requests);
        self::assertSame('https://example.com/shop', $poppy->guard(' https://example.com/shop// ')->publicOrigin);
        self::assertSame('http://localhost:8787', (new PoppyGuard($poppy, 'http://localhost:8787/'))->publicOrigin);
        self::assertSame('https://shop.example.com', PoppyGuard::publicOrigin('https://shop.example.com'));
    }

    public function testTheGuardBuildsTheUrlFromThePublicOriginAndTheFullPath(): void
    {
        $this->fake->queue(200, ['active' => true, 'client_id' => self::AGENT, 'user_id' => 'usr_1', 'session' => ['id' => 7, 'sid' => 's', 'new' => false, 'started_at' => '']]);
        $who = $this->lumo()->poppy->guard('https://shop.example.com')->verify('GET', '/shop/index.php/api/cart?x=1', [
            'Host' => 'evil.example',
            'X-Forwarded-Host' => 'evil.example',
            'X-Forwarded-Proto' => 'http',
            'Forwarded' => 'host=evil.example;proto=http',
            'Poppy-Session' => 'session.jwt',
            'Poppy-Version' => '1.0',
        ]);

        self::assertSame(7, $who->session?->id);
        self::assertEquals((object) [
            'method' => 'GET',
            'url' => 'https://shop.example.com/shop/index.php/api/cart',
            'headers' => (object) ['poppy-session' => 'session.jwt', 'poppy-version' => '1.0'],
        ], $this->sentBody());
        self::assertStringNotContainsString('evil.example', (string) $this->fake->last()->getBody());
    }

    public function testTheGuardThrowsWhenTheApplicationItselfIsRefused(): void
    {
        $guard = $this->lumo()->poppy->guard('https://shop.example.com');
        $this->fake->queue(403, ['error' => 'insufficient_scope', 'error_description' => 'Add the "poppy:verify" scope to this application.']);
        $this->expectException(LumoAuthApiError::class);
        $guard->verify('GET', '/api/orders', ['Poppy-Session' => 'session.jwt']);
    }
}
