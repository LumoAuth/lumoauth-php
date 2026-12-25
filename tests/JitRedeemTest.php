<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\CallDigest;
use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthError;
use LumoAuth\Error\LumoAuthLimitExceededError;
use LumoAuth\Error\LumoAuthRateLimitError;
use LumoAuth\Error\LumoAuthTooManyPendingApprovalsError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\LumoAuthAgent;
use LumoAuth\Resource\JitRedemption;
use LumoAuth\Tests\Support\ContractFiles;
use LumoAuth\Tests\Support\FakeHttpClient;
use LumoAuth\Tests\Support\FakeTransportException;
use Nyholm\Psr7\Factory\Psr17Factory;

/** The redemption of a JIT grant (sdk-contract/vectors/jit-redeem.json), and the two typed 429 errors. */
final class JitRedeemTest extends TestCase
{
    private const URL = 'https://auth.acme.test/orgs/acme-corp/api/v1/jit/redeem';
    private const REDEEMED = ['redeemed' => true, 'use' => 1, 'max_uses' => 1, 'uses_remaining' => 0];

    /** @return array<string, mixed> */
    private function vector(): array
    {
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract is not checked out next to sdk-php.');
        }

        return ContractFiles::load('vectors/jit-redeem.json');
    }

    /** @param array<string, mixed> $options */
    private function agent(array $options): LumoAuthAgent
    {
        $factory = new Psr17Factory();

        return new LumoAuthAgent(...$options + ['baseUrl' => 'https://auth.acme.test', 'orgId' => 'acme-corp', 'httpClient' => $this->fake, 'requestFactory' => $factory, 'streamFactory' => $factory]);
    }

    public function testEveryRequestCaseOfTheVector(): void
    {
        foreach ($this->vector()['request_cases'] as $case) {
            $name = $case['name'];
            $in = $case['input'];
            $this->fake = new FakeHttpClient();
            // A client with a client secret and DPoP: none of both may go with a JIT token.
            $lumo = $this->client(apiKey: null, tokenProvider: static fn (): string => 'AGENT_ACCESS_TOKEN');
            $this->fake->queue(200, self::REDEEMED);
            try {
                $result = $lumo->jit->redeem($in['token'] ?? null, $in['grant_id'] ?? null, $in['call_sha256'] ?? null, $in['amount'] ?? null, $in['currency'] ?? null);
            } catch (LumoAuthError $e) {
                self::assertSame($case['raises'] ?? null, (new \ReflectionClass($e))->getShortName(), $name);
                self::assertCount($case['requests'], $this->fake->requests, $name);
                self::assertStringNotContainsString('JIT_TOKEN', $e->getMessage(), $name);
                continue;
            }
            self::assertArrayNotHasKey('raises', $case, $name);
            self::assertInstanceOf(JitRedemption::class, $result);
            self::assertCount(1, $this->fake->requests, $name);
            $request = $this->fake->last();
            self::assertSame('POST', $request->getMethod(), $name);
            self::assertSame(self::URL, (string) $request->getUri(), $name);
            self::assertSame(json_encode($case['body']), (string) $request->getBody(), $name);
            self::assertSame(isset($in['token']) ? $case['authorization'] : 'Bearer AGENT_ACCESS_TOKEN', $request->getHeaderLine('Authorization'), $name);
            self::assertFalse($request->hasHeader('X-API-Key'), $name);
            self::assertFalse($request->hasHeader('DPoP'), $name);
        }
    }

    public function testAJitTokenTravelsWithoutTheCredentialOfTheClient(): void
    {
        $digest = CallDigest::of('create_refund', ['order_id' => 'order_8841']);
        // An organization API key, and an agent with a DPoP-bound token.
        $this->fake->queue(200, self::REDEEMED);
        $this->client()->jit->redeem('JIT_TOKEN', call: ['name' => 'create_refund', 'arguments' => ['order_id' => 'order_8841']]);
        self::assertSame('Bearer JIT_TOKEN', $this->fake->last()->getHeaderLine('Authorization'));
        self::assertFalse($this->fake->last()->hasHeader('X-API-Key'));
        self::assertSame(json_encode(['call_sha256' => $digest]), (string) $this->fake->last()->getBody());

        $this->fake = new FakeHttpClient();
        $agent = $this->agent(['clientId' => 'agt_1', 'clientSecret' => 'AGENT_SECRET', 'dpop' => DpopProofSigner::generate()]);
        $this->fake->queue(200, self::REDEEMED);
        $agent->jit->redeem('JIT_TOKEN', callSha256: $digest);
        self::assertCount(1, $this->fake->requests, 'no token request for the agent');
        self::assertSame('Bearer JIT_TOKEN', $this->fake->last()->getHeaderLine('Authorization'));
        self::assertFalse($this->fake->last()->hasHeader('DPoP'));
        self::assertStringNotContainsString('AGENT_SECRET', (string) $this->fake->last()->getBody());

        // A token and a grant ID together: both are sent, and LumoAuth refuses a grant that is not the token's.
        $this->fake->queue(200, self::REDEEMED);
        $this->client()->jit->redeem('JIT_TOKEN', 'grant_1');
        self::assertSame('{"grant_id":"grant_1"}', (string) $this->fake->last()->getBody());
        // With only a token the body is the empty object.
        $this->fake->queue(200, self::REDEEMED);
        $this->client()->jit->redeem('JIT_TOKEN');
        self::assertSame('{}', (string) $this->fake->last()->getBody());
    }

    public function testCheckedBeforeAnyRequest(): void
    {
        $lumo = $this->client();
        $digest = str_repeat('a', 64);
        foreach ([
            'an empty token' => static fn () => $lumo->jit->redeem(''),
            'no token and no grant ID' => static fn () => $lumo->jit->redeem(),
            'an empty grant ID' => static fn () => $lumo->jit->redeem(grantId: ''),
            'a digest of 63 characters' => static fn () => $lumo->jit->redeem('JIT_TOKEN', callSha256: str_repeat('a', 63)),
            'a digest and another call' => static fn () => $lumo->jit->redeem('JIT_TOKEN', callSha256: $digest, call: ['name' => 'n']),
            'a call without a name' => static fn () => $lumo->jit->redeem('JIT_TOKEN', call: ['arguments' => []]),
            'an amount as an integer' => static fn () => $lumo->jit->redeem('JIT_TOKEN', amount: 50, currency: 'USD'),
            'an amount without a currency' => static fn () => $lumo->jit->redeem('JIT_TOKEN', amount: '50.00'),
            'a currency in lower case' => static fn () => $lumo->jit->redeem('JIT_TOKEN', amount: '50.00', currency: 'usd'),
        ] as $what => $call) {
            try {
                $call();
                self::fail("$what must be refused");
            } catch (LumoAuthValidationError $e) {
                self::assertStringNotContainsString('JIT_TOKEN', $e->getMessage(), $what);
            }
        }
        self::assertSame([], $this->fake->requests);
    }

    public function testEveryAnswerCaseOfTheVector(): void
    {
        foreach ($this->vector()['answer_cases'] as $i => $case) {
            $name = "answer case $i";
            $this->fake = new FakeHttpClient();
            $lumo = $this->client();
            ($case['transport_error'] ?? false)
                ? $this->fake->fail(new FakeTransportException('connection reset'))
                : $this->fake->queue($case['status'], $case['body'], $case['headers'] ?? []);
            // A second answer that must never be asked for.
            $this->fake->queue(200, self::REDEEMED);
            try {
                $result = $lumo->jit->redeem('JIT_TOKEN');
            } catch (LumoAuthError $e) {
                self::assertSame($case['raises'] ?? null, (new \ReflectionClass($e))->getShortName(), $name);
                self::assertCount(1, $this->fake->requests, "$name: one request, never repeated");
                self::assertStringNotContainsString('JIT_TOKEN', $e->getMessage() . $e->getTraceAsString(), $name);
                if (isset($case['code'])) {
                    self::assertInstanceOf(LumoAuthApiError::class, $e, $name);
                    self::assertSame($case['code'], $e->errorCode, $name);
                    self::assertSame($case['status'], $e->statusCode, $name);
                    if (isset($case['body']['error_description'])) {
                        self::assertSame($case['body']['error_description'], $e->getMessage(), $name);
                    }
                }
                if (isset($case['retry_after'])) {
                    self::assertInstanceOf(LumoAuthLimitExceededError::class, $e, $name);
                    self::assertInstanceOf(LumoAuthRateLimitError::class, $e, $name);
                    self::assertSame((float) $case['retry_after'], $e->retryAfter, $name);
                    self::assertSame($case['body']['limit'], $e->limit, $name);
                    self::assertSame('lim_1', $e->limitId(), $name);
                }
                continue;
            }
            self::assertArrayNotHasKey('raises', $case, $name);
            self::assertSame($case['returns'], ['use' => $result->use, 'max_uses' => $result->maxUses, 'uses_remaining' => $result->usesRemaining], $name);
            self::assertSame([$case['body']['grant_id'], $case['body']['agent_id'], $case['body']['task_id'], $case['body']['expires_at']], [$result->grantId, $result->agentId, $result->taskId, $result->expiresAt], $name);
            self::assertSame($case['body'], $result->raw, $name);
        }
    }

    /** sdk-contract/vectors/agent-api-key.json: "jit.redeem with grant_id" works with the key. */
    public function testAnApiKeyAgentRedeemsWithAGrantId(): void
    {
        $key = 'agk_northwind_demo_0001';
        $agent = $this->agent(['apiKey' => $key]);
        $this->fake->queue(200, self::REDEEMED + ['grant_id' => 'grant_1']);
        $result = $agent->jit->redeem(grantId: 'grant_1', call: ['name' => 'create_refund', 'arguments' => ['order_id' => 'order_8841']]);
        self::assertSame('grant_1', $result->grantId);
        self::assertCount(1, $this->fake->requests);
        $request = $this->fake->last();
        self::assertSame(self::URL, (string) $request->getUri());
        self::assertSame('Bearer ' . $key, $request->getHeaderLine('Authorization'));
        self::assertFalse($request->hasHeader('DPoP'));
        self::assertStringNotContainsString($key, (string) $request->getBody());
        self::assertSame(json_encode(['grant_id' => 'grant_1', 'call_sha256' => CallDigest::of('create_refund', ['order_id' => 'order_8841'])]), (string) $request->getBody());
        // Without a grant ID the key alone names no grant.
        try {
            $agent->jit->redeem(callSha256: str_repeat('a', 64));
            self::fail('A grant ID is required with the credential of the agent.');
        } catch (LumoAuthValidationError $e) {
            self::assertStringNotContainsString($key, $e->getMessage());
        }
        self::assertCount(1, $this->fake->requests);
    }

    /** sdk-contract/vectors/agent-api-key.json: the validity of a key, and the second check in the HTTP layer. */
    public function testTheApiKeyCasesOfTheVectorAndTheSecondCheckOfTheHttpLayer(): void
    {
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract is not checked out next to sdk-php.');
        }
        foreach (ContractFiles::load('vectors/agent-api-key.json')['cases'] as $case) {
            try {
                $this->agent(['apiKey' => $case['key']]);
                self::assertTrue($case['valid'], 'a key that must be refused was accepted');
            } catch (LumoAuthConfigError $e) {
                self::assertFalse($case['valid'], $e->getMessage());
                if ($case['key'] !== 'agk_') {
                    // The message names the prefix, and never the value.
                    self::assertStringNotContainsString($case['key'], $e->getMessage());
                }
            }
        }
        foreach (["agk_a\x7fb", "agk_a\tb", "agk_ä", "agk_a\n"] as $bad) {
            try {
                $this->agent(['apiKey' => $bad]);
                self::fail('A key with a character outside the printable ASCII range must be refused.');
            } catch (LumoAuthConfigError) {
            }
        }

        // The HTTP layer refuses a key in a token request, whatever code built the form.
        $key = 'agk_northwind_demo_0001';
        $http = $this->client(apiKey: null, clientId: 'app', clientSecret: 'APP_SECRET')->http();
        foreach ([
            'subject_token' => fn () => $http->request('POST', '/orgs/acme-corp/api/v1/oauth/token', form: ['grant_type' => 'urn:ietf:params:oauth:grant-type:token-exchange', 'subject_token' => $key], auth: false),
            'actor_token' => fn () => $http->request('POST', '/orgs/acme-corp/api/v1/oauth/token', form: ['subject_token' => 'USER_TOKEN', 'actor_token' => $key], auth: false),
            'assertion' => fn () => $http->request('POST', '/orgs/acme-corp/api/v1/oauth/token', form: ['grant_type' => 'urn:ietf:params:oauth:grant-type:jwt-bearer', 'assertion' => $key], auth: false),
            'Authorization to another origin' => fn () => $http->request('GET', 'https://other.example/x', headers: ['Authorization' => 'Bearer ' . $key], auth: false),
            'X-API-Key to another origin' => fn () => $http->request('GET', 'https://other.example/x', headers: ['x-api-key' => $key], auth: false),
            'a form to another origin' => fn () => $http->request('POST', 'https://other.example/token', form: ['client_id' => $key], auth: false),
        ] as $what => $send) {
            try {
                $send();
                self::fail("$what must be refused");
            } catch (LumoAuthConfigError $e) {
                self::assertStringNotContainsString($key, $e->getMessage() . $e->getTraceAsString(), $what);
            }
        }
        self::assertSame([], $this->fake->requests);
        // The key as client_id at LumoAuth's own token endpoint is the agent CIBA poll, and it is allowed.
        $this->fake->queue(400, ['error' => 'authorization_pending']);
        try {
            $http->request('POST', '/orgs/acme-corp/api/v1/oauth/token', form: ['grant_type' => 'urn:openid:params:grant-type:ciba', 'auth_req_id' => 'r1', 'client_id' => $key], auth: false);
        } catch (LumoAuthApiError) {
        }
        self::assertCount(1, $this->fake->requests);
    }

    /** errors.json: the body code decides, on every endpoint, and the SDK does not retry. */
    public function testTheTwoTypedLimitErrorsOnAnyEndpoint(): void
    {
        $lumo = $this->client();
        $this->fake->queue(429, ['error' => 'limit_exceeded', 'error_description' => 'The limit of 500.00 USD per day for refunds is reached.', 'limit' => ['limit_id' => 'lim_4c9a1e7b2d6f8a03', 'window' => 'day'], 'retry_after' => 31500], ['Retry-After' => '31400']);
        try {
            $lumo->http()->request('POST', '/orgs/acme-corp/api/v1/agents/me/approvals', json: ['task_id' => 't']);
            self::fail('expected the limit error');
        } catch (LumoAuthLimitExceededError $e) {
            self::assertSame('The limit of 500.00 USD per day for refunds is reached.', $e->getMessage());
            self::assertSame(['limit_exceeded', 429, 31500.0, 'lim_4c9a1e7b2d6f8a03'], [$e->errorCode, $e->statusCode, $e->retryAfter, $e->limitId()]);
            self::assertSame(['limit_id' => 'lim_4c9a1e7b2d6f8a03', 'window' => 'day'], $e->limit);
        }
        // Without retry_after in the body the header counts. Members of another type are left out.
        $this->fake->queue(429, ['error' => 'too_many_pending_approvals', 'error_description' => 'Ten approvals of this agent wait for an answer.', 'scope' => 'agent', 'max_pending' => 10, 'pending' => '10'], ['Retry-After' => '45']);
        try {
            $lumo->http()->request('POST', '/orgs/acme-corp/api/v1/agents/me/ask', json: ['action' => 'refunds:issue']);
            self::fail('expected the pending-approvals error');
        } catch (LumoAuthTooManyPendingApprovalsError $e) {
            self::assertInstanceOf(LumoAuthRateLimitError::class, $e);
            self::assertSame('Ten approvals of this agent wait for an answer.', $e->getMessage());
            self::assertSame(['too_many_pending_approvals', 429, 45.0, 'agent', 10, null], [$e->errorCode, $e->statusCode, $e->retryAfter, $e->scope, $e->maxPending, $e->pending]);
        }
        // A catch for the rate-limit error still works, and a plain 429 is still the plain class.
        $this->fake->queue(429, ['error' => 'rate_limit_exceeded'], ['Retry-After' => '7']);
        try {
            $lumo->http()->request('GET', '/orgs/acme-corp/api/v1/agents/me');
            self::fail('expected an error');
        } catch (LumoAuthRateLimitError $e) {
            self::assertSame(LumoAuthRateLimitError::class, $e::class);
            self::assertSame(7.0, $e->retryAfter);
        }
        self::assertCount(3, $this->fake->requests, 'no request is repeated');
    }
}
