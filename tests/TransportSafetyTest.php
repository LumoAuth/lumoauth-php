<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\AAuth\AAuthClient;
use LumoAuth\AAuth\Signer;
use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthNetworkError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Http\HttpClient;
use LumoAuth\LumoAuth;
use LumoAuth\LumoAuthAgent;
use LumoAuth\OAuth\ClientAuth;
use LumoAuth\Routes;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use Symfony\Component\HttpClient\HttplugClient;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Psr18Client;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpClient\ScopingHttpClient;

/** Redirects, the generated client, path parameters, answer sizes and credentials that no header can carry. */
final class TransportSafetyTest extends TestCase
{
    // ── Redirects ────────────────────────────────────────────────────────────

    /** @return iterable<string, array{0: class-string}> */
    public static function symfonyClients(): iterable
    {
        yield 'Psr18Client' => [Psr18Client::class];
        yield 'HttplugClient' => [HttplugClient::class];
    }

    /** @param class-string $class */
    #[DataProvider('symfonyClients')]
    public function testASuppliedSymfonyClientGetsNoRedirectsOnEveryRequest(string $class): void
    {
        if ($class === HttplugClient::class && !interface_exists(\Http\Client\HttpClient::class)) {
            self::markTestSkipped('php-http/httplug is not installed.');
        }
        $options = [];
        $mock = new MockHttpClient(function (string $method, string $url, array $o) use (&$options): MockResponse {
            $options = $o;

            return new MockResponse('{"sub":"u1"}');
        });
        // The options of a scoped client ask for redirects, and set other things that must stay.
        $scoped = new ScopingHttpClient($mock, ['https://auth\.acme\.test/.*' => ['max_redirects' => 7, 'timeout' => 4.0, 'headers' => ['X-Proxy-Tag' => 'edge-1']]]);
        $factory = new Psr17Factory();
        $client = new $class($scoped, $factory, $factory);
        $lumo = new LumoAuth(apiKey: 'lmk_x', baseUrl: 'https://auth.acme.test', orgId: 'acme', httpClient: $client, requestFactory: $factory, streamFactory: $factory);

        self::assertSame(['sub' => 'u1'], $lumo->auth->userinfo());
        self::assertSame(0, $options['max_redirects']);
        self::assertSame(4.0, $options['timeout']);
        self::assertContains('X-Proxy-Tag: edge-1', $options['headers']);

        // The caller's own object is not changed.
        $client->sendRequest($factory->createRequest('GET', 'https://auth.acme.test/x'));
        self::assertSame(7, $options['max_redirects']);
    }

    public function testARedirectAnswerIsAnError(): void
    {
        $factory = new Psr17Factory();
        $mock = new MockHttpClient([new MockResponse('', ['http_code' => 307, 'response_headers' => ['Location: https://other.example/stolen']])]);
        $lumo = new LumoAuth(apiKey: 'lmk_x', baseUrl: 'https://auth.acme.test', orgId: 'acme', httpClient: new Psr18Client($mock, $factory, $factory), requestFactory: $factory, streamFactory: $factory);
        try {
            $lumo->auth->userinfo();
            self::fail('a 307 must be an error');
        } catch (LumoAuthApiError $e) {
            self::assertSame(307, $e->statusCode);
        }
        self::assertSame(1, $mock->getRequestsCount());
    }

    // ── The generated client ─────────────────────────────────────────────────

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testApiReadsTheTokenProviderAgainOnEveryCall(): void
    {
        require __DIR__ . '/Fixtures/GeneratedClient.php';
        $token = 'at-ada';
        $lumo = $this->client(apiKey: 'lk_test', tokenProvider: static function () use (&$token): ?string { return $token; });
        $first = $lumo->api();
        self::assertSame('at-ada', $first->accessToken);
        $token = 'at-bob';
        self::assertSame('at-bob', $lumo->api()->accessToken);
        self::assertSame('at-ada', $first->accessToken, 'an object that was handed out does not change');
        $token = null;
        self::assertNull($lumo->api()->accessToken);
        self::assertSame(['X-API-Key' => 'lk_test'], $lumo->api()->apiKeys);
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testApiClientGetsAnHttpClientWithoutRedirects(): void
    {
        if (!class_exists(\GuzzleHttp\Client::class)) {
            self::markTestSkipped('guzzlehttp/guzzle is not installed.');
        }
        require __DIR__ . '/Fixtures/GeneratedClient.php';
        $sent = [];
        $handler = static function (\Psr\Http\Message\RequestInterface $request, array $options) use (&$sent): \GuzzleHttp\Promise\PromiseInterface {
            $sent[] = [(string) $request->getUri(), $options];

            return \GuzzleHttp\Promise\Create::promiseFor(new \GuzzleHttp\Psr7\Response(307, ['Location' => 'https://other.example/stolen']));
        };
        // An option cannot switch redirects on again.
        $users = $this->client()->apiClient(\LumoAuth\ApiClient\Api\AdminUsersApi::class, ['handler' => \GuzzleHttp\HandlerStack::create($handler), 'allow_redirects' => true, 'proxy' => 'http://proxy.acme.test:8080']);
        self::assertSame('https://auth.acme.test', $users->config->host);
        self::assertSame(['X-API-Key' => 'lk_test'], $users->config->apiKeys);
        // The generated client calls send() without a redirect option.
        $answer = $users->client->send(new \GuzzleHttp\Psr7\Request('POST', 'https://auth.acme.test/x', ['X-API-Key' => 'lk_test']), []);
        self::assertSame(307, $answer->getStatusCode());
        self::assertCount(1, $sent);
        self::assertSame('http://proxy.acme.test:8080', $sent[0][1]['proxy']);
        self::assertSame(30, $sent[0][1]['timeout']);

        $this->expectException(LumoAuthConfigError::class);
        $this->client()->apiClient(\stdClass::class);
    }

    // ── Path parameters ──────────────────────────────────────────────────────

    public function testAPathParameterIsNeverADotSegment(): void
    {
        foreach (['.', '..'] as $dots) {
            $lumo = $this->client();
            $calls = [
                'taskId' => fn () => $lumo->jit->completeTask($dots),
                'requestId' => fn () => $lumo->jit->token($dots),
                'token' => fn () => $lumo->approvals->status($dots),
                'connectionId' => fn () => $lumo->agents->getConnectionToken($dots),
                'userId' => fn () => $lumo->abac->setUserAttribute($dots, 'level', 1),
                'clientId' => fn () => $lumo->http()->url(Routes::OAUTH_GET_CLIENT_CONFIGURATION, ['clientId' => $dots]),
            ];
            foreach ($calls as $name => $call) {
                try {
                    $call();
                    self::fail("$name: '$dots' must be refused");
                } catch (LumoAuthValidationError $e) {
                    self::assertStringContainsString('"' . $name . '"', $e->getMessage());
                }
            }
            foreach (['orgPath', 'issuer'] as $method) {
                try {
                    $this->client(orgId: $dots)->http()->$method('/x');
                    self::fail("orgId '$dots' must be refused in $method()");
                } catch (LumoAuthValidationError $e) {
                    self::assertStringContainsString('"orgId"', $e->getMessage());
                }
            }
            self::assertSame([], $this->fake->requests);
        }
        // A dot inside a value is an ordinary character.
        $this->client()->jit->completeTask('...');
        self::assertStringContainsString('/.../', (string) $this->fake->last()->getUri());
    }

    // ── The size of an answer ────────────────────────────────────────────────

    public function testAnAnswerThatIsTooLongIsAnError(): void
    {
        $http = $this->client()->http();
        $this->fake->queue(200, '"' . str_repeat('a', 98) . '"')->queue(200, '"' . str_repeat('a', 99) . '"');
        self::assertSame(str_repeat('a', 98), $http->request('GET', '/x', maxBody: 100));
        try {
            $http->request('GET', '/x', maxBody: 100);
            self::fail('101 bytes must be refused');
        } catch (LumoAuthNetworkError $e) {
            self::assertStringContainsString('longer than 100 bytes', $e->getMessage());
        }

        // A key set or another metadata document has the smaller limit.
        $this->fake->queue(200, '{"issuer":"' . str_repeat('a', HttpClient::MAX_METADATA_BYTES) . '"}');
        $aauth = new AAuthClient(Signer::generateKeypair()[0], $http, orgId: 'acme-corp');
        $this->expectException(LumoAuthNetworkError::class);
        $aauth->discoverIssuer();
    }

    public function testAnAnswerIsReadOnlyUpToTheLimit(): void
    {
        if (!is_readable('/dev/zero')) {
            self::markTestSkipped('This system has no /dev/zero.');
        }
        $endless = fopen('/dev/zero', 'r');
        $client = new class ($endless) implements \Psr\Http\Client\ClientInterface {
            /** @param resource $body */
            public function __construct(private readonly mixed $body)
            {
            }

            public function sendRequest(\Psr\Http\Message\RequestInterface $request): \Psr\Http\Message\ResponseInterface
            {
                return new \Nyholm\Psr7\Response(200, [], \Nyholm\Psr7\Stream::create($this->body));
            }
        };
        $factory = new Psr17Factory();
        $lumo = new LumoAuth(apiKey: 'lmk_x', baseUrl: 'https://auth.acme.test', orgId: 'acme', httpClient: $client, requestFactory: $factory, streamFactory: $factory);
        $before = memory_get_peak_usage();
        try {
            $lumo->http()->request('GET', '/x', maxBody: HttpClient::MAX_METADATA_BYTES);
            self::fail('an endless answer must be refused');
        } catch (LumoAuthNetworkError $e) {
            self::assertStringContainsString('longer than', $e->getMessage());
        }
        self::assertLessThan(16 * 1_048_576, memory_get_peak_usage() - $before);
    }

    // ── Credentials that a header cannot carry ───────────────────────────────

    /** @return iterable<string, array{0: string}> */
    public static function brokenCredentials(): iterable
    {
        yield 'a trailing line feed' => ["SECRET-1234\n"];
        yield 'a carriage return' => ["SECRET\r-1234"];
        yield 'a tab' => ["SECRET\t1234"];
        yield 'a NUL' => ["SECRET\x001234"];
        yield 'a character outside ASCII' => ['SECRET-é'];
    }

    #[DataProvider('brokenCredentials')]
    public function testABrokenCredentialIsRefusedAndNeverShown(string $value): void
    {
        $calls = [
            'the API key' => fn () => $this->client(apiKey: 'lmk_' . $value),
            'the client secret' => fn () => $this->client(clientId: 'c', clientSecret: $value),
            'the token provider' => fn () => $this->client(apiKey: null, tokenProvider: static fn (): string => $value)->auth->userinfo(),
            'a token of a call' => fn () => $this->client()->auth->userinfo($value),
            'a ClientAuth secret' => fn () => ClientAuth::secretPost('c', $value),
            'the secret of an agent' => fn () => new LumoAuthAgent(clientId: 'agt_1', clientSecret: $value, baseUrl: 'https://auth.acme.test', orgId: 'acme', httpClient: $this->fake),
            'the token of an AAuth request' => fn () => (new AAuthClient(Signer::generateKeypair()[0], $this->client()->http(), orgId: 'acme-corp'))->signedRequest('GET', 'https://rs.example/x', $value),
        ];
        foreach ($calls as $what => $call) {
            try {
                $call();
                self::fail("$what must be refused");
            } catch (LumoAuthConfigError $e) {
                for ($error = $e; $error !== null; $error = $error->getPrevious()) {
                    self::assertStringNotContainsString('SECRET', $error->getMessage(), $what);
                }
            }
        }
        self::assertSame([], $this->fake->requests);
    }

    public function testAHeaderWithALineBreakIsRefusedWithoutItsValue(): void
    {
        try {
            $this->client()->http()->request('GET', '/x', headers: ['X-Tag' => "a\r\nX-Other: SECRET"]);
            self::fail('a line break must be refused');
        } catch (LumoAuthValidationError $e) {
            self::assertStringContainsString('X-Tag', $e->getMessage());
            self::assertStringNotContainsString('SECRET', $e->getMessage());
        }
        self::assertSame([], $this->fake->requests);
    }
}
