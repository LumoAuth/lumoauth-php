<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Http\HttpClient;
use LumoAuth\Tests\Support\ContractFiles;

/** sdk-contract/vectors/request-address.json: where a client sends its own credential. */
final class RequestAddressTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $vector;

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract is not checked out next to sdk-php.');
        }
        $this->vector = ContractFiles::load('vectors/request-address.json');
    }

    /** @return iterable<string, HttpClient> a client for each kind of credential */
    private function clients(): iterable
    {
        $base = $this->vector['base_url'];
        yield 'an API key' => $this->client(apiKey: 'lmk_SECRET', orgId: 'acme-corp', baseUrl: $base)->http();
        yield 'a bearer token' => $this->client(apiKey: null, orgId: 'acme-corp', tokenProvider: static fn (): string => 'at-SECRET', baseUrl: $base)->http();
        $bound = $this->client(apiKey: null, orgId: 'acme-corp', tokenProvider: static fn (): string => 'at-SECRET', baseUrl: $base)->http();
        $bound->useDpop(DpopProofSigner::generate());
        yield 'a DPoP-bound token' => $bound;
        yield 'an agent API key' => $this->client(apiKey: null, orgId: 'acme-corp', tokenProvider: static fn (): string => 'agk_SECRET', baseUrl: $base)->http();
    }

    private function carriesACredential(): bool
    {
        $request = $this->fake->last();

        return $request->hasHeader('Authorization') || $request->hasHeader('X-API-Key') || $request->hasHeader('DPoP')
            || str_contains((string) $request->getUri() . $request->getBody(), 'SECRET');
    }

    public function testEveryAddressOfTheVector(): void
    {
        self::assertSame($this->vector['org_prefix'], $this->client(orgId: 'acme-corp', baseUrl: $this->vector['base_url'])->http()->orgPath(''));
        foreach ($this->clients() as $kind => $http) {
            foreach ($this->vector['cases'] as $case) {
                $address = $case['address'];
                $what = sprintf('%s, address %s', $kind, json_encode($address));
                $before = count($this->fake->requests);
                if ($case['result'] === 'sent with the credential') {
                    // A path of the organization is built with orgPath(); a full URL of the own origin is sent as it is.
                    $http->request('GET', str_starts_with($address, '/') ? $http->orgPath($address) : $address);
                    self::assertCount($before + 1, $this->fake->requests, $what);
                    self::assertSame($case['url'] ?? $address, (string) $this->fake->last()->getUri(), $what);
                    self::assertTrue($this->carriesACredential(), $what);
                    continue;
                }
                // Every other address: no request with the credential of the client.
                try {
                    $http->request('GET', $address);
                    self::fail($what . ' must be refused');
                } catch (LumoAuthValidationError $e) {
                    self::assertStringNotContainsString('SECRET', $e->getMessage());
                }
                self::assertCount($before, $this->fake->requests, $what);
                if ($case['result'] === 'never with the credential') {
                    // A request to another server is possible, and it carries nothing of the client.
                    $http->request('GET', $address, auth: false);
                    self::assertCount($before + 1, $this->fake->requests, $what);
                    self::assertFalse($this->carriesACredential(), $what);
                    self::assertFalse($this->fake->last()->hasHeader('traceparent'), $what);
                } else {
                    try {
                        $http->request('GET', $address, auth: false);
                        self::fail($what . ' must be refused also without a credential');
                    } catch (LumoAuthValidationError) {
                    }
                    self::assertCount($before, $this->fake->requests, $what);
                }
            }
        }
    }

    public function testOtherAddressesThatAreNotAPathOrAUrl(): void
    {
        $http = $this->client(baseUrl: $this->vector['base_url'])->http();
        foreach (['', ' /x', "/x\r\nHost: other.example", "/x\tb", '/a\\b', 'ftp://app.lumoauth.dev/x', 'HTTPS:/app.lumoauth.dev', '?x=1', '#x', '/\\other.example'] as $address) {
            try {
                $http->request('GET', $address, auth: false);
                self::fail(json_encode($address) . ' must be refused');
            } catch (LumoAuthValidationError) {
            }
        }
        self::assertSame([], $this->fake->requests);
        // The own origin in another letter case, and with its default port, is the own origin.
        $http->request('GET', 'HTTPS://APP.lumoauth.dev:443/orgs/acme-corp/api/v1/agents/me');
        self::assertSame('lk_test', $this->fake->last()->getHeaderLine('X-API-Key'));
    }

    public function testATokenThatTheCallNamesForAnotherServerStillGoesThere(): void
    {
        $http = $this->client(apiKey: 'lmk_SECRET', baseUrl: $this->vector['base_url'])->http();
        $http->request('GET', 'https://api.example.com/refunds', headers: ['Authorization' => 'Bearer JIT.TOKEN'], auth: false);
        $request = $this->fake->last();
        self::assertSame('Bearer JIT.TOKEN', $request->getHeaderLine('Authorization'));
        self::assertFalse($request->hasHeader('X-API-Key'));
    }

    public function testARedirectAnswerIsAnErrorAndIsNotFollowed(): void
    {
        $http = $this->client(apiKey: 'lmk_SECRET', baseUrl: $this->vector['base_url'])->http();
        foreach ([301, 302, 303, 307, 308] as $status) {
            $before = count($this->fake->requests);
            $this->fake->queue($status, null, ['Location' => 'https://other.example/take']);
            try {
                $http->request('POST', '/orgs/acme-corp/api/v1/agents/me/usage', json: ['tokens' => 1]);
                self::fail("A $status answer must be an error.");
            } catch (LumoAuthApiError $e) {
                self::assertSame($status, $e->statusCode);
            }
            self::assertCount($before + 1, $this->fake->requests);
        }
    }

    public function testTheDiscoveredSymfonyClientFollowsNoRedirect(): void
    {
        if (!class_exists(\Symfony\Component\HttpClient\Psr18Client::class)) {
            self::markTestSkipped('symfony/http-client is not installed.');
        }
        $client = HttpClient::withoutRedirects(new \Symfony\Component\HttpClient\Psr18Client());
        self::assertInstanceOf(\Symfony\Component\HttpClient\Psr18Client::class, $client);
        $inner = (new \ReflectionProperty($client, 'client'))->getValue($client);
        $options = (new \ReflectionProperty($inner, 'defaultOptions'))->getValue($inner);
        self::assertSame(0, $options['max_redirects']);
        // Any other client is used as it is.
        self::assertSame($this->fake, HttpClient::withoutRedirects($this->fake));
    }
}
