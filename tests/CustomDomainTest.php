<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\AAuth\AAuthClient;
use LumoAuth\AAuth\Signer;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthError;
use LumoAuth\Http\HttpClient;
use LumoAuth\LumoAuth;
use LumoAuth\Routes;
use LumoAuth\Tests\Support\ContractFiles;

/**
 * Custom domains, against sdk-contract/vectors/custom-domain.json: on an
 * organization's own domain no path carries `/orgs/{orgId}`, the domain is the base
 * URL and the issuer, and the organization ID is not needed.
 */
final class CustomDomainTest extends TestCase
{
    private const FILE = 'vectors/custom-domain.json';

    /** @var array<string, mixed>|null */
    private ?array $vector = null;

    /** @return array<string, mixed> */
    private function vector(): array
    {
        $dir = ContractFiles::dir();
        if ($dir === null || !is_file($dir . '/' . self::FILE)) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }

        return $this->vector ??= ContractFiles::load(self::FILE);
    }

    /** The client of the vector's `platform` form. */
    private function platform(?string $orgId = '', ?callable $tokenProvider = null): LumoAuth
    {
        $platform = $this->vector()['platform'];

        return $this->client(orgId: $orgId === '' ? $platform['org_id'] : $orgId, tokenProvider: $tokenProvider, baseUrl: $platform['base_url']);
    }

    /**
     * The client of the vector's `custom_domain` form. It also gets the platform base
     * URL, which must never be used, and by default no organization ID.
     */
    private function custom(?string $orgId = null, ?callable $tokenProvider = null, ?string $clientId = null, ?string $clientSecret = null): LumoAuth
    {
        $vector = $this->vector();

        return $this->client(
            orgId: $orgId,
            tokenProvider: $tokenProvider,
            baseUrl: $vector['platform']['base_url'],
            clientId: $clientId,
            clientSecret: $clientSecret,
            customDomain: $vector['custom_domain']['custom_domain'],
        );
    }

    /** @return array<string, array{route: string, params: array<string, string>, platform_url: string, custom_domain_url: string}> */
    private function routes(): array
    {
        return array_column($this->vector()['routes'], null, 'route');
    }

    private function sentUrl(): string
    {
        return (string) $this->fake->last()->getUri();
    }

    // ── the vector ───────────────────────────────────────────────────────────

    public function testEveryRouteInBothForms(): void
    {
        $vector = $this->vector();
        $ownOrg = $vector['platform']['org_id'];
        $covered = [];
        foreach ($vector['routes'] as $entry) {
            $route = $entry['route'];
            [$method] = Routes::get($route);
            $covered[] = $route;

            $forms = [
                'platform' => [$this->platform(), $entry['platform_url']],
                'custom domain, no organization ID' => [$this->custom(), $entry['custom_domain_url']],
                'custom domain, organization ID given too' => [$this->custom($ownOrg), $entry['custom_domain_url']],
            ];
            foreach ($forms as $form => [$lumo, $expected]) {
                // A request through the transport, as every namespace sends it.
                $lumo->http()->call($route, $entry['params']);
                self::assertSame($expected, $this->sentUrl(), "$route ($form)");
                self::assertSame($method, $this->fake->last()->getMethod(), "$route ($form)");
                // The same resolution without a request.
                self::assertSame($expected, $lumo->http()->url($route, $entry['params']), "$route ($form)");
            }
            self::assertStringNotContainsString('/orgs/', $entry['custom_domain_url'], $route);
        }

        self::assertSame([], array_values(array_diff(array_keys(Routes::ROUTES), $covered)), 'every route of the registry is in the vector');
    }

    public function testEveryValueThatTheOptionAccepts(): void
    {
        $values = $this->vector()['custom_domain_values'];
        $platform = $this->vector()['platform'];

        foreach ($values['valid'] as $case) {
            $lumo = $this->client(baseUrl: $platform['base_url'], customDomain: $case['input']);
            self::assertSame($case['normalized'], $lumo->customDomain, var_export($case['input'], true));
            self::assertSame($case['normalized'], $lumo->baseUrl, 'the custom domain is the base URL');
            self::assertSame($case['normalized'], $lumo->issuer());
            self::assertSame($case['normalized'], HttpClient::normalizeCustomDomain($case['input']));
        }

        foreach ($values['invalid'] as $input) {
            try {
                $this->client(baseUrl: $platform['base_url'], customDomain: $input);
                self::fail('accepted ' . var_export($input, true));
            } catch (LumoAuthConfigError $e) {
                self::assertStringContainsString('custom domain', $e->getMessage());
            }
        }
        self::assertSame([], $this->fake->requests, 'the error comes when the client is created');

        foreach ($values['not_set'] as $input) {
            $lumo = $this->client(orgId: $platform['org_id'], baseUrl: $platform['base_url'], customDomain: $input);
            self::assertNull($lumo->customDomain, var_export($input, true));
            self::assertSame($platform['base_url'], $lumo->baseUrl);
            self::assertSame($this->vector()['derived']['issuer']['platform'], $lumo->issuer());
        }
    }

    public function testTheDerivedAddressesThatTheSdkBuilds(): void
    {
        $derived = $this->vector()['derived'];
        // The SDK builds these three. It fetches no discovery document and no key set,
        // and it has no helper for the hosted sign-in page.
        $builders = [
            'issuer' => static fn (LumoAuth $lumo): string => $lumo->issuer(),
            'authorization_endpoint' => static fn (LumoAuth $lumo): string => explode('?', $lumo->auth->authorizationUrl('client_x', 'https://app.example.com/callback'))[0],
            'end_session_endpoint' => static fn (LumoAuth $lumo): string => $lumo->http()->url(Routes::OAUTH_LOGOUT),
        ];
        self::assertArrayHasKey('issuer', $derived);
        foreach ($builders as $name => $build) {
            self::assertArrayHasKey($name, $derived);
            self::assertSame($derived[$name]['platform'], $build($this->platform()), "$name on the platform host");
            self::assertSame($derived[$name]['custom_domain'], $build($this->custom()), "$name on the custom domain");
            self::assertSame($derived[$name]['custom_domain'], $build($this->custom($this->vector()['platform']['org_id'])), "$name with an organization ID too");
        }
    }

    // ── behaviour ────────────────────────────────────────────────────────────

    /**
     * One call for each namespace, with the path parameters of the vector.
     *
     * @return array<string, array{0: string, 1: \Closure(LumoAuth): mixed, 2: mixed}> name => [route, call, answer]
     */
    private function namespaceCalls(): array
    {
        $routes = $this->routes();
        $verified = ['active' => true, 'client_id' => 'https://agent.example/agent.json', 'user_id' => 'usr_1', 'session' => ['id' => 1, 'sid' => 's', 'new' => true, 'started_at' => '2026-11-26T10:15:00+00:00']];

        return [
            'permissions' => ['permissions.check', static fn (LumoAuth $l) => $l->permissions->check('document.edit'), ['allowed' => true]],
            'zanzibar' => ['zanzibar.check', static fn (LumoAuth $l) => $l->zanzibar->check('document:1', 'viewer', 'user:bob'), ['allowed' => true]],
            'abac' => ['abac.check', static fn (LumoAuth $l) => $l->abac->check('document', 'read', 'doc-1'), ['allowed' => true]],
            'abac with path parameters' => ['abac.resourceAttributes', static fn (LumoAuth $l) => $l->abac->resourceAttributes($routes['abac.resourceAttributes']['params']['resourceType'], $routes['abac.resourceAttributes']['params']['resourceId']), []],
            'agents' => ['agents.ask', static fn (LumoAuth $l) => $l->agents->ask('email:send'), ['allowed' => true]],
            'agents MCP tool' => ['agents.authorizeMcpTool', static fn (LumoAuth $l) => $l->agents->authorizeMcpTool('mcp_1', 'search'), ['allowed' => true]],
            'approvals' => ['approvals.status', static fn (LumoAuth $l) => $l->approvals->status($routes['approvals.status']['params']['token']), ['status' => 'pending']],
            'jit' => ['jit.requestStatus', static fn (LumoAuth $l) => $l->jit->status($routes['jit.requestStatus']['params']['requestId']), ['status' => 'pending']],
            'auth token endpoint' => ['oauth.token', static fn (LumoAuth $l) => $l->auth->clientCredentials('client_x', 'secret'), ['access_token' => 'at']],
            'auth userinfo' => ['oauth.userinfo', static fn (LumoAuth $l) => $l->auth->userinfo('access-token'), ['sub' => 'u-1']],
            'auth revoke' => ['oauth.revoke', static fn (LumoAuth $l) => $l->auth->revoke('refresh-token'), null],
            'delegation' => ['oauth.token', static fn (LumoAuth $l) => $l->delegation->exchange('subject-token', 'actor-token'), ['access_token' => 'at']],
            'mcp token' => ['oauth.token', static fn (LumoAuth $l) => $l->mcp->getToken('https://mcp.example.com/mcp', 'subject-token'), ['access_token' => 'at']],
            'mcp tool check' => ['mcp.authorizeTool', static fn (LumoAuth $l) => $l->mcp->authorizeTool($routes['mcp.authorizeTool']['params']['serverId'], 'user', 'u-1', 'search'), ['allowed' => true]],
            'poppy verify' => ['poppy.verifyRequest', static fn (LumoAuth $l) => $l->poppy->verifyRequest('GET', 'https://shop.example.com/api/orders', ['Poppy-Session' => 'jwt']), $verified],
            'poppy status' => ['poppy.getSessionStatus', static fn (LumoAuth $l) => $l->poppy->getSessionStatus('https://agent.example/agent.json', 'sid-1'), ['status' => 'active']],
            'poppy end' => ['poppy.endSession', static fn (LumoAuth $l) => $l->poppy->endSession('https://agent.example/agent.json', 'sid-1'), ['ended' => true]],
        ];
    }

    public function testEveryNamespaceSendsThePrefixLessUrlWithoutAnOrganizationId(): void
    {
        $routes = $this->routes();
        $domain = $this->vector()['custom_domain']['custom_domain'];
        $platformHost = (string) parse_url($this->vector()['platform']['base_url'], PHP_URL_HOST);
        $ownOrg = $this->vector()['platform']['org_id'];

        foreach ($this->namespaceCalls() as $name => [$route, $call, $answer]) {
            foreach (['no organization ID' => null, 'organization ID given too' => $ownOrg] as $form => $orgId) {
                $this->fake->queue(200, $answer);
                $call($this->custom($orgId, static fn (): string => 'bearer-token', 'client_shop_api', 's3cr3t'));

                self::assertSame($routes[$route]['custom_domain_url'], $this->sentUrl(), "$name ($form)");
                self::assertStringStartsWith($domain . '/', $this->sentUrl(), "$name ($form)");
                self::assertStringNotContainsString('/orgs/', $this->sentUrl(), "$name ($form)");
                self::assertNotSame($platformHost, $this->fake->last()->getUri()->getHost(), "$name ($form): the base URL is not used");
            }
        }
    }

    public function testAClientWithoutACustomDomainSendsTheSameUrlsAsBefore(): void
    {
        $routes = $this->routes();
        foreach ($this->namespaceCalls() as $name => [$route, $call, $answer]) {
            $this->fake->queue(200, $answer);
            $call($this->client(orgId: $this->vector()['platform']['org_id'], tokenProvider: static fn (): string => 'bearer-token', baseUrl: $this->vector()['platform']['base_url'], clientId: 'client_shop_api', clientSecret: 's3cr3t'));
            self::assertSame($routes[$route]['platform_url'], $this->sentUrl(), $name);
        }

        // Without an organization ID, a route of the organization is still an error on the platform host.
        $this->expectException(LumoAuthConfigError::class);
        $this->platform(orgId: null)->abac->check('document', 'read');
    }

    public function testThePoppyCallsKeepTheirCredentialsOnACustomDomain(): void
    {
        $this->fake->queue(200, ['ended' => true]);
        $this->custom(tokenProvider: static fn (): string => 'bearer-token', clientId: 'client_shop_api', clientSecret: 's3cr3t')->poppy->endSession('https://agent.example/agent.json', 'sid-1');

        self::assertSame($this->routes()['poppy.endSession']['custom_domain_url'], $this->sentUrl());
        self::assertSame(['Basic ' . base64_encode('client_shop_api:s3cr3t')], $this->fake->last()->getHeader('Authorization'));
        self::assertFalse($this->fake->last()->hasHeader('X-API-Key'));
    }

    public function testTheSignInUrlsAreOnTheCustomDomain(): void
    {
        $expected = $this->vector()['derived']['authorization_endpoint']['custom_domain'];
        $lumo = $this->custom();

        $url = $lumo->auth->authorizationUrl('client_x', 'https://app.example.com/callback', state: 'st', codeChallenge: 'challenge');
        self::assertStringStartsWith($expected . '?response_type=code&client_id=client_x&', $url);
        self::assertStringStartsWith($expected . '?', $lumo->delegation->consentUrl('client_x', 'https://app.example.com/callback'));
        self::assertSame([], $this->fake->requests, 'building a URL sends nothing');
    }

    public function testTheCustomDomainComesFromTheEnvironmentAndWinsOverTheBaseUrl(): void
    {
        $vector = $this->vector();
        $domain = $vector['custom_domain']['custom_domain'];
        putenv('LUMOAUTH_CUSTOM_DOMAIN=' . parse_url($domain, PHP_URL_HOST));
        putenv('LUMOAUTH_URL=' . $vector['platform']['base_url']);
        try {
            $fromEnv = $this->client(orgId: null);
            self::assertSame($domain, $fromEnv->customDomain);
            self::assertSame($domain, $fromEnv->baseUrl, 'the custom domain wins over the base URL');
            $this->fake->queue(200, ['allowed' => true]);
            $fromEnv->abac->check('document', 'read');
            self::assertSame($this->routes()['abac.check']['custom_domain_url'], $this->sentUrl());

            // An argument wins over the environment, and a blank argument means "not set".
            self::assertSame('https://login.example.org', $this->client(customDomain: 'login.example.org')->customDomain);
            self::assertSame($domain, $this->client(customDomain: '  ')->customDomain);

            putenv('LUMOAUTH_CUSTOM_DOMAIN=https://auth.acme.com/orgs/acme-corp');
            try {
                $this->client();
                self::fail('a custom domain with a path was accepted from the environment');
            } catch (LumoAuthConfigError) {
            }
        } finally {
            putenv('LUMOAUTH_CUSTOM_DOMAIN');
            putenv('LUMOAUTH_URL');
        }
        self::assertNull($this->client()->customDomain, 'nothing is left in the environment');
    }

    public function testTheRawRequestTakesThePrefixLessPath(): void
    {
        $domain = $this->vector()['custom_domain']['custom_domain'];
        $ownOrg = $this->vector()['platform']['org_id'];
        $this->fake->queue(200, [])->queue(200, [])->queue(200, [])->queue(200, [])->queue(200, [])->queue(200, []);

        // orgPath() gives the right path in both forms, and needs no organization ID on a custom domain.
        $http = $this->custom()->http();
        self::assertSame('/api/v1/documents', $http->orgPath('/documents'));
        $http->request('GET', $http->orgPath('/documents'));
        self::assertSame($domain . '/api/v1/documents', $this->sentUrl());
        self::assertSame('/orgs/' . $ownOrg . '/api/v1/documents', $this->platform()->http()->orgPath('/documents'));

        // A hand-built path with the segment of the client's own organization still works.
        $own = $this->custom($ownOrg)->http();
        $own->request('GET', '/orgs/' . $ownOrg . '/api/v1/documents', query: ['page' => 2]);
        self::assertSame($domain . '/api/v1/documents?page=2', $this->sentUrl());

        // The segment of another organization is not touched, and nothing is guessed without an organization ID.
        $own->request('GET', '/orgs/other-org/api/v1/documents');
        self::assertSame($domain . '/orgs/other-org/api/v1/documents', $this->sentUrl());
        $http->request('GET', '/orgs/' . $ownOrg . '/api/v1/documents');
        self::assertSame($domain . '/orgs/' . $ownOrg . '/api/v1/documents', $this->sentUrl());

        // A full URL of another server is sent as it is, without the credential of the
        // client. So is every path on the platform host.
        $own->request('GET', 'https://rs.example/orgs/' . $ownOrg . '/api/v1/documents', auth: false);
        self::assertSame('https://rs.example/orgs/' . $ownOrg . '/api/v1/documents', $this->sentUrl());
        $this->platform()->http()->request('GET', '/orgs/' . $ownOrg . '/api/v1/documents');
        self::assertSame($this->vector()['platform']['base_url'] . '/orgs/' . $ownOrg . '/api/v1/documents', $this->sentUrl());
    }

    public function testAAuthSignsAndCallsTheCustomDomain(): void
    {
        if (!function_exists('sodium_crypto_sign_verify_detached')) {
            self::markTestSkipped('ext-sodium is not loaded');
        }
        $routes = $this->routes();
        [$pem] = Signer::generateKeypair();
        $tokenUrl = $routes['aauth.agentToken']['custom_domain_url'];

        // Without an organization ID, and with one: the address is the same.
        foreach ([null, $this->vector()['platform']['org_id']] as $orgId) {
            $aauth = new AAuthClient($pem, $this->custom()->http(), $orgId);
            self::assertSame($tokenUrl, $aauth->tokenUrl());

            $this->fake->queue(200, ['access_token' => 'at']);
            $aauth->refresh('refresh-token', 'RESOURCE_TOKEN', 'AGENT');
            $request = $this->fake->last();
            self::assertSame($tokenUrl, (string) $request->getUri());

            // The signature covers the authority and the path of the custom domain.
            self::assertSame(1, preg_match('/;created=(\d+);nonce="([^"]+)"$/', $request->getHeaderLine('Signature-Input'), $m));
            $base = Signer::signatureBase([
                '@method' => 'POST',
                '@authority' => (string) parse_url($tokenUrl, PHP_URL_HOST),
                '@path' => (string) parse_url($tokenUrl, PHP_URL_PATH),
                'signature-key' => '',
                'content-digest' => $request->getHeaderLine('Content-Digest'),
                'content-type' => 'application/json',
                'authorization' => '',
            ], Signer::signatureParams((int) $m[1], $m[2]));
            $decode = static fn (string $value): string => (string) base64_decode(strtr($value, '-_', '+/'), true);
            self::assertSame(1, preg_match('/^sig1=:(.+):$/', $request->getHeaderLine('Signature'), $signature));
            self::assertTrue(sodium_crypto_sign_verify_detached($decode($signature[1]), $base, $decode($aauth->signer()->publicJwk()['x'])));

            $this->fake->queue(200, $this->vector()['aauth']['issuer_metadata_document_on_the_custom_domain']);
            $aauth->discoverIssuer();
            self::assertSame($routes['aauth.issuerMetadata']['custom_domain_url'], $this->sentUrl());
        }

        // On the platform host nothing changes: the organization's document with an ID, the platform's without.
        $this->fake->queue(200, [])->queue(200, []);
        (new AAuthClient($pem, $this->platform()->http(), $this->vector()['platform']['org_id']))->discoverIssuer();
        self::assertSame($routes['aauth.issuerMetadata']['platform_url'], $this->sentUrl());
        (new AAuthClient($pem, $this->platform(orgId: null)->http()))->discoverIssuer();
        self::assertSame($routes['wellknown.aauthIssuer']['platform_url'], $this->sentUrl());
    }

    public function testTheAAuthIssuerKeepsThePlatformFormOnACustomDomain(): void
    {
        $aauthVector = $this->vector()['aauth'];
        [$pem] = Signer::generateKeypair();
        $domain = $this->vector()['custom_domain']['custom_domain'];
        $ownOrg = $this->vector()['platform']['org_id'];

        // The metadata document is fetched from the address of each form.
        self::assertSame($aauthVector['issuer_metadata_url']['platform'], $this->routes()['aauth.issuerMetadata']['platform_url']);
        self::assertSame($aauthVector['issuer_metadata_url']['custom_domain'], $this->routes()['aauth.issuerMetadata']['custom_domain_url']);

        // On a custom domain the issuer is read from the document, once, with or without an organization ID.
        foreach ([null, $ownOrg] as $orgId) {
            $before = count($this->fake->requests);
            $this->fake->queue(200, $aauthVector['issuer_metadata_document_on_the_custom_domain']);
            $aauth = new AAuthClient($pem, $this->custom($orgId)->http(), $orgId);

            self::assertSame($aauthVector['expected_issuer']['custom_domain'], $aauth->issuer());
            self::assertSame($aauthVector['issuer_metadata_url']['custom_domain'], $this->sentUrl(), 'the document comes from the custom domain');
            self::assertSame($aauthVector['expected_issuer']['custom_domain'], $aauth->issuer());
            self::assertCount($before + 1, $this->fake->requests, 'the issuer is kept after the first call');

            // An AAuth token names this issuer, and an agent addresses it as the audience: never the bare domain.
            self::assertSame($aauthVector['token_with_issuer_accepted_on_a_custom_domain'], $aauth->issuer());
            self::assertNotSame($aauthVector['token_with_issuer_refused_on_a_custom_domain'], $aauth->issuer());
            self::assertNotSame($domain, $aauth->issuer());
            // The OAuth and OpenID Connect issuer of the same client is the bare domain.
            self::assertSame($domain, $this->custom($orgId)->issuer());
            // The requests still go to the custom domain.
            self::assertSame($this->routes()['aauth.agentToken']['custom_domain_url'], $aauth->tokenUrl());
        }

        // On the platform host the issuer is the platform form, and no request is needed.
        $before = count($this->fake->requests);
        self::assertSame($aauthVector['expected_issuer']['platform'], (new AAuthClient($pem, $this->platform()->http()))->issuer());
        self::assertSame($aauthVector['expected_issuer']['platform'], (new AAuthClient($pem, $this->platform(orgId: null)->http(), $ownOrg))->issuer());
        self::assertCount($before, $this->fake->requests);

        // An issuer that the caller gives wins, and nothing is fetched.
        self::assertSame('https://issuer.example/aauth', (new AAuthClient($pem, $this->custom()->http(), null, 'https://issuer.example/aauth/'))->issuer());
        self::assertCount($before, $this->fake->requests);

        // A document without an issuer is an error: the issuer is never guessed from the domain.
        $this->fake->queue(200, ['aauth_version' => '1.0']);
        $this->expectException(LumoAuthError::class);
        (new AAuthClient($pem, $this->custom()->http()))->issuer();
    }

    public function testTheGeneratedClientIsNotConfiguredForACustomDomain(): void
    {
        try {
            $this->custom()->api();
            self::fail('api() gave a configuration for a custom domain');
        } catch (LumoAuthConfigError $e) {
            self::assertStringContainsString('customDomain', $e->getMessage());
        }
    }

    public function testTheIssuerOnThePlatformHostNeedsTheOrganizationId(): void
    {
        $this->expectException(LumoAuthConfigError::class);
        $this->platform(orgId: null)->issuer();
    }
}
