<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use Illuminate\Config\Repository;
use Illuminate\Container\Container;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Contracts\Routing\ResponseFactory as ResponseFactoryContract;
use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Exceptions\Handler;
use Illuminate\Http\Request;
use Illuminate\Routing\Redirector;
use Illuminate\Routing\ResponseFactory;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Facade;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Laravel\Http\Middleware\RequirePoppySession;
use LumoAuth\Laravel\Http\PoppyRefusalResponse;
use LumoAuth\Laravel\LumoAuthServiceProvider;
use LumoAuth\LumoAuth;
use LumoAuth\Resource\PoppyVerification;
use LumoAuth\Tests\Support\FakeTransportException;
use LumoAuth\Tests\Support\CustomDomainVector;
use LumoAuth\Tests\Support\PoppyVectors;
use LumoAuth\Tests\Support\RelayAssertions;
use Psr\Log\NullLogger;
use Symfony\Component\HttpFoundation\Response;

/**
 * The `lumoauth.poppy` route middleware.
 *
 * The first two tests need no framework. The others run the middleware through a
 * real Laravel application, router and service provider. Laravel is a dev
 * dependency of this monorepo. Laravel 11 and 12 need PHP 8.2, so on PHP 8.1 the
 * dependency is removed before the installation, and those tests skip there.
 */
final class LaravelRequirePoppySessionTest extends TestCase
{
    private const ORIGIN = 'https://shop.example.com';
    private const CLIENT_ID = 'client_shop_api';
    private const CLIENT_SECRET = 's3cr3t-of-the-shop-api';

    /** @var list<PoppyVerification|null> what the route saw, one entry for each time it ran */
    private array $seen = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->seen = [];
    }

    protected function tearDown(): void
    {
        if (class_exists(Application::class)) {
            Facade::clearResolvedInstances();
            Facade::setFacadeApplication(null);
            Container::setInstance(null);
        }
        parent::tearDown();
    }

    // ── no framework needed ──────────────────────────────────────────────────

    public function testTheMiddlewareParametersGiveTheOptions(): void
    {
        self::assertSame(['requiredScope' => [], 'resource' => null, 'allowReplay' => false], RequirePoppySession::options([]));
        self::assertSame(['requiredScope' => ['orders:read'], 'resource' => null, 'allowReplay' => false], RequirePoppySession::options(['orders:read']));
        self::assertSame(
            ['requiredScope' => ['orders:read', 'orders:write'], 'resource' => 'https://mcp.shop.example.com/mcp', 'allowReplay' => true],
            RequirePoppySession::options(['orders:read', ' orders:write', 'resource=https://mcp.shop.example.com/mcp', 'allow_replay', '']),
        );
    }

    public function testUsingBuildsTheMiddlewareString(): void
    {
        $class = RequirePoppySession::class;
        self::assertSame($class, RequirePoppySession::using());
        self::assertSame($class, RequirePoppySession::using('', null, false));
        self::assertSame($class . ':orders:read', RequirePoppySession::using('orders:read'));
        self::assertSame($class . ':orders:read,orders:write', RequirePoppySession::using('orders:read orders:write'));

        $middleware = RequirePoppySession::using(['orders:read', 'orders:write'], resource: 'https://mcp.shop.example.com/mcp', allowReplay: true);
        self::assertSame($class . ':orders:read,orders:write,resource=https://mcp.shop.example.com/mcp,allow_replay', $middleware);
        // Laravel splits the name from the parameters at the first colon, and the parameters at commas.
        [, $parameters] = explode(':', $middleware, 2);
        self::assertSame(
            ['requiredScope' => ['orders:read', 'orders:write'], 'resource' => 'https://mcp.shop.example.com/mcp', 'allowReplay' => true],
            RequirePoppySession::options(explode(',', $parameters)),
        );

        $this->expectException(LumoAuthValidationError::class);
        RequirePoppySession::using('orders:read,orders:write');
    }

    // ── through a real Laravel application ───────────────────────────────────

    private function needLaravel(): void
    {
        if (class_exists(Application::class) && class_exists(Router::class)) {
            return;
        }
        if (PHP_VERSION_ID < 80200) {
            self::markTestSkipped('Laravel cannot be installed on PHP ' . PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . ': Laravel 11 and 12 need PHP 8.2, and Composer blocks Laravel 10 because of security advisories.');
        }
        self::fail('laravel/framework is not installed. Run composer install.');
    }

    private function lumo(?string $customDomain = null): LumoAuth
    {
        return $this->client(
            orgId: $customDomain === null ? 'acme-corp' : null,
            tokenProvider: static fn (): string => 'user-access-token',
            clientId: self::CLIENT_ID,
            clientSecret: self::CLIENT_SECRET,
            customDomain: $customDomain,
        );
    }

    /** An application with the package's service provider, and the client replaced by one with a fake transport. */
    private function app(?string $publicOrigin = self::ORIGIN, bool $fakeClient = true): Application
    {
        $app = new Application(sys_get_temp_dir() . '/lumoauth-laravel-test');
        $app->instance('config', new Repository([
            'app' => ['debug' => false],
            'lumoauth' => [
                'url' => 'https://auth.acme.test',
                'org_id' => 'acme-corp',
                'api_key' => 'lk_test',
                'client_id' => self::CLIENT_ID,
                'client_secret' => self::CLIENT_SECRET,
                'poppy' => ['public_origin' => $publicOrigin],
            ],
        ]));
        $app->instance('log', new NullLogger());
        Facade::setFacadeApplication($app);
        $app->register(LumoAuthServiceProvider::class);
        if ($fakeClient) {
            $app->instance(LumoAuth::class, $this->lumo());
        }
        $app->boot();

        return $app;
    }

    /** The action of every test route: it records the result that the middleware stored on the request. */
    private function action(): \Closure
    {
        return function (Request $request): array {
            $who = RequirePoppySession::verification($request);
            $this->seen[] = $who;

            return ['client' => $who?->clientId, 'session' => $who?->session?->id];
        };
    }

    private function dispatch(Application $app, Request $request): Response
    {
        $app->instance('request', $request);

        return $app->make('router')->dispatch($request);
    }

    /** @param array<string, string> $server */
    private function request(string $uri = '/api/orders', string $method = 'GET', array $server = []): Request
    {
        return Request::create($uri, $method, server: $server + ['HTTP_POPPY_SESSION' => 'session.jwt', 'HTTP_POPPY_VERSION' => '1.0']);
    }

    private function queueVerified(): void
    {
        $this->fake->queue(200, [
            'active' => true,
            'client_id' => 'https://agent.example/agent.json',
            'client_name' => 'Example Agent',
            'user_id' => 'usr_Q7c1vK',
            'agent_id' => null,
            'session' => ['id' => 4821, 'sid' => 'Yx2b7Qd_Kp8mR3vT1nWc4A', 'new' => true, 'started_at' => '2026-11-26T10:15:00+00:00'],
            'signed_in' => false,
            'account' => null,
            'version' => '1.0',
            'extensions' => new \stdClass(),
        ]);
    }

    private function sentBody(): mixed
    {
        return json_decode((string) $this->fake->last()->getBody(), false, 512, JSON_THROW_ON_ERROR);
    }

    public function testTheServiceProviderRegistersTheMiddlewareAndTheCredentials(): void
    {
        $this->needLaravel();
        putenv('LUMOAUTH_POPPY_PUBLIC_ORIGIN=https://from-env.example.com');
        try {
            $app = new Application(sys_get_temp_dir() . '/lumoauth-laravel-test');
            // A configuration file that was published before this feature: it has no client_id and no poppy key.
            $app->instance('config', new Repository(['lumoauth' => ['url' => 'https://auth.acme.test', 'org_id' => 'acme-corp']]));
            $app->register(LumoAuthServiceProvider::class);
            $app->boot();

            self::assertSame(RequirePoppySession::class, $app->make('router')->getMiddleware()['lumoauth.poppy']);
            self::assertSame('https://from-env.example.com', $app->make('config')->get('lumoauth.poppy.public_origin'));
            self::assertArrayHasKey('client_secret', $app->make('config')->get('lumoauth'));
        } finally {
            putenv('LUMOAUTH_POPPY_PUBLIC_ORIGIN');
        }

        $poppy = $this->app(fakeClient: false)->make(LumoAuth::class)->poppy;
        self::assertSame(self::CLIENT_ID, (new \ReflectionProperty($poppy, 'clientId'))->getValue($poppy));
        self::assertSame(self::CLIENT_SECRET, (new \ReflectionProperty($poppy, 'clientSecret'))->getValue($poppy));
    }

    public function testAVerifiedRequestReachesTheRouteWithTheResult(): void
    {
        $this->needLaravel();
        $app = $this->app();
        $app->make('router')->get('/api/orders', $this->action())->middleware('lumoauth.poppy:orders:read');

        $this->queueVerified();
        $response = $this->dispatch($app, $this->request('/api/orders?page=2'));

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['client' => 'https://agent.example/agent.json', 'session' => 4821], json_decode((string) $response->getContent(), true));
        self::assertCount(1, $this->seen);
        self::assertInstanceOf(PoppyVerification::class, $this->seen[0]);
        self::assertEquals((object) [
            'method' => 'GET',
            'url' => 'https://shop.example.com/api/orders',
            'headers' => (object) ['poppy-session' => 'session.jwt', 'poppy-version' => '1.0'],
            'required_scope' => 'orders:read',
        ], $this->sentBody());
        self::assertSame('Basic ' . base64_encode(self::CLIENT_ID . ':' . self::CLIENT_SECRET), $this->fake->last()->getHeaderLine('Authorization'));
        self::assertFalse($this->fake->last()->hasHeader('X-API-Key'));
        self::assertNull(RequirePoppySession::verification(Request::create('/')), 'null on a request that the middleware did not see');
    }

    public function testTheUrlComesFromThePublicOriginAndNeverFromTheRequest(): void
    {
        $this->needLaravel();
        $app = $this->app();
        $app->make('router')->delete('/api/orders', $this->action())->middleware('lumoauth.poppy');
        $app->make('router')->post('/api/orders', $this->action())->middleware('lumoauth.poppy');

        Request::setTrustedProxies(['127.0.0.1'], Request::HEADER_X_FORWARDED_FOR | Request::HEADER_X_FORWARDED_HOST | Request::HEADER_X_FORWARDED_PROTO | Request::HEADER_X_FORWARDED_PORT);
        try {
            $this->queueVerified();
            $request = $this->request('/api/orders?x=1', 'POST', [
                'HTTP_HOST' => 'evil.example',
                'HTTP_X_FORWARDED_HOST' => 'evil-forwarded.example',
                'HTTP_X_FORWARDED_PROTO' => 'http',
                'HTTP_X_FORWARDED_PORT' => '8080',
                'HTTP_FORWARDED' => 'host=evil.example;proto=http',
                'HTTP_X_HTTP_METHOD_OVERRIDE' => 'DELETE',
                'HTTP_AUTHORIZATION' => 'DPoP access.token',
                'HTTP_DPOP' => 'dpop.proof',
                'HTTP_COOKIE' => 'sid=abc',
                'HTTP_X_API_KEY' => 'must-not-leave',
            ]);
            self::assertSame('evil-forwarded.example', $request->getHost(), 'Laravel itself trusts the forwarded host here');

            $this->dispatch($app, $request);

            self::assertEquals((object) [
                'method' => 'POST',
                'url' => 'https://shop.example.com/api/orders',
                'headers' => (object) [
                    'poppy-session' => 'session.jwt',
                    'poppy-version' => '1.0',
                    'authorization' => 'DPoP access.token',
                    'dpop' => 'dpop.proof',
                ],
            ], $this->sentBody());
            self::assertStringNotContainsString('evil', (string) $this->fake->last()->getBody());
        } finally {
            Request::setTrustedProxies([], Request::HEADER_X_FORWARDED_FOR);
        }
    }

    public function testAPrefixedRouteSendsTheFullOriginalPath(): void
    {
        $this->needLaravel();
        $app = $this->app();
        $router = $app->make('router');
        $router->prefix('shop/api')->group(function (Router $router): void {
            $router->get('cart', $this->action())->middleware('lumoauth.poppy');
        });

        // A route group with a prefix.
        $this->queueVerified();
        $this->dispatch($app, $this->request('/shop/api/cart?x=1'));
        self::assertSame('https://shop.example.com/shop/api/cart', $this->sentBody()->url);

        // The whole application under a path prefix: the router sees only the rest of the path.
        $this->queueVerified();
        $request = $this->request('/store/index.php/shop/api/cart?x=1', 'GET', ['SCRIPT_FILENAME' => '/srv/app/public/store/index.php', 'SCRIPT_NAME' => '/store/index.php']);
        self::assertSame('/shop/api/cart', $request->getPathInfo());
        $this->dispatch($app, $request);
        self::assertSame('https://shop.example.com/store/index.php/shop/api/cart', $this->sentBody()->url);
        self::assertCount(2, $this->seen);
    }

    public function testEveryRequestCaseOfTheVector(): void
    {
        $this->needLaravel();
        if (!PoppyVectors::available()) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
        foreach (PoppyVectors::cases('request_cases') as $i => $case) {
            $in = $case['incoming'];
            $options = $case['options'];
            $app = $this->app($case['public_origin']);
            $app->make('router')->any('{path?}', $this->action())->where('path', '.*')
                ->middleware(RequirePoppySession::using($options['required_scope'] ?? null, $options['resource'] ?? null, $options['allow_replay'] ?? false));

            $request = Request::create($in['target'], $in['method']);
            $request->headers->replace();
            foreach ($in['headers'] as [$name, $value]) {
                $request->headers->set($name, $value, false);
            }
            $this->queueVerified();
            $this->dispatch($app, $request);

            self::assertEquals(json_decode(PoppyVectors::json('request_cases', $i, 'expected_body')), $this->sentBody(), $case['name']);
        }
        self::assertCount(count(PoppyVectors::cases('request_cases')), $this->seen);
    }

    public function testEveryRefusalIsRelayedUnchangedAndTheRouteDoesNotRun(): void
    {
        $this->needLaravel();
        if (!PoppyVectors::available()) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
        $app = $this->app();
        $app->make('router')->get('/api/orders', $this->action())->middleware('lumoauth.poppy:orders:read,orders:write');
        $refused = 0;
        foreach (PoppyVectors::cases('answer_cases') as $i => $case) {
            if ($case['expect']['outcome'] !== 'refused') {
                continue;
            }
            ++$refused;
            $this->fake->queue(200, PoppyVectors::json('answer_cases', $i, 'answer', 'body'));

            // The router prepares the response, as in a running application.
            $response = $this->dispatch($app, $this->request());

            self::assertInstanceOf(PoppyRefusalResponse::class, $response, $case['name']);
            RelayAssertions::assertRelayed($case['expect']['relay'], $response, $case['name']);
        }
        self::assertSame(4, $refused);
        self::assertSame([], $this->seen, 'the route never ran');
    }

    private static function assertUnavailable(Response $response, string $name = ''): void
    {
        self::assertSame(503, $response->getStatusCode(), $name);
        self::assertNotInstanceOf(PoppyRefusalResponse::class, $response, $name);
        self::assertSame(['error' => 'temporarily_unavailable', 'error_description' => 'Requests from personal agents cannot be verified right now.'], json_decode((string) $response->getContent(), true), $name);
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'), $name);
        self::assertFalse($response->headers->has('WWW-Authenticate'), $name);
    }

    public function testAnSdkErrorIsAnswered503AndNothingIsRelayed(): void
    {
        $this->needLaravel();
        if (!PoppyVectors::available()) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
        $app = $this->app();
        $app->make('router')->get('/api/orders', $this->action())->middleware('lumoauth.poppy:orders:read');
        $errors = 0;
        foreach (PoppyVectors::cases('answer_cases') as $i => $case) {
            if ($case['expect']['outcome'] !== 'error') {
                continue;
            }
            ++$errors;
            $this->fake->queue($case['answer']['status'], PoppyVectors::json('answer_cases', $i, 'answer', 'body'), $case['answer']['headers']);
            self::assertUnavailable($this->dispatch($app, $this->request()), $case['name']);
        }
        self::assertSame(count(array_filter(PoppyVectors::cases('answer_cases'), static fn (array $c): bool => $c['expect']['outcome'] === 'error')), $errors);

        $this->fake->fail(new FakeTransportException('connection refused'));
        $response = $this->dispatch($app, $this->request());
        self::assertUnavailable($response, 'transport failure');
        self::assertStringNotContainsString('connection refused', (string) $response->getContent());
        self::assertSame([], $this->seen, 'the route never ran');
    }

    public function testLaravelAnswersAnSdkErrorWith503(): void
    {
        $this->needLaravel();
        $app = $this->app();
        // Laravel's own exception handler with debug off: what a production application answers.
        $app->singleton(ExceptionHandler::class, Handler::class);
        // The handler builds its JSON answer with the response factory, which needs a view factory to exist.
        $app->instance(ResponseFactoryContract::class, new ResponseFactory($this->createStub(ViewFactory::class), $this->createStub(Redirector::class)));
        $app->make('router')->get('/api/orders', $this->action())->middleware('lumoauth.poppy:orders:read');

        $this->fake->queue(403, ['error' => 'insufficient_scope', 'error_description' => 'Add the "poppy:verify" scope to this application to let it verify Session headers.']);
        $response = $this->dispatch($app, $this->request('/api/orders', 'GET', ['HTTP_ACCEPT' => 'application/json']));

        self::assertUnavailable($response);
        self::assertStringNotContainsString('poppy:verify', (string) $response->getContent());
        self::assertSame([], $this->seen);
    }

    public function testAMissingPublicOriginFailsClosed(): void
    {
        $this->needLaravel();
        foreach ([null, '', 'shop.example.com'] as $origin) {
            $app = $this->app($origin);
            $app->make('router')->get('/api/orders', $this->action())->middleware('lumoauth.poppy');
            try {
                $this->dispatch($app, $this->request());
                self::fail('a protected route ran without a valid public origin');
            } catch (LumoAuthConfigError) {
            }
        }
        self::assertSame([], $this->seen);
        self::assertSame([], $this->fake->requests, 'nothing is sent');
    }

    // ── custom domains ───────────────────────────────────────────────────────

    public function testTheServiceProviderConfiguresACustomDomain(): void
    {
        $this->needLaravel();
        if (!CustomDomainVector::available()) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
        $domain = CustomDomainVector::domain();

        // From the environment, through the package's own configuration file: no url and no org_id.
        putenv('LUMOAUTH_CUSTOM_DOMAIN=' . parse_url($domain, PHP_URL_HOST));
        try {
            $app = new Application(sys_get_temp_dir() . '/lumoauth-laravel-test');
            $app->instance('config', new Repository([]));
            $app->register(LumoAuthServiceProvider::class);
            $app->boot();
            self::assertSame(parse_url($domain, PHP_URL_HOST), $app->make('config')->get('lumoauth.custom_domain'));
            $lumo = $app->make(LumoAuth::class);
            self::assertSame($domain, $lumo->customDomain);
            self::assertSame($domain, $lumo->baseUrl);
            self::assertSame($domain, $lumo->issuer());
        } finally {
            putenv('LUMOAUTH_CUSTOM_DOMAIN');
        }

        // A value with a path is a configuration error when the client is created.
        $app = new Application(sys_get_temp_dir() . '/lumoauth-laravel-test');
        $app->instance('config', new Repository(['lumoauth' => ['custom_domain' => $domain . '/orgs/' . CustomDomainVector::orgId()]]));
        $app->register(LumoAuthServiceProvider::class);
        $this->expectException(LumoAuthConfigError::class);
        $app->make(LumoAuth::class);
    }

    public function testOnACustomDomainTheVerificationCallHasNoOrganizationSegment(): void
    {
        $this->needLaravel();
        if (!CustomDomainVector::available()) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
        $app = $this->app();
        $app->instance(LumoAuth::class, $this->lumo(CustomDomainVector::domain()));
        $app->make('router')->get('/api/orders', $this->action())->middleware('lumoauth.poppy:orders:read');

        $this->queueVerified();
        $response = $this->dispatch($app, $this->request('/api/orders'));

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(CustomDomainVector::url('poppy.verifyRequest'), (string) $this->fake->last()->getUri());
        self::assertSame('Basic ' . base64_encode(self::CLIENT_ID . ':' . self::CLIENT_SECRET), $this->fake->last()->getHeaderLine('Authorization'));
        // The address of the personal agent's request is still the public origin of the application.
        self::assertSame(self::ORIGIN . '/api/orders', $this->sentBody()->url);
    }
}
