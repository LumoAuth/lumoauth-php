<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthError;
use LumoAuth\LumoAuth;
use LumoAuth\Resource\PoppyGuard;
use LumoAuth\Resource\PoppyVerification;
use LumoAuth\Symfony\LumoAuthBundle;
use LumoAuth\Symfony\Poppy\PoppyRefusalResponse;
use LumoAuth\Symfony\Poppy\PoppyVerificationValueResolver;
use LumoAuth\Symfony\Poppy\RequirePoppySession;
use LumoAuth\Symfony\Poppy\RequirePoppySessionListener;
use LumoAuth\Tests\Support\FakeTransportException;
use LumoAuth\Symfony\Security\LumoAuthAccessTokenHandler;
use LumoAuth\Tests\Support\CustomDomainVector;
use LumoAuth\Tests\Support\PoppyVectors;
use LumoAuth\Tests\Support\RelayAssertions;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\ErrorHandler\ErrorRenderer\HtmlErrorRenderer;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Controller\ArgumentResolver;
use Symfony\Component\HttpKernel\Controller\ControllerResolverInterface;
use Symfony\Component\HttpKernel\Controller\ErrorController;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\EventListener\ErrorListener;
use Symfony\Component\HttpKernel\EventListener\ResponseListener;
use Symfony\Component\HttpKernel\HttpKernel;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * The Symfony bundle with real Symfony components: #[RequirePoppySession] through
 * an HttpKernel (the listener, the value resolver, the relayed response), the
 * bundle's configuration and service definitions, and the access token handler.
 *
 * Symfony is a dev dependency of this monorepo and installs on every PHP version
 * that the SDK supports, so these tests never skip.
 */
final class SymfonyRequirePoppySessionTest extends TestCase
{
    private const ORIGIN = 'https://shop.example.com';
    private const CLIENT_ID = 'client_shop_api';
    private const CLIENT_SECRET = 's3cr3t-of-the-shop-api';

    private PoppyFixtureController $controller;
    /** When set, the client of the test has this custom domain and no organization ID. */
    private ?string $customDomain = null;

    protected function setUp(): void
    {
        parent::setUp();
        $this->controller = new PoppyFixtureController();
        $this->customDomain = null;
    }

    private function lumo(): LumoAuth
    {
        return $this->client(
            orgId: $this->customDomain === null ? 'acme-corp' : null,
            tokenProvider: static fn (): string => 'user-access-token',
            clientId: self::CLIENT_ID,
            clientSecret: self::CLIENT_SECRET,
            customDomain: $this->customDomain,
        );
    }

    /**
     * A container with the bundle's services, compiled. The PSR-18 client is the
     * fake of the test, given through the bundle's own `http_client` option.
     *
     * @param array<string, mixed> $config the `lumoauth` configuration
     */
    private function container(array $config): ContainerBuilder
    {
        $container = $this->builder();
        $container->register('test.psr18')->setSynthetic(true)->setPublic(true);
        (new LumoAuthBundle())->getContainerExtension()->load([$config + ['http_client' => 'test.psr18']], $container);
        foreach ([RequirePoppySessionListener::class, PoppyVerificationValueResolver::class, LumoAuthAccessTokenHandler::class, LumoAuth::class] as $id) {
            $container->getDefinition($id)->setPublic(true);
        }
        // true: the env() defaults of the configuration are read from the environment, as in a running application.
        $container->compile(true);
        $container->set('test.psr18', $this->fake);

        return $container;
    }

    private function builder(): ContainerBuilder
    {
        $container = new ContainerBuilder();
        foreach (['kernel.environment' => 'test', 'kernel.debug' => false, 'kernel.build_dir' => sys_get_temp_dir(), 'kernel.project_dir' => sys_get_temp_dir()] as $name => $value) {
            $container->setParameter($name, $value);
        }

        return $container;
    }

    /**
     * A kernel with the listener and the value resolver, as the bundle registers them.
     *
     * @param RequirePoppySession|null $rule replaces the attributes of the controller, for the vector cases
     */
    private ?\Psr\Log\AbstractLogger $log = null;

    private function kernel(?string $publicOrigin = self::ORIGIN, ?RequirePoppySession $rule = null, bool $errorPage = false): HttpKernel
    {
        $dispatcher = new EventDispatcher();
        if ($rule !== null) {
            $dispatcher->addListener(KernelEvents::CONTROLLER, static function (ControllerEvent $event) use ($rule): void {
                $event->setController($event->getController(), [RequirePoppySession::class => [$rule]]);
            }, 10);
        }
        $this->log ??= new class extends \Psr\Log\AbstractLogger {
            /** @var list<string> */
            public array $lines = [];

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->lines[] = $level . ' ' . str_replace('{error}', (string) ($context['error'] ?? ''), (string) $message);
            }
        };
        $listener = new RequirePoppySessionListener(fn (): LumoAuth => $this->lumo(), $publicOrigin, $this->log);
        $dispatcher->addListener(KernelEvents::CONTROLLER, [$listener, 'onKernelController']);
        // Calls Response::prepare(), as in every Symfony application.
        $dispatcher->addSubscriber(new ResponseListener('UTF-8'));

        $controllers = new class implements ControllerResolverInterface {
            public function getController(Request $request): callable|false
            {
                return $request->attributes->get('_controller');
            }
        };
        $arguments = new ArgumentResolver(null, [new PoppyVerificationValueResolver(), ...ArgumentResolver::getDefaultArgumentValueResolvers()]);
        $kernel = new HttpKernel($dispatcher, $controllers, new RequestStack(), $arguments);
        if ($errorPage) {
            // Symfony's own error path with debug off: the page that a production application shows.
            $dispatcher->addSubscriber(new ErrorListener(new ErrorController($kernel, null, new HtmlErrorRenderer(false)), null, false));
        }

        return $kernel;
    }

    /** @param array<string, string> $server */
    private function request(string $action, string $uri = '/api/orders', string $method = 'GET', array $server = []): Request
    {
        $request = Request::create($uri, $method, server: $server + ['HTTP_POPPY_SESSION' => 'session.jwt', 'HTTP_POPPY_VERSION' => '1.0']);
        $request->attributes->set('_controller', [$this->controller, $action]);

        return $request;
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

    public function testAVerifiedRequestReachesTheActionWithTheResult(): void
    {
        $this->queueVerified();
        $response = $this->kernel()->handle($this->request('catalog', '/api/catalog?page=2'), HttpKernelInterface::MAIN_REQUEST, false);

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['client' => 'https://agent.example/agent.json', 'session' => 4821, 'attribute' => true], json_decode((string) $response->getContent(), true));
        self::assertCount(1, $this->controller->seen);
        self::assertInstanceOf(PoppyVerification::class, $this->controller->seen[0]);
        self::assertTrue($this->controller->seen[0]->active);

        // The attribute of the class applies: no scope, no resource, no replay.
        self::assertEquals((object) [
            'method' => 'GET',
            'url' => 'https://shop.example.com/api/catalog',
            'headers' => (object) ['poppy-session' => 'session.jwt', 'poppy-version' => '1.0'],
        ], $this->sentBody());
        self::assertSame('Basic ' . base64_encode(self::CLIENT_ID . ':' . self::CLIENT_SECRET), $this->fake->last()->getHeaderLine('Authorization'));
        self::assertFalse($this->fake->last()->hasHeader('X-API-Key'));
    }

    public function testTheAttributeOfTheActionReplacesTheAttributeOfTheClass(): void
    {
        $this->queueVerified();
        $this->kernel()->handle($this->request('orders'), HttpKernelInterface::MAIN_REQUEST, false);

        $body = $this->sentBody();
        self::assertSame('orders:read orders:write', $body->required_scope);
        self::assertSame('https://shop.example.com', $body->resource);
        self::assertTrue($body->allow_replay);
    }

    public function testTheUrlComesFromThePublicOriginAndNeverFromTheRequest(): void
    {
        Request::setTrustedProxies(['127.0.0.1'], Request::HEADER_X_FORWARDED_FOR | Request::HEADER_X_FORWARDED_HOST | Request::HEADER_X_FORWARDED_PROTO | Request::HEADER_X_FORWARDED_PORT);
        try {
            $this->queueVerified();
            $request = $this->request('catalog', '/api/orders?x=1', 'POST', [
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
            self::assertSame('evil-forwarded.example', $request->getHost(), 'Symfony itself trusts the forwarded host here');
            self::assertSame('DELETE', $request->getMethod());

            $this->kernel()->handle($request, HttpKernelInterface::MAIN_REQUEST, false);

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

    public function testAnApplicationUnderAPathPrefixSendsTheFullOriginalPath(): void
    {
        $this->queueVerified();
        $request = $this->request('catalog', '/shop/index.php/api/cart?x=1', 'GET', [
            'SCRIPT_FILENAME' => '/srv/app/public/shop/index.php',
            'SCRIPT_NAME' => '/shop/index.php',
        ]);
        self::assertSame('/shop/index.php', $request->getBaseUrl());
        self::assertSame('/api/cart', $request->getPathInfo(), 'the router sees the path without the prefix');

        $this->kernel()->handle($request, HttpKernelInterface::MAIN_REQUEST, false);

        self::assertSame('https://shop.example.com/shop/index.php/api/cart', $this->sentBody()->url);
    }

    public function testEveryRequestCaseOfTheVector(): void
    {
        if (!PoppyVectors::available()) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
        foreach (PoppyVectors::cases('request_cases') as $i => $case) {
            $in = $case['incoming'];
            $options = $case['options'];
            $request = Request::create($in['target'], $in['method']);
            $request->headers->replace();
            foreach ($in['headers'] as [$name, $value]) {
                $request->headers->set($name, $value, false);
            }
            $request->attributes->set('_controller', [$this->controller, 'catalog']);
            $rule = new RequirePoppySession($options['required_scope'] ?? null, $options['resource'] ?? null, $options['allow_replay'] ?? false);

            $this->queueVerified();
            $this->kernel($case['public_origin'], $rule)->handle($request, HttpKernelInterface::MAIN_REQUEST, false);

            self::assertEquals(json_decode(PoppyVectors::json('request_cases', $i, 'expected_body')), $this->sentBody(), $case['name']);
        }
        self::assertCount(count(PoppyVectors::cases('request_cases')), $this->controller->seen);
    }

    public function testEveryRefusalIsRelayedUnchangedAndTheActionDoesNotRun(): void
    {
        if (!PoppyVectors::available()) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
        $refused = 0;
        foreach (PoppyVectors::cases('answer_cases') as $i => $case) {
            if ($case['expect']['outcome'] !== 'refused') {
                continue;
            }
            ++$refused;
            $this->fake->queue(200, PoppyVectors::json('answer_cases', $i, 'answer', 'body'));

            // With catch: true and the ResponseListener, as in a running application.
            $response = $this->kernel()->handle($this->request('orders'));

            self::assertInstanceOf(PoppyRefusalResponse::class, $response, $case['name']);
            RelayAssertions::assertRelayed($case['expect']['relay'], $response, $case['name']);
        }
        self::assertSame(4, $refused);
        self::assertSame([], $this->controller->seen, 'the action never ran');
    }

    private static function assertUnavailable(Response $response, string $name = ''): void
    {
        self::assertSame(503, $response->getStatusCode(), $name);
        self::assertNotInstanceOf(PoppyRefusalResponse::class, $response, $name);
        self::assertSame(['error' => 'temporarily_unavailable', 'error_description' => 'Requests from personal agents cannot be verified right now.'], json_decode((string) $response->getContent(), true), $name);
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'), $name);
        self::assertFalse($response->headers->has('WWW-Authenticate'), $name);
        self::assertFalse($response->headers->has('Retry-After'), $name);
    }

    public function testAnSdkErrorIsAnswered503AndNothingIsRelayed(): void
    {
        if (!PoppyVectors::available()) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
        $errors = 0;
        foreach (PoppyVectors::cases('answer_cases') as $i => $case) {
            if ($case['expect']['outcome'] !== 'error') {
                continue;
            }
            ++$errors;
            $this->fake->queue($case['answer']['status'], PoppyVectors::json('answer_cases', $i, 'answer', 'body'), $case['answer']['headers']);
            $response = $this->kernel()->handle($this->request('orders'), HttpKernelInterface::MAIN_REQUEST, false);
            self::assertUnavailable($response, $case['name']);
            $description = (string) (PoppyVectors::cases('answer_cases')[$i]['answer']['body']['error_description'] ?? 'no-description');
            self::assertStringNotContainsString($description, (string) $response->getContent(), $case['name']);
        }
        self::assertSame(count(array_filter(PoppyVectors::cases('answer_cases'), static fn (array $c): bool => $c['expect']['outcome'] === 'error')), $errors);

        $this->fake->fail(new FakeTransportException('connection refused'));
        $response = $this->kernel()->handle($this->request('orders'), HttpKernelInterface::MAIN_REQUEST, false);
        self::assertUnavailable($response, 'transport failure');
        self::assertStringNotContainsString('connection refused', (string) $response->getContent());
        self::assertSame([], $this->controller->seen, 'the action never ran');
    }

    public function testSymfonyAnswersAnSdkErrorWith503AndLogsTheCause(): void
    {
        $this->fake->queue(403, ['error' => 'insufficient_scope', 'error_description' => 'Add the "poppy:verify" scope to this application to let it verify Session headers.']);
        $response = $this->kernel(errorPage: true)->handle($this->request('orders'));

        self::assertUnavailable($response);
        $page = (string) $response->getContent();
        self::assertStringNotContainsString('poppy:verify', $page);
        self::assertStringNotContainsString('insufficient_scope', $page);
        self::assertStringNotContainsString(self::CLIENT_SECRET, $page);
        self::assertSame([], $this->controller->seen);
        self::assertNotNull($this->log);
        self::assertCount(1, $this->log->lines);
        self::assertStringStartsWith('warning A request of a personal agent could not be verified: ', $this->log->lines[0]);
        self::assertStringContainsString('poppy:verify', $this->log->lines[0], 'the cause is in the log');
    }

    public function testSwitchedOffProtocolIsAnswered503(): void
    {
        // LumoAuth answers 404 not_found while the organization has the protocol off.
        $this->fake->queue(404, ['error' => 'not_found']);
        self::assertUnavailable($this->kernel()->handle($this->request('orders')));
        self::assertSame([], $this->controller->seen);
    }

    public function testAControllerWithoutTheAttributeIsNotTouched(): void
    {
        $open = new OpenFixtureController();
        $request = Request::create('/');
        $request->attributes->set('_controller', [$open, 'home']);
        // Without a public origin too: an application that does not use the feature needs no configuration.
        $response = $this->kernel(null)->handle($request, HttpKernelInterface::MAIN_REQUEST, false);

        self::assertSame('open, no verification', $response->getContent());
        self::assertSame([], $this->fake->requests);
    }

    public function testAMissingPublicOriginFailsClosed(): void
    {
        try {
            $this->kernel(null)->handle($this->request('catalog'), HttpKernelInterface::MAIN_REQUEST, false);
            self::fail('a protected action ran without a public origin');
        } catch (LumoAuthConfigError) {
        }
        self::assertSame([], $this->controller->seen);
        self::assertSame([], $this->fake->requests, 'nothing is sent');

        // A malformed origin is an error as soon as the listener is created.
        $this->expectException(LumoAuthConfigError::class);
        new RequirePoppySessionListener(fn (): LumoAuth => $this->lumo(), 'shop.example.com');
    }

    public function testTheRefusalResponseAddsNothing(): void
    {
        $who = PoppyVerification::fromArray(['active' => false, 'error' => 'account_required', 'response' => ['status' => 401, 'headers' => ['WWW-Authenticate' => 'Bearer scope="orders:read"'], 'body' => null]]);
        $response = PoppyRefusalResponse::from($who)->prepare(Request::create('/api/orders'));

        $headers = $response->headers->allPreserveCase();
        unset($headers['Date']);
        self::assertSame(['WWW-Authenticate' => ['Bearer scope="orders:read"']], $headers, 'no Cache-Control and no Content-Type of Symfony');

        $this->expectException(\LogicException::class);
        PoppyRefusalResponse::from(new PoppyVerification(active: true));
    }

    public function testTheBundleRegistersTheListenerAndTheResolver(): void
    {
        $extension = (new LumoAuthBundle())->getContainerExtension();
        self::assertSame('lumoauth', $extension->getAlias(), 'the root key that the README documents');
        $definitions = $this->builder();
        $extension->load([[]], $definitions);
        self::assertSame(
            [['event' => 'kernel.controller', 'method' => 'onKernelController']],
            $definitions->getDefinition(RequirePoppySessionListener::class)->getTag('kernel.event_listener'),
        );
        self::assertTrue($definitions->getDefinition(PoppyVerificationValueResolver::class)->hasTag('controller.argument_value_resolver'));

        $container = $this->container([
            'url' => 'https://auth.acme.test',
            'org_id' => 'acme-corp',
            'api_key' => 'lk_test',
            'client_id' => self::CLIENT_ID,
            'client_secret' => self::CLIENT_SECRET,
            'poppy' => ['public_origin' => self::ORIGIN . '/'],
        ]);
        self::assertInstanceOf(RequirePoppySessionListener::class, $container->get(RequirePoppySessionListener::class));
        self::assertInstanceOf(PoppyVerificationValueResolver::class, $container->get(PoppyVerificationValueResolver::class));

        // The client of the container is the configured one: its calls go through the http_client service,
        // to the configured URL and organization, with the application's credentials for the poppy namespace.
        $lumo = $container->get(LumoAuth::class);
        self::assertNull($lumo->customDomain);
        $this->fake->queue(200, ['ended' => true]);
        self::assertTrue($lumo->poppy->endSession('https://agent.example/agent.json', 'sid-1'));
        self::assertSame('https://auth.acme.test/orgs/acme-corp/api/v1/poppy/sessions/end', (string) $this->fake->last()->getUri());
        self::assertSame('Basic ' . base64_encode(self::CLIENT_ID . ':' . self::CLIENT_SECRET), $this->fake->last()->getHeaderLine('Authorization'));
        $guard = (new \ReflectionMethod(RequirePoppySessionListener::class, 'guard'))->invoke($container->get(RequirePoppySessionListener::class));
        self::assertSame(self::ORIGIN, $guard->publicOrigin);
    }

    // ── custom domains ───────────────────────────────────────────────────────

    public function testTheBundleConfiguresACustomDomain(): void
    {
        if (!CustomDomainVector::available()) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
        $domain = CustomDomainVector::domain();
        // A custom domain needs no url and no org_id.
        $container = $this->container(['custom_domain' => (string) parse_url($domain, PHP_URL_HOST), 'api_key' => 'lk_test', 'audience' => 'https://api.acme.com']);

        $lumo = $container->get(LumoAuth::class);
        self::assertSame($domain, $lumo->customDomain);
        self::assertSame($domain, $lumo->baseUrl);
        self::assertSame($domain, $lumo->issuer());

        // The access token handler of the security component reads the keys of the custom domain,
        // and the issuer of an accepted token is the bare domain.
        $key = \LumoAuth\Jose\SigningKey::generate('ES256', 'key-1');
        $this->fake
            ->queue(200, ['issuer' => $domain, 'jwks_uri' => $domain . '/api/v1/.well-known/jwks.json'])
            ->queue(200, $key->jwks());
        $token = \LumoAuth\Jose\Jws::sign(['typ' => 'at+jwt'], ['iss' => $domain, 'aud' => 'https://api.acme.com', 'sub' => '0193a5c2-7d1e-7c7a-9a52-3f0f2b6c9e11', 'exp' => time() + 300], $key);
        $badge = $container->get(LumoAuthAccessTokenHandler::class)->getUserBadgeFrom($token);
        self::assertSame('0193a5c2-7d1e-7c7a-9a52-3f0f2b6c9e11', $badge->getUserIdentifier());
        foreach ($this->fake->requests as $request) {
            self::assertStringStartsWith($domain . '/api/v1/.well-known/', (string) $request->getUri());
        }

        // With url and org_id set too, the custom domain wins and the organization is never in a path.
        $both = $this->container(['custom_domain' => $domain, 'url' => 'https://app.lumoauth.dev', 'org_id' => CustomDomainVector::orgId()])->get(LumoAuth::class);
        $this->fake->queue(200, ['allowed' => true]);
        $both->abac->check('document', 'read');
        self::assertSame(CustomDomainVector::url('abac.check'), (string) $this->fake->last()->getUri());

        // A value with a path is a configuration error when the client is created.
        $this->expectException(LumoAuthConfigError::class);
        $this->container(['custom_domain' => $domain . '/orgs/' . CustomDomainVector::orgId()])->get(LumoAuth::class);
    }

    public function testOnACustomDomainTheVerificationCallHasNoOrganizationSegment(): void
    {
        if (!CustomDomainVector::available()) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
        $this->customDomain = CustomDomainVector::domain();
        $this->queueVerified();
        $response = $this->kernel()->handle($this->request('catalog', '/api/catalog'), HttpKernelInterface::MAIN_REQUEST, false);

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(CustomDomainVector::url('poppy.verifyRequest'), (string) $this->fake->last()->getUri());
        self::assertSame('Basic ' . base64_encode(self::CLIENT_ID . ':' . self::CLIENT_SECRET), $this->fake->last()->getHeaderLine('Authorization'));
        // The address of the personal agent's request is still the public origin of the application.
        self::assertSame(self::ORIGIN . '/api/catalog', $this->sentBody()->url);
    }
}

/** A controller that personal agents call. The attribute of the class covers every action. */
#[RequirePoppySession]
final class PoppyFixtureController
{
    /** @var list<PoppyVerification> */
    public array $seen = [];

    public function catalog(PoppyVerification $who, Request $request): Response
    {
        $this->seen[] = $who;

        return new JsonResponse([
            'client' => $who->clientId,
            'session' => $who->session?->id,
            'attribute' => $request->attributes->get(PoppyGuard::REQUEST_ATTRIBUTE) === $who,
        ]);
    }

    #[RequirePoppySession(['orders:read', 'orders:write'], resource: 'https://shop.example.com', allowReplay: true)]
    public function orders(PoppyVerification $who): Response
    {
        $this->seen[] = $who;

        return new JsonResponse(['orders' => []]);
    }
}

final class OpenFixtureController
{
    public function home(?PoppyVerification $who = null): Response
    {
        return new Response($who === null ? 'open, no verification' : 'verified');
    }
}
