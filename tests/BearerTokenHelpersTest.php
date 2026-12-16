<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use Illuminate\Auth\AuthServiceProvider;
use Illuminate\Config\Repository;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthAuthenticationError;
use LumoAuth\Error\LumoAuthTokenError;
use LumoAuth\Jose\Jws;
use LumoAuth\Jose\SigningKey;
use LumoAuth\Laravel\Auth\LumoAuthUser as LaravelUser;
use LumoAuth\Laravel\LumoAuthServiceProvider;
use LumoAuth\LumoAuth;
use LumoAuth\Resource\AccessTokenCheck;
use LumoAuth\Symfony\Security\LumoAuthAccessTokenHandler;
use LumoAuth\Symfony\Security\LumoAuthEntryPoint;
use LumoAuth\Symfony\Security\LumoAuthPermissionVoter;
use LumoAuth\Symfony\Security\LumoAuthUser;
use LumoAuth\Symfony\Security\LumoAuthUserProvider;
use LumoAuth\Tests\Support\FakeTransportException;
use Psr\Log\NullLogger;
use Symfony\Component\HttpFoundation\Request as SymfonyRequest;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;

/** Bearer tokens in APIs: the core check, the Laravel guard and middleware, the Symfony helpers (PHP-4). */
final class BearerTokenHelpersTest extends TestCase
{
    private const SUB = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b';
    private const API = 'https://api.example.com';

    /** A JWT-shaped token; LumoAuth (the fake userinfo) decides whether it is valid. */
    private static function jwt(array $claims): string
    {
        $part = static fn (array $v): string => rtrim(strtr(base64_encode(json_encode($v, JSON_UNESCAPED_SLASHES)), '+/', '-_'), '=');

        return $part(['typ' => 'at+jwt', 'alg' => 'RS256']) . '.' . $part($claims) . '.c2ln';
    }

    private function userinfo(): void
    {
        $this->fake->queue(200, ['sub' => self::SUB, 'email' => 'maya@example.com']);
    }

    private const ISSUER = 'https://auth.acme.test/orgs/acme-corp/api/v1';
    private static ?SigningKey $key = null;

    private static function key(): SigningKey
    {
        return self::$key ??= SigningKey::generate('RS256', 'acme-corp-rs256-1');
    }

    /** An access token signed by the organization's key (local verification). @param array<string, mixed> $claims */
    private static function signed(array $claims, ?SigningKey $key = null): string
    {
        return Jws::sign(['typ' => 'at+jwt'], $claims + ['iss' => self::ISSUER, 'sub' => self::SUB, 'exp' => time() + 300, 'scope' => 'documents:read'], $key ?? self::key());
    }

    /** The discovery document and the key set, as a verifier fetches them once. */
    private function keys(): void
    {
        $this->fake
            ->queue(200, ['issuer' => self::ISSUER, 'jwks_uri' => self::ISSUER . '/.well-known/jwks.json'])
            ->queue(200, self::key()->jwks());
    }

    // ── Core ─────────────────────────────────────────────────────────────────

    public function testTheCheckAsksUserinfoWithTheToken(): void
    {
        $this->userinfo();
        $claims = (new AccessTokenCheck($this->client()))->check('opaque-token');
        self::assertSame(self::SUB, $claims['sub']);
        self::assertSame('Bearer opaque-token', $this->fake->last()->getHeaderLine('Authorization'));
        self::assertStringEndsWith('/orgs/acme-corp/api/v1/oauth/userinfo', (string) $this->fake->last()->getUri());
    }

    public function testWithAnAudienceTheTokenIsVerifiedLocally(): void
    {
        $this->keys();
        $check = new AccessTokenCheck($this->client(), self::API);
        self::assertTrue($check->verifiesLocally());
        foreach ([self::API, ['other', self::API]] as $aud) {
            $claims = $check->check(self::signed(['aud' => $aud]));
            self::assertSame(self::SUB, $claims['sub']);
            self::assertSame('documents:read', $claims['scope'], 'the claims are the token\'s');
        }
        self::assertCount(2, $this->fake->requests, 'only the discovery document and the keys, no userinfo');
        $cases = [
            'another API' => [self::signed(['aud' => 'client_spa']), 'TOKEN_WRONG_AUDIENCE'],
            'a trailing slash is another resource' => [self::signed(['aud' => self::API . '/']), 'TOKEN_WRONG_AUDIENCE'],
            'no aud' => [self::signed([]), 'TOKEN_WRONG_AUDIENCE'],
            'opaque' => ['opaque-token', 'TOKEN_MALFORMED'],
            'unsigned shape' => [self::jwt(['sub' => self::SUB, 'aud' => self::API]), 'TOKEN_BAD_SIGNATURE'],
            'another key' => [self::signed(['aud' => self::API], SigningKey::generate('RS256', 'acme-corp-rs256-1')), 'TOKEN_BAD_SIGNATURE'],
            'expired' => [self::signed(['aud' => self::API, 'exp' => time() - 120]), 'TOKEN_EXPIRED'],
        ];
        foreach ($cases as $name => [$token, $code]) {
            try {
                $check->check($token);
                self::fail("$name was accepted");
            } catch (LumoAuthTokenError $e) {
                self::assertSame($code, $e->errorCode, $name);
            }
        }
        self::assertCount(2, $this->fake->requests, 'nothing more was fetched');
    }

    public function testARefusedTokenIsAnAuthenticationError(): void
    {
        $this->fake->queue(401, ['error' => 'invalid_token', 'error_description' => 'Token expired']);
        $this->expectException(LumoAuthAuthenticationError::class);
        (new AccessTokenCheck($this->client()))->check('expired');
    }

    public function testTheChallengeFollowsRfc6750(): void
    {
        self::assertSame('Bearer realm="api"', AccessTokenCheck::challenge());
        self::assertSame('Bearer realm="api", error="invalid_token", error_description="The \"token\" is bad."', AccessTokenCheck::challenge('invalid_token', 'The "token" is bad.'));
        self::assertSame([self::API], AccessTokenCheck::audienceOf(self::jwt(['aud' => self::API])));
        self::assertNull(AccessTokenCheck::audienceOf('opaque'));
    }

    // ── Laravel ──────────────────────────────────────────────────────────────

    private function laravel(?string $audience = null): Application
    {
        $this->needLaravel();
        $app = new Application(sys_get_temp_dir() . '/lumoauth-laravel-test');
        $app->instance('config', new Repository([
            'app' => ['debug' => false],
            'auth' => ['defaults' => ['guard' => 'lumoauth'], 'guards' => []],
            'lumoauth' => ['url' => 'https://auth.acme.test', 'org_id' => 'acme-corp', 'api_key' => 'lk_test', 'audience' => $audience],
        ]));
        $app->instance('log', new NullLogger());
        Facade::setFacadeApplication($app);
        $app->register(AuthServiceProvider::class);
        $app->register(LumoAuthServiceProvider::class);
        $app->instance(LumoAuth::class, $this->client());
        $app->boot();
        $router = $app->make('router');
        $router->get('/api/me', static fn (Request $r): array => ['sub' => $r->user()->sub(), 'lumoauth_sub' => $r->user()->lumoauth_sub])->middleware('lumoauth.auth');
        $router->put('/api/documents/{id}', static fn (string $id): array => ['saved' => $id])->middleware(['lumoauth.auth', 'lumoauth.permission:documents.edit']);

        return $app;
    }

    private function dispatch(Application $app, string $uri, string $method = 'GET', ?string $token = null): Response
    {
        $request = Request::create($uri, $method, server: $token === null ? [] : ['HTTP_AUTHORIZATION' => 'Bearer ' . $token]);
        $app->instance('request', $request);

        return $app->make('router')->dispatch($request);
    }

    public function testLaravelWithoutATokenAnswers401WithTheChallenge(): void
    {
        $response = $this->dispatch($this->laravel(), '/api/me');
        self::assertSame(401, $response->getStatusCode());
        self::assertSame('Bearer realm="api"', $response->headers->get('WWW-Authenticate'));
        self::assertSame([], $this->fake->requests, 'LumoAuth is not asked');
    }

    public function testLaravelRefusedTokenAnswers401InvalidToken(): void
    {
        $this->fake->queue(401, ['error' => 'invalid_token']);
        $response = $this->dispatch($this->laravel(), '/api/me', token: 'expired');
        self::assertSame(401, $response->getStatusCode());
        self::assertSame('Bearer realm="api", error="invalid_token", error_description="The access token is not valid."', $response->headers->get('WWW-Authenticate'));
    }

    public function testLaravelValidTokenGivesTheUserAndThePermissionCheck(): void
    {
        $app = $this->laravel();
        $this->userinfo();
        $response = $this->dispatch($app, '/api/me', token: 'good');
        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['sub' => self::SUB, 'lumoauth_sub' => self::SUB], json_decode((string) $response->getContent(), true));
        self::assertInstanceOf(LaravelUser::class, $app->make('auth')->guard('lumoauth')->user());

        // lumoauth.permission asks about the sub of the token, with the API key.
        $this->userinfo();
        $this->fake->queue(200, ['allowed' => true]);
        $response = $this->dispatch($app, '/api/documents/7', 'PUT', 'good');
        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['permissions' => ['documents.edit'], 'subject' => ['type' => 'user', 'id' => self::SUB]], $this->fake->lastJson());

        $this->userinfo();
        $this->fake->queue(200, ['allowed' => false]);
        try {
            $this->dispatch($app, '/api/documents/7', 'PUT', 'good');
            self::fail('a missing permission was allowed');
        } catch (\Symfony\Component\HttpKernel\Exception\HttpException $e) {
            self::assertSame(403, $e->getStatusCode()); // Laravel renders it as 403
        }
    }

    public function testLaravelVerifiesLocallyWhenTheAudienceIsSet(): void
    {
        $app = $this->laravel(self::API);
        $this->keys();
        self::assertSame(200, $this->dispatch($app, '/api/me', token: self::signed(['aud' => self::API]))->getStatusCode());
        $response = $this->dispatch($app, '/api/me', token: self::signed(['aud' => 'https://other.example.com']));
        self::assertSame(401, $response->getStatusCode());
        self::assertStringContainsString('error_description="The access token is for another API."', (string) $response->headers->get('WWW-Authenticate'));
        self::assertCount(2, $this->fake->requests, 'one check per application: the keys are fetched once');

        // A DPoP-bound token: the DPoP scheme and a proof of the request.
        $dpop = DpopProofSigner::generate();
        $bound = self::signed(['aud' => self::API, 'cnf' => ['jkt' => $dpop->thumbprint()]]);
        $request = static fn (?string $proof, string $scheme = 'DPoP'): Request => Request::create('http://localhost/api/me', 'GET', server: array_filter([
            'HTTP_AUTHORIZATION' => $scheme . ' ' . $bound,
            'HTTP_DPOP' => $proof,
        ]));
        $ok = $request($dpop->createProof('GET', 'http://localhost/api/me', $bound));
        $app->instance('request', $ok);
        self::assertSame(200, $app->make('router')->dispatch($ok)->getStatusCode());
        foreach (['no proof' => $request(null), 'Bearer scheme' => $request($dpop->createProof('GET', 'http://localhost/api/me', $bound), 'Bearer')] as $name => $refused) {
            $app->instance('request', $refused);
            $response = $app->make('router')->dispatch($refused);
            self::assertSame(401, $response->getStatusCode(), $name);
            self::assertStringStartsWith('DPoP realm="api", error="invalid_token"', (string) $response->headers->get('WWW-Authenticate'), $name);
        }
    }

    public function testLaravelKeepsTheKeysInItsCache(): void
    {
        $this->needLaravel();
        $cache = new \Illuminate\Cache\Repository(new \Illuminate\Cache\ArrayStore());
        $manager = new class ($cache) {
            public function __construct(private readonly \Illuminate\Cache\Repository $cache)
            {
            }

            public function store(): \Illuminate\Cache\Repository
            {
                return $this->cache;
            }
        };
        $this->keys();
        foreach ([1, 2] as $request) {
            $app = $this->laravel(self::API);
            $app->instance('cache', $manager);
            self::assertSame(200, $this->dispatch($app, '/api/me', token: self::signed(['aud' => self::API]))->getStatusCode(), "request $request");
        }
        self::assertCount(2, $this->fake->requests, 'the second application read the keys from the cache');
    }

    public function testLaravelAnswers503WhenTheKeysCannotBeRead(): void
    {
        $this->fake->fail(new FakeTransportException('connection refused'))->fail(new FakeTransportException('connection refused'));
        $response = $this->dispatch($this->laravel(self::API), '/api/me', token: self::signed(['aud' => self::API]));
        self::assertSame(503, $response->getStatusCode());
        self::assertSame('temporarily_unavailable', json_decode((string) $response->getContent(), true)['error']);
    }

    public function testLaravelUnreachableLumoAuthAnswers503(): void
    {
        $this->fake->fail(new FakeTransportException('connection refused'));
        $response = $this->dispatch($this->laravel(), '/api/me', token: 'good');
        self::assertSame(503, $response->getStatusCode());
        self::assertSame('temporarily_unavailable', json_decode((string) $response->getContent(), true)['error']);
    }

    public function testLaravelGuardResolvesTheTokenUser(): void
    {
        $app = $this->laravel();
        $this->userinfo();
        $app->instance('request', Request::create('/x', server: ['HTTP_AUTHORIZATION' => 'Bearer good']));
        $user = $app->make('auth')->guard('lumoauth')->user();
        self::assertInstanceOf(LaravelUser::class, $user);
        self::assertSame(self::SUB, $user->getAuthIdentifier());

        $app2 = $this->laravel();
        $this->fake->queue(401, ['error' => 'invalid_token']);
        $app2->instance('request', Request::create('/x', server: ['HTTP_AUTHORIZATION' => 'Bearer bad']));
        self::assertNull($app2->make('auth')->guard('lumoauth')->user());
    }

    // ── Symfony ──────────────────────────────────────────────────────────────

    public function testSymfonyHandlerVerifiesLocallyWithAnAudience(): void
    {
        $stack = new \Symfony\Component\HttpFoundation\RequestStack();
        $handler = new LumoAuthAccessTokenHandler($this->client(), 'sub', self::API, $stack);
        $this->keys();
        $badge = $handler->getUserBadgeFrom(self::signed(['aud' => self::API]));
        self::assertSame(self::SUB, $badge->getUserIdentifier());
        self::assertSame('documents:read', $badge->getAttributes()['scope']);

        // A DPoP-bound token is checked against the proof of the current request.
        $dpop = DpopProofSigner::generate();
        $bound = self::signed(['aud' => self::API, 'cnf' => ['jkt' => $dpop->thumbprint()]]);
        $stack->push(SymfonyRequest::create('https://api.example.com/orders', 'POST', server: ['HTTP_AUTHORIZATION' => 'DPoP ' . $bound, 'HTTP_DPOP' => $dpop->createProof('POST', 'https://api.example.com/orders', $bound)]));
        self::assertSame(self::SUB, $handler->getUserBadgeFrom($bound)->getUserIdentifier());
        $stack->push(SymfonyRequest::create('https://api.example.com/orders', 'POST', server: ['HTTP_AUTHORIZATION' => 'DPoP ' . $bound]));
        try {
            $handler->getUserBadgeFrom($bound);
            self::fail('a bound token without a proof was accepted');
        } catch (BadCredentialsException $e) {
            self::assertSame('The DPoP proof of the request is missing or not valid.', $e->getMessage());
        }

        $this->expectException(BadCredentialsException::class);
        $this->expectExceptionMessage('The access token is for another API.');
        $handler->getUserBadgeFrom(self::signed(['aud' => 'client_spa']));
    }

    public function testSymfonyBundleKeepsTheKeysInCacheApp(): void
    {
        $pool = new \LumoAuth\Tests\Support\ArrayCachePool();
        $handler = function (bool $withCache) use ($pool): LumoAuthAccessTokenHandler {
            $container = new \Symfony\Component\DependencyInjection\ContainerBuilder();
            foreach (['kernel.environment' => 'test', 'kernel.debug' => false, 'kernel.build_dir' => sys_get_temp_dir(), 'kernel.project_dir' => sys_get_temp_dir()] as $name => $value) {
                $container->setParameter($name, $value);
            }
            $container->register('test.psr18')->setSynthetic(true)->setPublic(true);
            if ($withCache) {
                $container->register('cache.app')->setSynthetic(true)->setPublic(true);
            }
            $bundle = new \LumoAuth\Symfony\LumoAuthBundle();
            $bundle->build($container);
            $bundle->getContainerExtension()->load([['http_client' => 'test.psr18', 'url' => 'https://auth.acme.test', 'org_id' => 'acme-corp', 'audience' => self::API]], $container);
            $container->getDefinition(LumoAuthAccessTokenHandler::class)->setPublic(true);
            $container->compile(true);
            $container->set('test.psr18', $this->fake);
            if ($withCache) {
                $container->set('cache.app', $pool);
            }

            return $container->get(LumoAuthAccessTokenHandler::class);
        };
        $this->keys();
        self::assertSame(self::SUB, $handler(true)->getUserBadgeFrom(self::signed(['aud' => self::API]))->getUserIdentifier());
        self::assertSame(self::SUB, $handler(true)->getUserBadgeFrom(self::signed(['aud' => self::API]))->getUserIdentifier());
        self::assertCount(2, $this->fake->requests, 'the second container read the keys from cache.app');
        self::assertCount(1, $pool->values);

        // Without cache.app the container still compiles; each handler fetches the keys.
        $this->keys();
        self::assertSame(self::SUB, $handler(false)->getUserBadgeFrom(self::signed(['aud' => self::API]))->getUserIdentifier());
        self::assertCount(4, $this->fake->requests);
    }

    public function testSymfonyHandlerWithoutAnAudienceAsksUserinfo(): void
    {
        $handler = new LumoAuthAccessTokenHandler($this->client(), 'sub');
        $this->userinfo();
        $badge = $handler->getUserBadgeFrom('opaque-token');
        self::assertSame('maya@example.com', $badge->getAttributes()['email']);
        self::assertStringEndsWith('/oauth/userinfo', (string) $this->fake->last()->getUri());
    }

    public function testSymfonyHandlerAnswers503WhenTheTokenCannotBeChecked(): void
    {
        $down = new FakeTransportException('connection refused by auth.acme.test');
        $cases = [
            'the keys cannot be read' => [self::API, fn () => $this->fake->fail($down)->fail($down)],
            'LumoAuth is unreachable' => [null, fn () => $this->fake->fail($down)],
            'LumoAuth answers 500' => [null, fn () => $this->fake->queue(500, ['error' => 'server_error'])],
            'LumoAuth answers 429' => [null, fn () => $this->fake->queue(429, ['error' => 'slow_down'])],
        ];
        foreach ($cases as $name => [$audience, $arrange]) {
            $arrange();
            try {
                (new LumoAuthAccessTokenHandler($this->client(), 'sub', $audience))->getUserBadgeFrom(self::signed(['aud' => self::API]));
                self::fail("$name: the token was accepted");
            } catch (\Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException $e) {
                self::assertSame(503, $e->getStatusCode(), $name);
                self::assertSame('The access token cannot be checked right now.', $e->getMessage(), $name);
                self::assertSame('no-store', $e->getHeaders()['Cache-Control'], $name);
                self::assertInstanceOf(\LumoAuth\Error\LumoAuthError::class, $e->getPrevious(), $name);
            }
        }

        // A refused token stays a 401.
        $this->fake->queue(401, ['error' => 'invalid_token']);
        $this->expectException(BadCredentialsException::class);
        (new LumoAuthAccessTokenHandler($this->client(), 'sub'))->getUserBadgeFrom('expired');
    }

    public function testSymfonyUserProviderBuildsATokenUser(): void
    {
        $provider = new LumoAuthUserProvider();
        $user = $provider->loadUserByIdentifier('maya@example.com', ['sub' => self::SUB, 'email' => 'maya@example.com']);
        self::assertInstanceOf(LumoAuthUser::class, $user);
        self::assertSame('maya@example.com', $user->getUserIdentifier());
        self::assertSame(self::SUB, $user->getSub());
        self::assertSame(['ROLE_USER'], $user->getRoles());
        self::assertSame($user, $provider->refreshUser($user));
        self::assertTrue($provider->supportsClass(LumoAuthUser::class));
    }

    public function testSymfonyVoterAsksLumoAuthAboutPermissionSlugsOnly(): void
    {
        $voter = new LumoAuthPermissionVoter($this->client());
        $token = new UsernamePasswordToken(new LumoAuthUser(self::SUB, ['sub' => self::SUB]), 'api', ['ROLE_USER']);

        $this->fake->queue(200, ['allowed' => true])->queue(200, ['allowed' => false]);
        self::assertSame(VoterInterface::ACCESS_GRANTED, $voter->vote($token, null, ['documents.edit']));
        self::assertSame(['permission' => 'documents.edit', 'subject' => ['type' => 'user', 'id' => self::SUB]], $this->fake->lastJson());
        self::assertSame(VoterInterface::ACCESS_DENIED, $voter->vote($token, null, ['documents.delete']));

        // Roles, other voters' attributes and checks with a subject are not LumoAuth's.
        $sent = count($this->fake->requests);
        self::assertSame(VoterInterface::ACCESS_ABSTAIN, $voter->vote($token, null, ['ROLE_ADMIN']));
        self::assertSame(VoterInterface::ACCESS_ABSTAIN, $voter->vote($token, null, ['POST_EDIT']));
        self::assertSame(VoterInterface::ACCESS_ABSTAIN, $voter->vote($token, new \stdClass(), ['documents.edit']));
        self::assertCount($sent, $this->fake->requests);

        // LumoAuth cannot be asked: the vote is a denial.
        $this->fake->fail(new FakeTransportException('connection refused'));
        self::assertSame(VoterInterface::ACCESS_DENIED, $voter->vote($token, null, ['documents.edit']));
    }

    public function testSymfonyEntryPointSendsTheChallenge(): void
    {
        $response = (new LumoAuthEntryPoint())->start(SymfonyRequest::create('/api/me'));
        self::assertSame(401, $response->getStatusCode());
        self::assertSame('Bearer realm="api"', $response->headers->get('WWW-Authenticate'));
    }
}
