<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use Illuminate\Auth\AuthServiceProvider;
use Illuminate\Config\Repository;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use LumoAuth\Error\LumoAuthAuthenticationError;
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

    // ── Core ─────────────────────────────────────────────────────────────────

    public function testTheCheckAsksUserinfoWithTheToken(): void
    {
        $this->userinfo();
        $claims = (new AccessTokenCheck($this->client()))->check('opaque-token');
        self::assertSame(self::SUB, $claims['sub']);
        self::assertSame('Bearer opaque-token', $this->fake->last()->getHeaderLine('Authorization'));
        self::assertStringEndsWith('/orgs/acme-corp/api/v1/oauth/userinfo', (string) $this->fake->last()->getUri());
    }

    public function testTheAudienceMustNameTheApi(): void
    {
        $check = new AccessTokenCheck($this->client(), self::API);
        foreach ([self::API, self::API . '/', ['other', self::API]] as $aud) {
            $this->userinfo();
            self::assertSame(self::SUB, $check->check(self::jwt(['sub' => self::SUB, 'aud' => $aud]))['sub']);
        }
        foreach ([self::jwt(['sub' => self::SUB, 'aud' => 'client_spa']), self::jwt(['sub' => self::SUB]), 'opaque-token'] as $token) {
            $this->userinfo();
            try {
                $check->check($token);
                self::fail('accepted a token for another API');
            } catch (LumoAuthAuthenticationError $e) {
                self::assertSame('invalid_token', $e->errorCode);
            }
        }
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

    public function testLaravelChecksTheAudienceWhenItIsSet(): void
    {
        $app = $this->laravel(self::API);
        $this->userinfo();
        self::assertSame(200, $this->dispatch($app, '/api/me', token: self::jwt(['sub' => self::SUB, 'aud' => self::API]))->getStatusCode());
        $this->userinfo();
        $response = $this->dispatch($app, '/api/me', token: self::jwt(['sub' => self::SUB, 'aud' => 'https://other.example.com']));
        self::assertSame(401, $response->getStatusCode());
        self::assertStringContainsString('error_description="The access token is for another API."', (string) $response->headers->get('WWW-Authenticate'));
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

    public function testSymfonyHandlerChecksTheAudience(): void
    {
        $handler = new LumoAuthAccessTokenHandler($this->client(), 'sub', self::API);
        $this->userinfo();
        $badge = $handler->getUserBadgeFrom(self::jwt(['sub' => self::SUB, 'aud' => self::API]));
        self::assertSame(self::SUB, $badge->getUserIdentifier());
        self::assertSame('maya@example.com', $badge->getAttributes()['email']);

        $this->userinfo();
        $this->expectException(BadCredentialsException::class);
        $handler->getUserBadgeFrom(self::jwt(['sub' => self::SUB, 'aud' => 'client_spa']));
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
