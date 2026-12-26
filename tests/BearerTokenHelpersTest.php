<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use Illuminate\Auth\AuthServiceProvider;
use Illuminate\Config\Repository;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use LumoAuth\Dpop\DpopProofSigner;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthError;
use LumoAuth\Error\LumoAuthTokenError;
use LumoAuth\Jose\Base64Url;
use LumoAuth\Jose\Jws;
use LumoAuth\Jose\SigningKey;
use LumoAuth\Laravel\Auth\LumoAuthUser as LaravelUser;
use LumoAuth\Laravel\Http\VerifiedRequest;
use LumoAuth\Laravel\LumoAuthServiceProvider;
use LumoAuth\LumoAuth;
use LumoAuth\Resource\AccessTokenCheck;
use LumoAuth\Symfony\Security\LumoAuthAccessTokenExtractor;
use LumoAuth\Symfony\Security\LumoAuthAccessTokenHandler;
use LumoAuth\Symfony\Security\LumoAuthAuthenticationFailureHandler;
use LumoAuth\Symfony\Security\LumoAuthEntryPoint;
use LumoAuth\Symfony\Security\LumoAuthPermissionVoter;
use LumoAuth\Symfony\Security\LumoAuthSubjectResolverInterface;
use LumoAuth\Symfony\Security\LumoAuthUser;
use LumoAuth\Symfony\Security\LumoAuthUserProvider;
use LumoAuth\Tests\Support\ArrayCachePool;
use LumoAuth\Tests\Support\ContractFiles;
use LumoAuth\Tests\Support\FakeHttpClient;
use LumoAuth\Tests\Support\FakeTransportException;
use LumoAuth\Verify\Psr6ReplayCache;
use Psr\Log\NullLogger;
use Symfony\Component\HttpFoundation\Request as SymfonyRequest;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\User\InMemoryUser;

/**
 * Bearer authentication in the framework packages: the core check, the Laravel middleware
 * and guard, the Symfony handler (sdk-contract/vectors/resource-server-bearer.json).
 */
final class BearerTokenHelpersTest extends TestCase
{
    private const SUB = '0195f3c2-0000-7000-8000-000000000001';
    private const API = 'https://api.acme.com';
    private const URL = 'https://api.acme.com/orders';
    private const ISSUER = 'https://app.lumoauth.dev/orgs/acme/api/v1';
    private const REFUSED = 'realm="api", error="invalid_token", error_description="The access token is not accepted."';

    private static ?SigningKey $key = null;

    protected function tearDown(): void
    {
        putenv('LUMOAUTH_AUDIENCE');
        parent::tearDown();
    }

    private static function key(): SigningKey
    {
        return self::$key ??= SigningKey::generate('ES256', 'key-1');
    }

    /** @return array<string, mixed> */
    private function vector(): array
    {
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }

        return ContractFiles::load('vectors/resource-server-bearer.json');
    }

    /** A client of the organization of the vector, on a new fake transport. */
    private function lumo(): LumoAuth
    {
        $this->fake = new FakeHttpClient();

        return $this->client(orgId: 'acme', baseUrl: 'https://app.lumoauth.dev');
    }

    /** The discovery document and the key set, as a verifier fetches them once. */
    private function keys(): void
    {
        $this->fake
            ->queue(200, ['issuer' => self::ISSUER, 'jwks_uri' => self::ISSUER . '/.well-known/jwks.json'])
            ->queue(200, self::key()->jwks());
    }

    /**
     * An access token of the organization.
     *
     * @param array<string, mixed> $claims changes of the good claims; null removes a claim
     * @param array<string, mixed> $header changes of the good header
     */
    private static function signed(array $claims = [], array $header = [], ?SigningKey $key = null): string
    {
        $key ??= self::key();
        $header += ['alg' => 'ES256', 'typ' => 'at+jwt', 'kid' => 'key-1'];
        $claims += ['iss' => self::ISSUER, 'aud' => self::API, 'sub' => self::SUB, 'client_id' => 'client_abc', 'scope' => 'orders:read', 'iat' => time(), 'exp' => time() + 600];
        $claims = array_filter($claims, static fn ($v): bool => $v !== null);
        if ($header['alg'] === 'ES256') {
            return Jws::sign($header, $claims, $key);
        }
        // `none` and a symmetric algorithm: built by hand, because the SDK signs with neither.
        $input = Base64Url::encode((string) json_encode($header)) . '.' . Base64Url::encode((string) json_encode($claims));

        return $input . '.' . ($header['alg'] === 'none' ? '' : Base64Url::encode(hash_hmac('sha256', $input, 'a-shared-secret', true)));
    }

    /**
     * The token and the two headers of a request case of the vector.
     *
     * @param array<string, mixed> $case
     * @return array{0: string, 1: ?string, 2: string} the Authorization header, the DPoP header, the token
     */
    private static function requestOf(array $case): array
    {
        $dpop = DpopProofSigner::generate();
        $claims = [];
        $header = [];
        $key = null;
        foreach ($case['change'] ?? [] as $path => $value) {
            if (is_string($value)) {
                $value = match ($value) {
                    '<now - 120>' => time() - 120,
                    default => $value,
                };
            }
            if ($path === 'signature') {
                $key = SigningKey::generate('ES256', 'key-1');
            } elseif ($path === 'claims.cnf') {
                $claims['cnf'] = ['jkt' => $dpop->thumbprint()];
            } elseif (str_starts_with($path, 'claims.')) {
                $claims[substr($path, 7)] = $value;
            } elseif (str_starts_with($path, 'header.')) {
                $header[substr($path, 7)] = $value;
            }
        }
        $token = $case['token'] ?? self::signed($claims, $header, $key);
        $proof = match ($case['proof'] ?? null) {
            null => null,
            'valid', 'the same jti again' => $dpop->createProof('GET', self::URL, $token),
            'signed with another key' => DpopProofSigner::generate()->createProof('GET', self::URL, $token),
            'htu of another path' => $dpop->createProof('GET', self::API . '/refunds', $token),
            'no ath' => $dpop->createProof('GET', self::URL),
        };

        return [($case['scheme'] ?? 'Bearer') . ' ' . $token, $proof, $token];
    }

    /**
     * The three places that answer a request: the core check, the Laravel middleware
     * and the Symfony handler. Each takes the two headers and returns the status and
     * the `WWW-Authenticate` header.
     *
     * @param array<string, mixed> $options requiredScopes, requireDpop, publicOrigin
     * @return array<string, \Closure(?string, ?string, string=): array{0: int, 1: ?string, 2: string}>
     */
    private function surfaces(array $options = []): array
    {
        $surfaces = [];

        $lumo = $this->lumo();
        $check = new AccessTokenCheck($lumo, self::API, requiredScopes: $options['requiredScopes'] ?? null, requireDpop: $options['requireDpop'] ?? false, publicOrigin: $options['publicOrigin'] ?? null, resourceMetadata: $options['resourceMetadata'] ?? null);
        $fake = $this->fake;
        $surfaces['core'] = [$fake, function (?string $authorization, ?string $proof, string $url = self::URL) use ($check, $fake): array {
            $this->fake = $fake;
            try {
                $check->authenticate('GET', $url, $authorization, $proof);

                return [200, null, ''];
            } catch (LumoAuthError $e) {
                $refusal = $check->refusal($e);

                return [$refusal['status'], $refusal['headers']['WWW-Authenticate'] ?? null, (string) json_encode($refusal)];
            }
        }];

        if (class_exists(Application::class)) {
            $lumo = $this->lumo();
            $fake = $this->fake;
            $app = $this->laravel(['audience' => self::API, 'required_scopes' => $options['requiredScopes'] ?? [], 'require_dpop' => $options['requireDpop'] ?? false, 'public_origin' => $options['publicOrigin'] ?? null, 'resource_metadata' => $options['resourceMetadata'] ?? null], $lumo);
            $surfaces['laravel'] = [$fake, function (?string $authorization, ?string $proof, string $url = self::URL) use ($app, $fake): array {
                $this->fake = $fake;
                $request = Request::create($url, 'GET', server: array_filter(['HTTP_AUTHORIZATION' => $authorization, 'HTTP_DPOP' => $proof]));
                $app->instance('request', $request);
                $response = $app->make('router')->dispatch($request);

                return [$response->getStatusCode(), $response->headers->get('WWW-Authenticate'), $response->headers . $response->getContent()];
            }];
        }

        $lumo = $this->lumo();
        $fake = $this->fake;
        $stack = new RequestStack();
        $handler = new LumoAuthAccessTokenHandler($lumo, 'sub', self::API, $stack, requiredScopes: $options['requiredScopes'] ?? null, requireDpop: $options['requireDpop'] ?? false, publicOrigin: $options['publicOrigin'] ?? null, resourceMetadata: $options['resourceMetadata'] ?? null);
        $metadata = $options['resourceMetadata'] ?? null;
        $surfaces['symfony'] = [$fake, function (?string $authorization, ?string $proof, string $url = self::URL) use ($handler, $stack, $fake, $metadata): array {
            $this->fake = $fake;
            $request = SymfonyRequest::create($url, 'GET', server: array_filter(['HTTP_AUTHORIZATION' => $authorization, 'HTTP_DPOP' => $proof]));
            $stack->push($request);
            $token = (new LumoAuthAccessTokenExtractor())->extractAccessToken($request);
            if ($token === null) {
                $response = (new LumoAuthEntryPoint(resourceMetadata: $metadata))->start($request);

                return [$response->getStatusCode(), $response->headers->get('WWW-Authenticate'), $response->headers . $response->getContent()];
            }
            try {
                $handler->getUserBadgeFrom($token);

                return [200, null, ''];
            } catch (BadCredentialsException $e) {
                $response = (new LumoAuthAuthenticationFailureHandler($handler))->onAuthenticationFailure($request, $e);

                return [$response->getStatusCode(), $response->headers->get('WWW-Authenticate'), $response->headers . $response->getContent() . $e->getMessage()];
            } catch (ServiceUnavailableHttpException $e) {
                return [$e->getStatusCode(), null, $e->getMessage()];
            } finally {
                $stack->pop();
            }
        }];

        return $surfaces;
    }

    // ── The vector ───────────────────────────────────────────────────────────

    public function testStartupCases(): void
    {
        foreach ($this->vector()['startup_cases'] as $i => $case) {
            if ($case['env_LUMOAUTH_AUDIENCE'] === null) {
                putenv('LUMOAUTH_AUDIENCE');
            } else {
                putenv('LUMOAUTH_AUDIENCE=' . $case['env_LUMOAUTH_AUDIENCE']);
            }
            $starts = !str_contains($case['result'], 'LumoAuthConfigError');
            $build = [
                'core' => fn (): string => (new AccessTokenCheck($this->lumo(), $case['audience']))->audience,
                'symfony' => function () use ($case): string {
                    new LumoAuthAccessTokenHandler($this->lumo(), 'sub', $case['audience']);

                    return AccessTokenCheck::requireAudience($case['audience']);
                },
            ];
            if (class_exists(Application::class)) {
                // config/lumoauth.php reads the environment when the option is not set.
                $build['laravel'] = fn (): string => $this->laravel(['audience' => $case['audience'] ?? (getenv('LUMOAUTH_AUDIENCE') ?: null)], $this->lumo())->make(AccessTokenCheck::class)->audience;
            }
            foreach ($build as $name => $start) {
                try {
                    $audience = $start();
                } catch (LumoAuthConfigError $e) {
                    self::assertFalse($starts, "$name, case $i: " . $e->getMessage());
                    self::assertStringContainsString('Set the audience to the Resource URI of this API', $e->getMessage());
                    self::assertStringContainsString('LUMOAUTH_AUDIENCE', $e->getMessage());
                    continue;
                }
                self::assertTrue($starts, "$name, case $i started without an audience");
                self::assertStringContainsString('audience = ' . $audience, $case['result'], "$name, case $i");
            }
        }
    }

    public function testAcceptedRequests(): void
    {
        foreach ($this->vector()['request_cases']['accepted'] as $case) {
            foreach ($this->surfaces() as $name => [$fake, $send]) {
                $this->fake = $fake;
                $this->keys();
                [$authorization, $proof] = self::requestOf($case);
                self::assertSame($case['status'], $send($authorization, $proof)[0], "$name: {$case['name']}");
                self::assertCount(2, $this->fake->requests, "$name: only the discovery document and the keys are fetched");
                self::assertStringNotContainsString('userinfo', (string) $this->fake->last()->getUri());
            }
        }
    }

    /**
     * A DPoP proof for the request of the tests, with changed claims. null removes a claim.
     *
     * @param array<string, mixed> $changes
     */
    private static function proofWith(SigningKey $key, string $token, array $changes): string
    {
        $claims = ['jti' => Base64Url::encode(random_bytes(24)), 'htm' => 'GET', 'htu' => self::URL, 'iat' => time(), 'ath' => DpopProofSigner::accessTokenHash($token)];
        foreach ($changes as $name => $value) {
            if ($value === null) {
                unset($claims[$name]);
            } else {
                $claims[$name] = $value;
            }
        }

        return Jws::sign(['typ' => 'dpop+jwt', 'alg' => $key->alg, 'jwk' => $key->jwkMembers()], $claims, $key->withKid(null));
    }

    /** sdk-contract/vectors/dpop-proof.json, in the bearer check of the three packages. */
    public function testTheDpopProofRulesOfTheVector(): void
    {
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
        $vector = ContractFiles::load('vectors/dpop-proof.json');
        $proofKey = SigningKey::generate('ES256');
        $token = self::signed(['cnf' => ['jkt' => $proofKey->thumbprint()]]);
        $cases = [];
        foreach ($vector['jti_cases'] as $case) {
            $cases[] = ['jti ' . $case['why'], ['jti' => $case['jti']], $case['accepted']];
        }
        foreach ($vector['iat_cases'] as $case) {
            if (isset($case['max_age_seconds'])) {
                continue; // The bearer check has one window: 60 seconds. The verifier test runs these cases.
            }
            $cases[] = ['iat ' . $case['offset_seconds'], ['iat' => time() + $case['offset_seconds']], $case['accepted']];
        }
        foreach ($cases as [$label, $changes, $accepted]) {
            foreach ($this->surfaces() as $name => [$fake, $send]) {
                $this->fake = $fake;
                $this->keys();
                [$status, , $answer] = $send('DPoP ' . $token, self::proofWith($proofKey, $token, $changes));
                self::assertSame($accepted ? 200 : 401, $status, "$name: $label");
                // A refusal echoes neither the proof nor the token.
                self::assertStringNotContainsString($token, $answer, "$name: $label");
            }
        }
        foreach ($vector['replay_cases'] as $i => $case) {
            foreach ($this->surfaces() as $name => [$fake, $send]) {
                $this->fake = $fake;
                $this->keys();
                $jti = Base64Url::encode(random_bytes(24));
                self::assertSame(200, $send('DPoP ' . $token, self::proofWith($proofKey, $token, ['jti' => $jti]))[0], "$name: replay case $i, first use");
                if ($case['other_key'] ?? false) {
                    $otherKey = SigningKey::generate('ES256');
                    $otherToken = self::signed(['cnf' => ['jkt' => $otherKey->thumbprint()]]);
                    $second = $send('DPoP ' . $otherToken, self::proofWith($otherKey, $otherToken, ['jti' => $jti]));
                } else {
                    // The same proof text is a replay too, and so is a new proof with the used jti.
                    $second = $send('DPoP ' . $token, self::proofWith($proofKey, $token, ['jti' => $jti]));
                }
                self::assertSame($case['accepted_second'] ? 200 : 401, $second[0], "$name: replay case $i");
            }
        }
        // Every signer of the SDK writes a jti of at least 22 characters.
        $signed = Jws::split(DpopProofSigner::generate()->createProof('GET', self::URL))['payload'];
        self::assertGreaterThanOrEqual(22, strlen($signed['jti']));
    }

    public function testA401NamesTheProtectedResourceMetadataWhenTheOptionIsSet(): void
    {
        $address = 'https://api.acme.com/.well-known/oauth-protected-resource';
        foreach ([null, $address] as $option) {
            foreach ($this->surfaces(['resourceMetadata' => $option]) as $name => [$fake, $send]) {
                $this->fake = $fake;
                $this->keys();
                foreach (['no token' => null, 'a refused token' => 'Bearer ' . self::signed(['aud' => 'https://other.example'])] as $what => $authorization) {
                    [$status, $challenge] = $send($authorization, null);
                    self::assertSame(401, $status, "$name: $what");
                    self::assertStringStartsWith('Bearer realm="api"', (string) $challenge, "$name: $what");
                    $option === null
                        ? self::assertStringNotContainsString('resource_metadata', (string) $challenge, "$name: $what")
                        : self::assertStringEndsWith(', resource_metadata="' . $address . '"', (string) $challenge, "$name: $what");
                }
            }
        }
        foreach (['not a URL', 'https://api.acme.com/a"b', '/.well-known/oauth-protected-resource'] as $bad) {
            try {
                new AccessTokenCheck($this->lumo(), self::API, resourceMetadata: $bad);
                self::fail("\"$bad\" must be refused");
            } catch (LumoAuthConfigError) {
            }
        }
    }

    public function testTheLongNameOfTheTokenTypeIsAcceptedAndNoOtherValue(): void
    {
        foreach (['application/at+jwt' => 200, 'AT+JWT' => 401, 'application/jwt' => 401, 'at+jwt ' => 401] as $typ => $status) {
            foreach ($this->surfaces() as $name => [$fake, $send]) {
                $this->fake = $fake;
                $this->keys();
                self::assertSame($status, $send('Bearer ' . self::signed([], ['typ' => $typ]), null)[0], "$name: typ \"$typ\"");
            }
        }
    }

    public function testRefusedRequests(): void
    {
        foreach ($this->vector()['request_cases']['refused'] as $case) {
            $label = $case['name'];
            foreach ($this->surfaces(['requiredScopes' => $case['required_scopes'] ?? null]) as $name => [$fake, $send]) {
                $this->fake = $fake;
                if (($case['jwks'] ?? null) === 'unreachable') {
                    $this->fake->fail(new FakeTransportException('connection refused'))->fail(new FakeTransportException('connection refused'));
                } else {
                    $this->keys();
                }
                [$authorization, $proof, $token] = self::requestOf($case);
                if (($case['proof'] ?? null) === 'the same jti again') {
                    self::assertSame(200, $send($authorization, $proof)[0], "$name: $label, first use");
                }
                [$status, $challenge, $answer] = $send($authorization, $proof);
                self::assertSame($case['status'], $status, "$name: $label");
                self::assertStringNotContainsString($token, $answer, "$name: $label: the answer never holds the token");
                foreach ($this->fake->requests as $request) {
                    self::assertStringNotContainsString('userinfo', (string) $request->getUri(), "$name: $label: UserInfo is never asked");
                }
                if ($status === 401) {
                    $scheme = isset($case['change']['claims.cnf']) ? 'DPoP' : 'Bearer';
                    self::assertSame($scheme . ' ' . self::REFUSED, $challenge, "$name: $label: one answer for every failed check");
                } elseif ($status === 403) {
                    self::assertSame('Bearer realm="api", error="insufficient_scope", error_description="The access token lacks a required scope.", scope="orders:write"', $challenge, "$name: $label");
                } else {
                    self::assertStringContainsString('cannot be checked right now', $answer, "$name: $label");
                }
            }
        }
    }

    public function testARequestWithoutATokenGets401WithoutAnErrorCode(): void
    {
        foreach ($this->surfaces() as $name => [$fake, $send]) {
                $this->fake = $fake;
            foreach ([null, 'Basic dXNlcjpwYXNz', 'Bearer', 'Token abc'] as $authorization) {
                [$status, $challenge] = $send($authorization, null);
                self::assertSame(401, $status, $name);
                self::assertSame('Bearer realm="api"', $challenge, $name);
            }
            self::assertSame([], $this->fake->requests, "$name: nothing is fetched");
        }
    }

    public function testDpopOptions(): void
    {
        // requireDpop refuses a token that is not bound.
        foreach ($this->surfaces(['requireDpop' => true]) as $name => [$fake, $send]) {
                $this->fake = $fake;
            $this->keys();
            [$status, $challenge] = $send('Bearer ' . self::signed(), null);
            self::assertSame(401, $status, $name);
            self::assertSame('DPoP ' . self::REFUSED, $challenge, $name);
        }

        // Behind a proxy the proof names the public origin, not the address that the application sees.
        $dpop = DpopProofSigner::generate();
        $bound = self::signed(['cnf' => ['jkt' => $dpop->thumbprint()]]);
        foreach ($this->surfaces(['publicOrigin' => self::API . '/']) as $name => [$fake, $send]) {
                $this->fake = $fake;
            $this->keys();
            self::assertSame(200, $send('DPoP ' . $bound, $dpop->createProof('GET', self::URL, $bound), 'http://10.0.0.5:8080/orders?page=2')[0], $name);
            self::assertSame(401, $send('DPoP ' . $bound, $dpop->createProof('GET', 'http://10.0.0.5:8080/orders', $bound), 'http://10.0.0.5:8080/orders')[0], "$name: a proof for the inner address");
        }

        // A proof is accepted for 60 seconds.
        foreach ($this->surfaces() as $name => [$fake, $send]) {
                $this->fake = $fake;
            $this->keys();
            self::assertSame(200, $send('DPoP ' . $bound, $dpop->createProof('GET', self::URL, $bound, now: time() - 30))[0], $name);
            self::assertSame(401, $send('DPoP ' . $bound, $dpop->createProof('GET', self::URL, $bound, now: time() - 90))[0], "$name: a proof of 90 seconds ago");
        }

        $this->expectException(LumoAuthConfigError::class);
        new AccessTokenCheck($this->lumo(), self::API, publicOrigin: 'https://api.acme.com/v1');
    }

    public function testAUsedProofIsRefusedByEveryProcessThatSharesTheCache(): void
    {
        $pool = new ArrayCachePool();
        $dpop = DpopProofSigner::generate();
        $bound = self::signed(['cnf' => ['jkt' => $dpop->thumbprint()]]);
        $proof = $dpop->createProof('GET', self::URL, $bound);
        $statuses = [];
        foreach ([1, 2] as $process) {
            $check = new AccessTokenCheck($this->lumo(), self::API, replayCache: new Psr6ReplayCache($pool));
            $this->keys();
            try {
                $check->authenticate('GET', self::URL, 'DPoP ' . $bound, $proof);
                $statuses[] = 200;
            } catch (LumoAuthError $e) {
                $statuses[] = $check->refusal($e)['status'];
            }
        }
        self::assertSame([200, 401], $statuses);
        self::assertCount(1, $pool->values);
        self::assertStringStartsWith('lumoauth.dpop.', (string) array_key_first($pool->values));

        // A store that cannot be read: the proof is not accepted as new.
        $check = new AccessTokenCheck($this->lumo(), self::API, replayCache: new Psr6ReplayCache(new \LumoAuth\Tests\Support\BrokenCachePool()));
        $this->keys();
        try {
            $check->authenticate('GET', self::URL, 'DPoP ' . $bound, $dpop->createProof('GET', self::URL, $bound));
            self::fail('a proof was accepted without the store');
        } catch (LumoAuthError $e) {
            self::assertSame(503, $check->refusal($e)['status']);
        }
    }

    public function testTheChallengeFollowsRfc6750(): void
    {
        self::assertSame('Bearer realm="api"', AccessTokenCheck::challenge());
        self::assertSame('Bearer realm="api", error="invalid_token", error_description="The \"token\" is bad."', AccessTokenCheck::challenge('invalid_token', 'The "token" is bad.'));
        self::assertSame(['DPoP', 'abc.def.ghi'], AccessTokenCheck::credential('dpop abc.def.ghi'));
        self::assertSame(['Bearer', null], AccessTokenCheck::credential('Bearer two tokens'));
        self::assertSame(['orders:read', 'orders:write'], (new AccessTokenCheck($this->lumo(), self::API, requiredScopes: 'orders:read  orders:write orders:read'))->requiredScopes);
    }

    // ── Laravel ──────────────────────────────────────────────────────────────

    /** @param array<string, mixed> $config the `lumoauth` configuration */
    private function laravel(array $config = ['audience' => self::API], ?LumoAuth $lumo = null): Application
    {
        $this->needLaravel();
        $app = new Application(sys_get_temp_dir() . '/lumoauth-laravel-test');
        $app->instance('config', new Repository([
            'app' => ['debug' => false],
            'auth' => ['defaults' => ['guard' => 'lumoauth'], 'guards' => []],
            'lumoauth' => $config + ['url' => 'https://app.lumoauth.dev', 'org_id' => 'acme', 'api_key' => 'lk_test'],
        ]));
        $app->instance('log', new NullLogger());
        Facade::setFacadeApplication($app);
        $app->register(AuthServiceProvider::class);
        $app->register(LumoAuthServiceProvider::class);
        $app->instance(LumoAuth::class, $lumo ?? $this->lumo());
        $app->boot();
        $router = $app->make('router');
        $router->get('/orders', static fn (Request $r): array => ['sub' => $r->user()->sub(), 'lumoauth_sub' => $r->user()->lumoauth_sub])->middleware('lumoauth.auth');
        $router->post('/orders', static fn (): array => ['created' => true])->middleware('lumoauth.auth:orders:write,orders:read');
        $router->put('/documents/{id}', static fn (string $id): array => ['saved' => $id])->middleware(['lumoauth.auth', 'lumoauth.permission:documents.edit']);
        $router->get('/health', static fn (): array => ['ok' => true]);

        return $app;
    }

    private function dispatch(Application $app, string $uri, string $method = 'GET', ?string $token = null): Response
    {
        $request = Request::create(self::API . $uri, $method, server: $token === null ? [] : ['HTTP_AUTHORIZATION' => 'Bearer ' . $token]);
        $app->instance('request', $request);

        return $app->make('router')->dispatch($request);
    }

    public function testLaravelGivesTheUserOfTheVerifiedClaimsAndThePermissionCheck(): void
    {
        $app = $this->laravel();
        $this->keys();
        $token = self::signed(['scope' => 'orders:read orders:write', 'is_agent' => true, 'sub' => 'agent_agt_7', 'act' => ['sub' => 'agent_agt_1'], 'roles' => ['billing'], 'capabilities' => ['refunds:issue'], 'authorization_details' => [['type' => 'refunds', 'actions' => ['create']]]]);
        $response = $this->dispatch($app, '/orders', token: $token);
        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['sub' => 'agent_agt_7', 'lumoauth_sub' => 'agent_agt_7'], json_decode((string) $response->getContent(), true));
        $user = $app->make('auth')->guard('lumoauth')->user();
        self::assertInstanceOf(LaravelUser::class, $user);
        self::assertSame(['orders:read', 'orders:write'], $user->scopes());
        self::assertTrue($user->hasScope('orders:write'));
        self::assertFalse($user->hasScope('orders'));
        self::assertSame('client_abc', $user->clientId());
        self::assertTrue($user->isAgent());
        self::assertSame('agt_7', $user->agentId());
        self::assertSame(['sub' => 'agent_agt_1'], $user->act());
        self::assertSame(['billing'], $user->tokenRoles());
        self::assertSame(['refunds:issue'], $user->capabilities());
        self::assertSame([['type' => 'refunds', 'actions' => ['create']]], $user->authorizationDetails());
        self::assertFalse($user->isDpopBound());
        self::assertSame($token, $user->token(), 'the raw token is there for calls as the caller');
        self::assertStringNotContainsString($token, print_r($user, true) . var_export(unserialize(serialize($user))->token(), true));

        // lumoauth.permission asks about the sub of the token, with the API key.
        $person = self::signed();
        $this->fake->queue(200, ['allowed' => true]);
        self::assertSame(200, $this->dispatch($app, '/documents/7', 'PUT', $person)->getStatusCode());
        self::assertSame(['permissions' => ['documents.edit'], 'subject' => ['type' => 'user', 'id' => self::SUB]], $this->fake->lastJson());

        // A denial is 403. An answer without a boolean decision is not a denial of the person: 502.
        foreach ([[['allowed' => false], 403], [['allowed' => 'true'], 502], [[], 502]] as [$answer, $status]) {
            $this->fake->queue(200, $answer === [] ? '{}' : $answer);
            try {
                $this->dispatch($app, '/documents/7', 'PUT', $person);
                self::fail('a missing permission was allowed');
            } catch (\Symfony\Component\HttpKernel\Exception\HttpException $e) {
                self::assertSame($status, $e->getStatusCode()); // Laravel renders the exception with this status
            }
        }
        // LumoAuth cannot be reached: 503 through the router, from the middleware that the provider binds.
        $this->fake->fail(new FakeTransportException('connection refused'));
        try {
            $this->dispatch($app, '/documents/7', 'PUT', $person);
            self::fail('the request passed without a decision');
        } catch (\LumoAuth\Laravel\Http\UpstreamFailureException $e) {
            self::assertSame([503, ['Cache-Control' => 'no-store']], [$e->getStatusCode(), $e->getHeaders()]);
        }
    }

    public function testLaravelRouteScopes(): void
    {
        $app = $this->laravel();
        $this->keys();
        $response = $this->dispatch($app, '/orders', 'POST', self::signed());
        self::assertSame(403, $response->getStatusCode());
        self::assertSame('Bearer realm="api", error="insufficient_scope", error_description="The access token lacks a required scope.", scope="orders:write orders:read"', $response->headers->get('WWW-Authenticate'));
        self::assertSame(200, $this->dispatch($app, '/orders', 'POST', self::signed(['scope' => 'orders:read orders:write']))->getStatusCode());
    }

    /** A group with `lumoauth.auth` and a route with its own scopes: one request, one proof. */
    public function testLaravelChecksTheProofOfARequestOnceForNestedMiddleware(): void
    {
        $this->needLaravel();
        $lumo = $this->lumo();
        $this->keys();
        $app = $this->laravel(lumo: $lumo);
        $app->make('router')->middleware('lumoauth.auth')->group(static function ($router): void {
            $router->post('/nested', static fn (Request $r): array => ['sub' => $r->user()->sub(), 'guard' => $r->user('lumoauth')->sub()])->middleware('lumoauth.auth:orders:write');
        });
        $dpop = DpopProofSigner::generate();
        $send = function (string $token, ?string $proof = null, bool $guardFirst = false) use ($app, $dpop): Response {
            $request = Request::create(self::API . '/nested', 'POST', server: ['HTTP_AUTHORIZATION' => 'DPoP ' . $token, 'HTTP_DPOP' => $proof ?? $dpop->createProof('POST', self::API . '/nested', $token)]);
            $app->instance('request', $request);
            $app->make('auth')->forgetGuards();
            if ($guardFirst) {
                self::assertSame(self::SUB, $app->make('auth')->guard('lumoauth')->user()?->sub());
            }

            return $app->make('router')->dispatch($request);
        };
        $cnf = ['cnf' => ['jkt' => $dpop->thumbprint()]];
        $token = self::signed($cnf + ['scope' => 'orders:read orders:write']);
        $response = $send($token);
        self::assertSame(200, $response->getStatusCode(), (string) $response->headers->get('WWW-Authenticate'));
        self::assertSame(['sub' => self::SUB, 'guard' => self::SUB], json_decode((string) $response->getContent(), true));
        self::assertSame(200, $send($token, guardFirst: true)->getStatusCode(), 'the guard and the middleware together');

        // The scopes of the route still count, and another request cannot use the proof again.
        self::assertSame(403, $send(self::signed($cnf))->getStatusCode());
        $proof = $dpop->createProof('POST', self::API . '/nested', $token);
        self::assertSame(200, $send($token, $proof)->getStatusCode());
        self::assertSame(401, $send($token, $proof)->getStatusCode());
    }

    public function testLaravelChecksARequestAgainWhenItsCredentialChanged(): void
    {
        $this->needLaravel();
        $lumo = $this->lumo();
        $this->keys();
        $check = $this->laravel(lumo: $lumo)->make(AccessTokenCheck::class);
        $request = Request::create(self::URL, server: ['HTTP_AUTHORIZATION' => 'Bearer ' . self::signed()]);
        self::assertSame(self::SUB, VerifiedRequest::claims($check, $request)->sub);
        $request->headers->set('Authorization', 'Bearer ' . self::signed(['sub' => 'somebody-else']));
        self::assertSame('somebody-else', VerifiedRequest::claims($check, $request)->sub);
        $request->headers->set('Authorization', 'Bearer ' . self::signed(['aud' => 'https://other.example']));
        $this->expectException(LumoAuthTokenError::class);
        VerifiedRequest::claims($check, $request);
    }

    public function testLaravelGivesTheTokenUserToItsOwnGuardOnly(): void
    {
        $this->needLaravel();
        $lumo = $this->lumo();
        $this->keys();
        $app = $this->laravel(lumo: $lumo);
        $app->make('config')->set('auth.guards.admin', ['driver' => 'nobody']);
        $app->make('auth')->viaRequest('nobody', static fn (): mixed => null);
        $app->make('router')->get('/guards', static fn (Request $r): array => ['default' => $r->user()?->sub(), 'lumoauth' => $r->user('lumoauth')?->sub(), 'admin' => $r->user('admin')])->middleware('lumoauth.auth');
        $response = $this->dispatch($app, '/guards', token: self::signed());
        self::assertSame(['default' => self::SUB, 'lumoauth' => self::SUB, 'admin' => null], json_decode((string) $response->getContent(), true));
    }

    public function testLaravelReadsAnEmptyApiKeyAsNoKey(): void
    {
        $this->needLaravel();
        $app = $this->laravel(['api_key' => '', 'client_id' => 'c', 'client_secret' => '', 'org_id' => 'acme'], null);
        $app->forgetInstance(LumoAuth::class);
        self::assertNull($app->make(LumoAuth::class)->http()->apiKey());
        self::assertFalse($app->make(LumoAuth::class)->auth->__debugInfo()['hasClientSecret']);
    }

    public function testLaravelWithoutAnAudience(): void
    {
        // An application that uses only the API client starts and serves its routes.
        $app = $this->laravel(['audience' => null]);
        self::assertInstanceOf(LumoAuth::class, $app->make(LumoAuth::class));
        self::assertSame(200, $this->dispatch($app, '/health')->getStatusCode());

        // The guard does not read a missing audience as "no user".
        $app->instance('request', Request::create('/x', server: ['HTTP_AUTHORIZATION' => 'Bearer ' . self::signed()]));
        try {
            $app->make('auth')->guard('lumoauth')->user();
            self::fail('the guard worked without an audience');
        } catch (LumoAuthConfigError) {
        }

        // The middleware fails when it is created, also for a request without a token.
        $this->expectException(LumoAuthConfigError::class);
        $this->expectExceptionMessage('LUMOAUTH_AUDIENCE');
        $this->dispatch($app, '/orders');
    }

    public function testLaravelCheckCommand(): void
    {
        $run = function (array $config): array {
            $app = $this->laravel($config);
            $command = new \LumoAuth\Laravel\Console\CheckCommand();
            $command->setLaravel($app);
            $output = new \Symfony\Component\Console\Output\BufferedOutput();

            return [$command->run(new \Symfony\Component\Console\Input\ArrayInput([]), $output), $output->fetch()];
        };
        [$code, $text] = $run(['audience' => self::API, 'required_scopes' => ['orders:read']]);
        self::assertSame(0, $code);
        self::assertStringContainsString(self::API, $text);
        [$code, $text] = $run(['audience' => '']);
        self::assertSame(1, $code);
        self::assertStringContainsString('LUMOAUTH_AUDIENCE', $text);
    }

    public function testLaravelKeepsTheKeysAndTheUsedProofsInItsCache(): void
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
        $dpop = DpopProofSigner::generate();
        $bound = self::signed(['cnf' => ['jkt' => $dpop->thumbprint()]]);
        $proof = $dpop->createProof('GET', self::URL, $bound);
        $lumo = $this->lumo();
        $this->keys();
        $statuses = [];
        foreach ([1, 2] as $worker) {
            $app = $this->laravel(lumo: $lumo);
            $app->instance('cache', $manager);
            $request = Request::create(self::URL, 'GET', server: ['HTTP_AUTHORIZATION' => 'DPoP ' . $bound, 'HTTP_DPOP' => $proof]);
            $app->instance('request', $request);
            $statuses[] = $app->make('router')->dispatch($request)->getStatusCode();
        }
        self::assertSame([200, 401], $statuses, 'the second worker refuses the proof that the first one saw');
        self::assertCount(2, $this->fake->requests, 'the second worker read the keys from the cache');
    }

    public function testLaravelGuardResolvesTheTokenUser(): void
    {
        $app = $this->laravel();
        $this->keys();
        $app->instance('request', Request::create(self::URL, server: ['HTTP_AUTHORIZATION' => 'Bearer ' . self::signed()]));
        $user = $app->make('auth')->guard('lumoauth')->user();
        self::assertInstanceOf(LaravelUser::class, $user);
        self::assertSame(self::SUB, $user->getAuthIdentifier());

        foreach (['another API' => self::signed(['aud' => 'https://billing.acme.com']), 'opaque' => 'opaque-token'] as $name => $token) {
            $other = $this->laravel();
            $this->keys();
            $other->instance('request', Request::create(self::URL, server: ['HTTP_AUTHORIZATION' => 'Bearer ' . $token]));
            self::assertNull($other->make('auth')->guard('lumoauth')->user(), $name);
        }
    }

    // ── Symfony ──────────────────────────────────────────────────────────────

    public function testSymfonyHandlerGivesTheVerifiedClaimsToTheProvider(): void
    {
        $stack = new RequestStack();
        $handler = new LumoAuthAccessTokenHandler($this->lumo(), 'sub', self::API, $stack);
        $this->keys();
        $token = self::signed(['scope' => 'orders:read', 'roles' => ['billing']]);
        $request = SymfonyRequest::create(self::URL, server: ['HTTP_AUTHORIZATION' => 'Bearer ' . $token]);
        $stack->push($request);
        $badge = $handler->getUserBadgeFrom($token);
        self::assertSame(self::SUB, $badge->getUserIdentifier());
        self::assertSame('orders:read', $badge->getAttributes()['scope']);
        self::assertArrayNotHasKey('token', $badge->getAttributes());

        $provider = new LumoAuthUserProvider($stack);
        foreach ([$badge->getAttributes(), []] as $attributes) { // Symfony before 7.3 passes no attributes
            $user = $provider->loadUserByIdentifier($badge->getUserIdentifier(), $attributes);
            self::assertInstanceOf(LumoAuthUser::class, $user);
            self::assertSame(self::SUB, $user->getSub());
            self::assertSame(['orders:read'], $user->scopes());
            self::assertSame('client_abc', $user->clientId());
            self::assertFalse($user->isAgent());
            self::assertNull($user->agentId());
            self::assertSame(['billing'], $user->tokenRoles());
            self::assertSame(['ROLE_USER'], $user->getRoles());
            self::assertSame($token, $user->token());
            self::assertStringNotContainsString($token, print_r($user, true) . serialize($user));
        }

        // A token without the identifier claim is refused.
        $other = new LumoAuthAccessTokenHandler($this->lumo(), 'email', self::API);
        $this->keys();
        $this->expectException(BadCredentialsException::class);
        $this->expectExceptionMessage('The access token is not accepted.');
        $other->getUserBadgeFrom(self::signed());
    }

    public function testSymfonyBundleKeepsTheKeysAndTheUsedProofsInCacheApp(): void
    {
        $pool = new ArrayCachePool();
        $lumo = $this->lumo();
        $container = function (bool $withCache, array $config = ['audience' => self::API]) use ($pool): \Symfony\Component\DependencyInjection\ContainerBuilder {
            $container = new \Symfony\Component\DependencyInjection\ContainerBuilder();
            foreach (['kernel.environment' => 'test', 'kernel.debug' => false, 'kernel.build_dir' => sys_get_temp_dir(), 'kernel.project_dir' => sys_get_temp_dir()] as $name => $value) {
                $container->setParameter($name, $value);
            }
            $container->register('test.psr18')->setSynthetic(true)->setPublic(true);
            $container->register('request_stack', RequestStack::class)->setPublic(true);
            if ($withCache) {
                $container->register('cache.app')->setSynthetic(true)->setPublic(true);
            }
            $bundle = new \LumoAuth\Symfony\LumoAuthBundle();
            $bundle->build($container);
            $bundle->getContainerExtension()->load([$config + ['http_client' => 'test.psr18', 'url' => 'https://app.lumoauth.dev', 'org_id' => 'acme']], $container);
            foreach ([LumoAuthAccessTokenHandler::class, LumoAuthAuthenticationFailureHandler::class, LumoAuthAccessTokenExtractor::class, LumoAuthUserProvider::class] as $id) {
                $container->getDefinition($id)->setPublic(true);
            }
            $container->compile(true);
            $container->set('test.psr18', $this->fake);
            if ($withCache) {
                $container->set('cache.app', $pool);
            }

            return $container;
        };
        $dpop = DpopProofSigner::generate();
        $bound = self::signed(['cnf' => ['jkt' => $dpop->thumbprint()]]);
        $proof = $dpop->createProof('GET', self::URL, $bound);
        $this->keys();
        $first = $container(true);
        $first->get('request_stack')->push(SymfonyRequest::create(self::URL, server: ['HTTP_AUTHORIZATION' => 'DPoP ' . $bound, 'HTTP_DPOP' => $proof]));
        self::assertSame(self::SUB, $first->get(LumoAuthAccessTokenHandler::class)->getUserBadgeFrom($bound)->getUserIdentifier());
        self::assertInstanceOf(LumoAuthAccessTokenExtractor::class, $first->get(LumoAuthAccessTokenExtractor::class));

        $second = $container(true);
        $request = SymfonyRequest::create(self::URL, server: ['HTTP_AUTHORIZATION' => 'DPoP ' . $bound, 'HTTP_DPOP' => $proof]);
        $second->get('request_stack')->push($request);
        try {
            $second->get(LumoAuthAccessTokenHandler::class)->getUserBadgeFrom($bound);
            self::fail('the second container accepted a used proof');
        } catch (BadCredentialsException $e) {
            $response = $second->get(LumoAuthAuthenticationFailureHandler::class)->onAuthenticationFailure($request, $e);
            self::assertSame(401, $response->getStatusCode());
            self::assertSame('DPoP ' . self::REFUSED, $response->headers->get('WWW-Authenticate'));
        }
        self::assertCount(2, $this->fake->requests, 'the second container read the keys from cache.app');
        self::assertCount(2, $pool->values, 'the key set and one used proof');

        // Without cache.app the container still compiles; each handler fetches the keys.
        $this->keys();
        self::assertSame(self::SUB, $container(false)->get(LumoAuthAccessTokenHandler::class)->getUserBadgeFrom(self::signed())->getUserIdentifier());
        self::assertCount(4, $this->fake->requests);

        // An application that uses only the API client compiles and works without an audience.
        putenv('LUMOAUTH_AUDIENCE');
        $plain = $container(true, ['audience' => '']);
        self::assertInstanceOf(LumoAuth::class, $plain->get(LumoAuth::class));
        // An empty key in .env means that no key is set.
        self::assertNull($container(true, ['api_key' => ''])->get(LumoAuth::class)->http()->apiKey());
        // The handler says what to set when the firewall first needs it.
        $this->expectException(LumoAuthConfigError::class);
        $this->expectExceptionMessage('Set the audience to the Resource URI of this API');
        $plain->get(LumoAuthAccessTokenHandler::class);
    }

    public function testSymfonyHandlerAnswers503WhenTheKeysCannotBeRead(): void
    {
        $down = new FakeTransportException('connection refused by app.lumoauth.dev');
        $handler = new LumoAuthAccessTokenHandler($this->lumo(), 'sub', self::API);
        $this->fake->fail($down)->fail($down);
        try {
            $handler->getUserBadgeFrom(self::signed());
            self::fail('the token was accepted');
        } catch (ServiceUnavailableHttpException $e) {
            self::assertSame(503, $e->getStatusCode());
            self::assertSame('The access token cannot be checked right now.', $e->getMessage());
            self::assertSame('no-store', $e->getHeaders()['Cache-Control']);
            self::assertInstanceOf(LumoAuthError::class, $e->getPrevious());
        }
    }

    public function testSymfonyUserProviderBuildsATokenUser(): void
    {
        $provider = new LumoAuthUserProvider();
        $user = $provider->loadUserByIdentifier('maya@example.com', ['sub' => self::SUB, 'email' => 'maya@example.com']);
        self::assertInstanceOf(LumoAuthUser::class, $user);
        self::assertSame('maya@example.com', $user->getUserIdentifier());
        self::assertSame(self::SUB, $user->getSub());
        self::assertSame(['ROLE_USER'], $user->getRoles());
        self::assertNull($user->token());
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

        // Only the boolean true is a grant.
        foreach ([['allowed' => 'true'], ['allowed' => 1], '{}', ['result' => true]] as $answer) {
            $this->fake->queue(200, $answer);
            self::assertSame(VoterInterface::ACCESS_DENIED, $voter->vote($token, null, ['documents.edit']), json_encode($answer));
        }

        // Roles, other voters' attributes and checks with a subject are not LumoAuth's.
        $sent = count($this->fake->requests);
        self::assertSame(VoterInterface::ACCESS_ABSTAIN, $voter->vote($token, null, ['ROLE_ADMIN']));
        self::assertSame(VoterInterface::ACCESS_ABSTAIN, $voter->vote($token, null, ['POST_EDIT']));
        self::assertSame(VoterInterface::ACCESS_ABSTAIN, $voter->vote($token, new \stdClass(), ['documents.edit']));
        self::assertCount($sent, $this->fake->requests);

        // LumoAuth cannot be asked: the vote is a denial.
        $this->fake->fail(new FakeTransportException('connection refused'));
        self::assertSame(VoterInterface::ACCESS_DENIED, $voter->vote($token, null, ['documents.edit']));
        $this->fake->queue(500, ['error' => 'server_error']);
        self::assertSame(VoterInterface::ACCESS_DENIED, $voter->vote($token, null, ['documents.edit']));
    }

    public function testSymfonyVoterNeverSendsALocalUserNameToLumoAuth(): void
    {
        $local = new UsernamePasswordToken(new InMemoryUser('ada', null), 'main', ['ROLE_USER']);
        $voter = new LumoAuthPermissionVoter($this->client());
        self::assertSame(VoterInterface::ACCESS_DENIED, $voter->vote($local, null, ['documents.edit']));
        // A user without a verified sub claim has no LumoAuth user ID either.
        self::assertSame(VoterInterface::ACCESS_DENIED, $voter->vote(new UsernamePasswordToken(new LumoAuthUser('ada@acme.com', ['email' => 'ada@acme.com']), 'api', ['ROLE_USER']), null, ['documents.edit']));
        self::assertSame([], $this->fake->requests);

        // The application says which LumoAuth user a local user is.
        $resolver = new class () implements LumoAuthSubjectResolverInterface {
            public ?string $sub = null;

            public function subjectOf(\Symfony\Component\Security\Core\User\UserInterface $user): ?string
            {
                return $user->getUserIdentifier() === 'ada' ? $this->sub : null;
            }
        };
        $voter = new LumoAuthPermissionVoter($this->client(), subjectResolver: $resolver);
        foreach ([null, '', ' '] as $none) {
            $resolver->sub = $none;
            self::assertSame(VoterInterface::ACCESS_DENIED, $voter->vote($local, null, ['documents.edit']));
        }
        self::assertSame([], $this->fake->requests);
        $resolver->sub = self::SUB;
        $this->fake->queue(200, ['allowed' => true]);
        self::assertSame(VoterInterface::ACCESS_GRANTED, $voter->vote($local, null, ['documents.edit']));
        self::assertSame(['type' => 'user', 'id' => self::SUB], $this->fake->lastJson()['subject']);
    }

    public function testSymfonyBundlePassesTheSubjectResolverToTheVoter(): void
    {
        $container = new \Symfony\Component\DependencyInjection\ContainerBuilder();
        foreach (['kernel.environment' => 'test', 'kernel.debug' => false, 'kernel.build_dir' => sys_get_temp_dir(), 'kernel.project_dir' => sys_get_temp_dir()] as $name => $value) {
            $container->setParameter($name, $value);
        }
        $extension = (new \LumoAuth\Symfony\LumoAuthBundle())->getContainerExtension();
        $extension->load([['org_id' => 'acme']], $container);
        self::assertNull($container->getDefinition(LumoAuthPermissionVoter::class)->getArgument('$subjectResolver'));
        $extension->load([['org_id' => 'acme', 'subject_resolver' => 'app.subject']], $container);
        self::assertSame('app.subject', (string) $container->getDefinition(LumoAuthPermissionVoter::class)->getArgument('$subjectResolver'));
    }

    public function testSymfonySessionUserEndsWithTheAccessToken(): void
    {
        $provider = new LumoAuthUserProvider();
        $user = new LumoAuthUser(self::SUB, ['sub' => self::SUB, 'exp' => time() + 60]);
        self::assertSame($user, $provider->refreshUser($user));
        $this->expectException(UserNotFoundException::class);
        $provider->refreshUser(new LumoAuthUser(self::SUB, ['sub' => self::SUB, 'exp' => time() - 1]));
    }

    public function testSymfonyEntryPointSendsTheChallenge(): void
    {
        $response = (new LumoAuthEntryPoint())->start(SymfonyRequest::create('/api/me'));
        self::assertSame(401, $response->getStatusCode());
        self::assertSame('Bearer realm="api"', $response->headers->get('WWW-Authenticate'));
    }
}
