<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use Illuminate\Http\Request as LaravelRequest;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Http\UpstreamFailure;
use LumoAuth\Laravel\Http\Middleware\RequirePermission;
use LumoAuth\Laravel\Http\UpstreamFailureException;
use LumoAuth\Symfony\Security\LumoAuthPermissionVoter;
use LumoAuth\Symfony\Security\LumoAuthUpstreamFailureListener;
use LumoAuth\Symfony\Security\LumoAuthUser;
use LumoAuth\Tests\Support\ContractFiles;
use LumoAuth\Tests\Support\FakeHttpClient;
use LumoAuth\Tests\Support\FakeTransportException;
use Psr\Log\AbstractLogger;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

/**
 * What the caller of an application gets when a guard asked LumoAuth and got no decision
 * (sdk-contract/vectors/upstream-failure.json), and that no guard keeps an answer
 * (sdk-contract/vectors/permission-cache.json). The guards of the PHP packages ask with
 * the application's API key, so the cases with the caller's own token do not apply.
 */
final class UpstreamFailureTest extends TestCase
{
    private const SUB = '0195f3c2-0000-7000-8000-000000000001';
    private const UPSTREAM_TEXT = 'UPSTREAM-TEXT-THAT-MUST-NOT-LEAVE';

    /** @var list<array{0: string, 1: string, 2: array<string, mixed>}> */
    private array $log = [];

    /** @return list<array<string, mixed>> the cases that the PHP guards can meet */
    private function cases(): array
    {
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract is not checked out next to sdk-php.');
        }
        $vector = ContractFiles::load('vectors/upstream-failure.json');
        self::assertSame(['503' => ['error' => 'temporarily_unavailable'], '502' => ['error' => 'server_error']], array_map(static fn (array $b): array => $b, $vector['error_bodies']));
        $cases = array_values(array_filter($vector['cases'], static fn (array $case): bool => $case['credential'] === 'application'));
        self::assertCount(15, $cases);

        return $cases;
    }

    private function logger(): AbstractLogger
    {
        $this->log = [];

        return new class ($this->log) extends AbstractLogger {
            /** @param list<array{0: string, 1: string, 2: array<string, mixed>}> $log */
            public function __construct(private array &$log)
            {
            }

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->log[] = [(string) $level, (string) $message, $context];
            }
        };
    }

    /** Queue LumoAuth's answer of a case. Every error body carries a text that must not reach the caller. */
    private function queueUpstream(array $upstream): void
    {
        if (($upstream['network_error'] ?? false) || ($upstream['timeout'] ?? false)) {
            $this->fake->fail(new FakeTransportException(self::UPSTREAM_TEXT));

            return;
        }
        $body = $upstream['body'] ?? null;
        if (is_array($body) && isset($body['error'])) {
            $body['error_description'] = self::UPSTREAM_TEXT;
        }
        $this->fake->queue($upstream['status'], $body === [] ? '{}' : $body, $upstream['headers'] ?? []);
    }

    /**
     * @param array<string, mixed> $case
     * @param array<string, string|null> $headers the headers of the answer to the caller
     */
    private function assertCase(array $case, string $where, int|string $status, array $headers, string $body): void
    {
        $name = $where . ': ' . $case['name'];
        if (isset($case['caller_status_one_of'])) {
            self::assertContains($status, $case['caller_status_one_of'], $name);
        } else {
            self::assertSame($case['caller_status'], $status, $name);
        }
        $failed = $status === 503 || $status === 502;
        // The reason is logged once per failure, at warning level, and a decision is not logged.
        self::assertCount($failed ? 1 : 0, $this->log, $name);
        if (!$failed) {
            return;
        }
        self::assertSame('warning', $this->log[0][0], $name);
        self::assertStringNotContainsString('lk_test', json_encode($this->log), $name);
        self::assertSame(['error' => $status === 503 ? 'temporarily_unavailable' : 'server_error'], array_intersect_key((array) json_decode($body, true), ['error' => 1]), $name);
        self::assertStringContainsString('no-store', (string) ($headers['Cache-Control'] ?? ''), $name);
        self::assertSame($case['caller_headers']['Retry-After'] ?? null, $headers['Retry-After'] ?? null, $name);
        // Nothing of LumoAuth's answer reaches the caller.
        foreach ([self::UPSTREAM_TEXT, 'invalid_token', 'insufficient_scope', 'invalid_request', 'HTTP 4', 'HTTP 5', '<html>'] as $text) {
            self::assertStringNotContainsString($text, $body . json_encode($headers), $name);
        }
    }

    // ── Symfony: the voter and the listener ───────────────────────────────

    /** @return array{0: int|string, 1: array<string, string|null>, 2: string, 3: ExceptionEvent|null} */
    private function symfony(LumoAuthPermissionVoter $voter, RequestStack $stack, array $accept = ['HTTP_ACCEPT' => 'application/json'], ?AccessDeniedException $denied = null): array
    {
        $request = Request::create('https://app.acme.test/documents/7', 'PUT', server: $accept);
        $stack->push($request);
        try {
            $token = new UsernamePasswordToken(new LumoAuthUser(self::SUB, ['sub' => self::SUB]), 'main', ['ROLE_USER']);
            if ((new AccessDecisionManager([$voter]))->decide($token, ['documents.edit'])) {
                return ['pass', [], '', null];
            }
            // What #[IsGranted('documents.edit')] and denyAccessUnlessGranted() throw.
            if ($denied === null) {
                $denied = new AccessDeniedException();
                $denied->setAttributes(['documents.edit']);
            }
            $event = new ExceptionEvent($this->createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST, $denied);
            (new LumoAuthUpstreamFailureListener())->onKernelException($event);
            $response = $event->getResponse();
            if ($response !== null) {
                return [$response->getStatusCode(), ['Cache-Control' => $response->headers->get('Cache-Control'), 'Retry-After' => $response->headers->get('Retry-After')], (string) $response->getContent(), $event];
            }

            // Symfony's firewall answers an access denial of a signed-in person with 403.
            return [$event->getThrowable() instanceof HttpException ? $event->getThrowable()->getStatusCode() : 403, [], '', $event];
        } finally {
            $stack->pop();
        }
    }

    public function testSymfonyAnswersEveryCaseOfTheVector(): void
    {
        foreach ($this->cases() as $case) {
            $this->fake = new FakeHttpClient();
            $stack = new RequestStack();
            $voter = new LumoAuthPermissionVoter($this->client(), 'sub', $this->logger(), $stack);
            $this->queueUpstream($case['upstream']);
            [$status, $headers, $body] = $this->symfony($voter, $stack);
            $this->assertCase($case, 'symfony', $status, $headers, $body);
            self::assertCount(1, $this->fake->requests, $case['name']);
            self::assertSame('lk_test', $this->fake->last()->getHeaderLine('X-API-Key'));
        }
    }

    public function testSymfonyHtmlClientsGetTheErrorPageAndOtherDenialsStay403(): void
    {
        $stack = new RequestStack();
        $voter = new LumoAuthPermissionVoter($this->client(), 'sub', $this->logger(), $stack);

        // A browser: the listener replaces the denial with an HTTP exception, and the application renders its page.
        $this->fake->queue(429, ['error' => 'rate_limit_exceeded', 'error_description' => self::UPSTREAM_TEXT], ['Retry-After' => '7']);
        [$status, , , $event] = $this->symfony($voter, $stack, ['HTTP_ACCEPT' => 'text/html,application/xhtml+xml']);
        self::assertSame(503, $status);
        self::assertNull($event->getResponse());
        $thrown = $event->getThrowable();
        self::assertInstanceOf(HttpException::class, $thrown);
        self::assertSame(['Cache-Control' => 'no-store', 'Retry-After' => '7'], $thrown->getHeaders());
        self::assertStringNotContainsString(self::UPSTREAM_TEXT, $thrown->getMessage());
        self::assertInstanceOf(AccessDeniedException::class, $thrown->getPrevious());

        // The failure of documents.edit does not explain a denial that names another attribute.
        $other = new AccessDeniedException();
        $other->setAttributes(['ROLE_ADMIN']);
        $this->fake->queue(500);
        [$status, , , $event] = $this->symfony($voter, $stack, denied: $other);
        self::assertSame(403, $status);
        self::assertSame($other, $event->getThrowable());

        // A denial without attributes on a request with a failed check is the failure.
        $this->fake->queue(401, ['error' => 'invalid_token']);
        [$status] = $this->symfony($voter, $stack, denied: new AccessDeniedException());
        self::assertSame(502, $status);

        // #[IsGranted('documents.edit', statusCode: 403)] throws a plain HTTP exception.
        $request = Request::create('/documents/7', server: ['HTTP_ACCEPT' => 'application/json']);
        $request->attributes->set(LumoAuthPermissionVoter::FAILURE_ATTRIBUTE, ['documents.edit' => UpstreamFailure::unreadableAnswer()]);
        $event = new ExceptionEvent($this->createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST, new HttpException(403, 'Access Denied.'));
        (new LumoAuthUpstreamFailureListener())->onKernelException($event);
        self::assertInstanceOf(JsonResponse::class, $event->getResponse());
        self::assertSame(502, $event->getResponse()->getStatusCode());
        self::assertSame(['error' => 'server_error', 'error_description' => 'The permission check could not be completed.'], json_decode((string) $event->getResponse()->getContent(), true));

        // Without a record, and for another error, the listener does nothing.
        foreach ([[new AccessDeniedException(), []], [new \RuntimeException('boom'), ['documents.edit' => UpstreamFailure::unreadableAnswer()]], [new HttpException(404), ['documents.edit' => UpstreamFailure::unreadableAnswer()]]] as [$error, $record]) {
            $request = Request::create('/documents/7');
            $request->attributes->set(LumoAuthPermissionVoter::FAILURE_ATTRIBUTE, $record);
            $event = new ExceptionEvent($this->createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST, $error);
            (new LumoAuthUpstreamFailureListener())->onKernelException($event);
            self::assertNull($event->getResponse());
            self::assertSame($error, $event->getThrowable());
        }
    }

    public function testSymfonyVoterAnswersNoOutsideAGuardKeepsNoAnswerAndThrowsAConfigurationError(): void
    {
        $token = new UsernamePasswordToken(new LumoAuthUser(self::SUB, ['sub' => self::SUB]), 'main', ['ROLE_USER']);
        // A question outside a guard and outside a request, such as a console command: the answer is no.
        $voter = new LumoAuthPermissionVoter($this->client(), 'sub', $this->logger());
        $this->fake->fail(new FakeTransportException('connection refused'));
        self::assertSame(VoterInterface::ACCESS_DENIED, $voter->vote($token, null, ['documents.edit']));
        self::assertCount(1, $this->log);

        // Two equal questions are two requests: an allowance is not kept, and neither is a denial.
        $sent = count($this->fake->requests);
        $this->fake->queue(200, ['allowed' => true])->queue(200, ['allowed' => false])->queue(200, ['allowed' => true]);
        self::assertSame(VoterInterface::ACCESS_GRANTED, $voter->vote($token, null, ['documents.edit']));
        self::assertSame(VoterInterface::ACCESS_DENIED, $voter->vote($token, null, ['documents.edit']), 'the permission was revoked');
        self::assertSame(VoterInterface::ACCESS_GRANTED, $voter->vote($token, null, ['documents.edit']));
        self::assertCount($sent + 3, $this->fake->requests);

        // A configuration error of the SDK is the application's fault: it is thrown.
        $broken = $this->client(apiKey: null, tokenProvider: static function (): string {
            throw new LumoAuthConfigError('The client has no credential.');
        });
        $this->expectException(LumoAuthConfigError::class);
        (new LumoAuthPermissionVoter($broken))->vote($token, null, ['documents.edit']);
    }

    public function testTheBundleRegistersTheListenerWithTheVoter(): void
    {
        $load = static function (array $config): \Symfony\Component\DependencyInjection\ContainerBuilder {
            $container = new \Symfony\Component\DependencyInjection\ContainerBuilder();
            foreach (['kernel.environment' => 'test', 'kernel.debug' => false, 'kernel.build_dir' => sys_get_temp_dir(), 'kernel.project_dir' => sys_get_temp_dir()] as $name => $value) {
                $container->setParameter($name, $value);
            }
            $bundle = new \LumoAuth\Symfony\LumoAuthBundle();
            $bundle->build($container);
            $bundle->getContainerExtension()->load([$config + ['url' => 'https://app.lumoauth.dev', 'org_id' => 'acme']], $container);

            return $container;
        };
        $container = $load([]);
        $tags = $container->getDefinition(LumoAuthUpstreamFailureListener::class)->getTag('kernel.event_listener');
        // Above the firewall's exception listener (priority 1), which would answer 403.
        self::assertSame([['event' => 'kernel.exception', 'method' => 'onKernelException', 'priority' => 8]], $tags);
        self::assertSame('request_stack', (string) $container->getDefinition(LumoAuthPermissionVoter::class)->getArgument('$requestStack'));

        $without = $load(['permission_voter' => false]);
        self::assertFalse($without->hasDefinition(LumoAuthPermissionVoter::class));
        self::assertFalse($without->hasDefinition(LumoAuthUpstreamFailureListener::class));
    }

    // ── Laravel: the lumoauth.permission middleware ───────────────────────

    /** @return array{0: int|string, 1: array<string, string|null>, 2: string, 3: \Throwable|null} */
    private function laravel(RequirePermission $middleware, array $accept = ['HTTP_ACCEPT' => 'application/json']): array
    {
        $request = LaravelRequest::create('https://app.acme.test/documents/7', 'PUT', server: $accept);
        $request->setUserResolver(static fn (): array => ['lumoauth_sub' => self::SUB]);
        try {
            $middleware->handle($request, static fn (): \Symfony\Component\HttpFoundation\Response => new JsonResponse(['saved' => true]), 'documents.edit', 'documents.view');

            return ['pass', [], '', null];
        } catch (UpstreamFailureException $e) {
            $response = $e->render($request);
            self::assertSame($e->getHeaders(), ['Cache-Control' => 'no-store'] + ($e->failure->retryAfter === null ? [] : ['Retry-After' => (string) $e->failure->retryAfter]));
            // The message of the exception is the fixed text, which Laravel may show on its error page.
            self::assertSame($e->failure->description(), $e->getMessage());
            if ($response === false) {
                return [$e->getStatusCode(), ['Cache-Control' => $e->getHeaders()['Cache-Control'] ?? null, 'Retry-After' => $e->getHeaders()['Retry-After'] ?? null], '', $e];
            }
            self::assertSame($e->getStatusCode(), $response->getStatusCode());

            return [$response->getStatusCode(), ['Cache-Control' => $response->headers->get('Cache-Control'), 'Retry-After' => $response->headers->get('Retry-After')], (string) $response->getContent(), $e];
        } catch (HttpException $e) {
            return [$e->getStatusCode(), [], $e->getMessage(), $e];
        }
    }

    public function testLaravelAnswersEveryCaseOfTheVector(): void
    {
        $this->needLaravel();
        RequirePermission::resolveSubjectUsing(null);
        foreach ($this->cases() as $case) {
            $this->fake = new FakeHttpClient();
            $middleware = new RequirePermission($this->client(), 'lumoauth_sub', $this->logger());
            $this->queueUpstream($case['upstream']);
            [$status, $headers, $body] = $this->laravel($middleware);
            $this->assertCase($case, 'laravel', $status, $headers, $body);
            self::assertCount(1, $this->fake->requests, $case['name']);
            self::assertSame(['permissions' => ['documents.edit', 'documents.view'], 'subject' => ['type' => 'user', 'id' => self::SUB]], $this->fake->lastJson());
        }
    }

    public function testLaravelHtmlClientsGetTheErrorPageNoAnswerIsKeptAndAConfigurationErrorIsThrown(): void
    {
        $this->needLaravel();
        RequirePermission::resolveSubjectUsing(null);
        $middleware = new RequirePermission($this->client(), 'lumoauth_sub', $this->logger());

        // A browser: render() returns false, and Laravel shows its page for the status of the exception.
        $this->fake->queue(503, null, ['Retry-After' => '30']);
        [$status, $headers, $body, $e] = $this->laravel($middleware, ['HTTP_ACCEPT' => 'text/html']);
        self::assertSame(503, $status);
        self::assertInstanceOf(UpstreamFailureException::class, $e);
        self::assertFalse($e->render(LaravelRequest::create('/documents/7', server: ['HTTP_ACCEPT' => 'text/html'])));
        self::assertSame('', $body);
        self::assertSame('The permission check is not available at the moment. Try again later.', $e->getMessage());
        self::assertNull($e->getPrevious(), "the exception does not carry LumoAuth's error");
        self::assertSame('no-store', $headers['Cache-Control']);
        self::assertSame('30', $headers['Retry-After']);

        // A guard that names no permission is a fault of the application, never a pass.
        $asked = count($this->fake->requests);
        $request = LaravelRequest::create('/documents/7');
        $request->setUserResolver(static fn (): array => ['lumoauth_sub' => self::SUB]);
        try {
            $middleware->handle($request, static fn () => self::fail('the request passed'));
            self::fail('no error');
        } catch (LumoAuthConfigError) {
            self::assertCount($asked, $this->fake->requests);
        }

        // Two equal requests are two requests to LumoAuth: a revoked permission stops at the next request.
        $sent = count($this->fake->requests);
        $this->fake->queue(200, ['allowed' => true])->queue(200, ['allowed' => false])->queue(200, ['allowed' => true]);
        self::assertSame(['pass', 403, 'pass'], [$this->laravel($middleware)[0], $this->laravel($middleware)[0], $this->laravel($middleware)[0]]);
        self::assertCount($sent + 3, $this->fake->requests);

        $broken = new RequirePermission($this->client(apiKey: null, tokenProvider: static function (): string {
            throw new LumoAuthConfigError('The client has no credential.');
        }), 'lumoauth_sub');
        $this->expectException(LumoAuthConfigError::class);
        $this->laravel($broken);
    }

    // ── The core client ───────────────────────────────────────────────────

    /** sdk-contract/vectors/permission-cache.json: no client keeps the answer of an authorization question. */
    public function testTwoEqualChecksAreTwoRequests(): void
    {
        $lumo = $this->client();
        $this->fake->queue(200, ['allowed' => true])->queue(200, ['allowed' => false]);
        self::assertTrue($lumo->permissions->check('document.edit', ['resource_id' => 'doc-1'], userId: 'u1'));
        self::assertFalse($lumo->permissions->check('document.edit', ['resource_id' => 'doc-1'], userId: 'u1'), 'the second answer is read, not the first one');
        self::assertCount(2, $this->fake->requests);
        self::assertSame((string) $this->fake->requests[0]->getBody(), (string) $this->fake->requests[1]->getBody());

        // The same holds for the other questions.
        foreach ([
            'checkAll' => static fn (): bool => $lumo->permissions->checkAll(['a.b'], userId: 'u1'),
            'checkAny' => static fn (): bool => $lumo->permissions->checkAny(['a.b'], userId: 'u1'),
            'zanzibar' => static fn (): bool => $lumo->zanzibar->check('document:1', 'viewer', 'user:u1'),
            'abac' => static fn (): bool => $lumo->abac->isAllowed('document', 'read', 'doc-1', ['department' => 'finance']),
        ] as $what => $ask) {
            $sent = count($this->fake->requests);
            $this->fake->queue(200, ['allowed' => true])->queue(200, ['allowed' => false]);
            self::assertSame([true, false], [$ask(), $ask()], $what);
            self::assertCount($sent + 2, $this->fake->requests, $what);
        }
    }

    public function testTheFailureTable(): void
    {
        $lumo = $this->client();
        $failure = function (int $status, mixed $body = null, array $headers = []) use ($lumo): ?UpstreamFailure {
            $this->fake->queue($status, $body, $headers);
            try {
                $lumo->permissions->check('a.b', userId: 'u1');
            } catch (\LumoAuth\Error\LumoAuthError $e) {
                return UpstreamFailure::fromError($e);
            }
            self::fail('expected an error');
        };
        self::assertNull($failure(404, ['error' => 'SUBJECT_NOT_FOUND']), 'an unknown subject is a denial');
        self::assertSame([503, 7], [$failure(429, null, ['Retry-After' => '7'])->status, $failure(429, null, ['Retry-After' => '7'])->retryAfter]);
        // A date or a fraction is not a whole number of seconds: no Retry-After is passed on.
        self::assertNull($failure(429, null, ['Retry-After' => '1.5'])->retryAfter);
        self::assertNull($failure(429, ['error' => 'budget_exceeded'], ['Retry-After' => 'soon'])->retryAfter);
        self::assertSame(503, $failure(429, ['error' => 'limit_exceeded', 'retry_after' => 60])->status);
        foreach ([500, 502, 503, 504] as $status) {
            self::assertSame(503, $failure($status)->status);
        }
        foreach ([400, 401, 402, 403, 409, 422] as $status) {
            $f = $failure($status, ['error' => 'some_code', 'error_description' => self::UPSTREAM_TEXT]);
            self::assertSame([502, 'server_error', null], [$f->status, $f->errorCode(), $f->retryAfter]);
            self::assertStringNotContainsString(self::UPSTREAM_TEXT, json_encode($f->body()) . json_encode($f->headers()));
            self::assertStringContainsString(self::UPSTREAM_TEXT, $f->reason(), 'the reason is for the log');
        }
    }
}
