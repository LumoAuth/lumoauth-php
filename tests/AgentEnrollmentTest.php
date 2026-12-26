<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Enrollment\EnrollmentStore;
use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthApprovalDeniedError;
use LumoAuth\Error\LumoAuthApprovalTimeoutError;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Error\LumoAuthRateLimitError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Jose\Jws;
use LumoAuth\Jose\SigningKey;
use LumoAuth\LumoAuthAgent;
use LumoAuth\OAuth\ClientAssertionSigner;
use LumoAuth\Tests\Support\ContractFiles;
use LumoAuth\Tests\Support\EnrollmentServer;
use LumoAuth\Tests\Support\FakeTransportException;
use LumoAuth\TraceContext;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\RequestInterface;

/** sdk-contract/vectors/agent-enrollment.json */
final class AgentEnrollmentTest extends TestCase
{
    private const BASE = 'https://app.lumoauth.dev';
    private const ORG = 'acme';

    /** @var array<string, mixed> */
    private array $vector;
    private EnrollmentServer $server;
    private string $home;
    private float $now = 1_800_000_000.0;
    /** @var list<float> */
    private array $sleeps = [];

    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract is not checked out next to sdk-php.');
        }
        $this->vector = ContractFiles::load('vectors/agent-enrollment.json');
        $this->server = new EnrollmentServer();
        $this->home = sys_get_temp_dir() . '/lumoauth-enroll-' . bin2hex(random_bytes(6));
    }

    #[\Override]
    protected function tearDown(): void
    {
        // PHPUnit calls tearDown() also when setUp() skips the test, before $home is set.
        if (isset($this->home) && is_dir($this->home)) {
            $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->home, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($files as $file) {
                $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
            }
            rmdir($this->home);
        }
    }

    /** @return array<string, mixed> the options that every agent of this test shares */
    private function address(): array
    {
        $factory = new Psr17Factory();

        return [
            'baseUrl' => self::BASE,
            'orgId' => self::ORG,
            'home' => $this->home,
            'httpClient' => $this->server,
            'requestFactory' => $factory,
            'streamFactory' => $factory,
            'clock' => fn (): float => $this->now,
            'sleep' => function (float $seconds): void {
                $this->sleeps[] = $seconds;
                $this->now += $seconds;
            },
        ];
    }

    /**
     * @param array<string, mixed> $options
     * @return array{0: LumoAuthAgent, 1: string} the agent and what enroll() wrote for a person
     */
    private function enroll(array $options = []): array
    {
        $output = fopen('php://memory', 'w+');
        $agent = LumoAuthAgent::enroll(...$options + ['capabilities' => ['invoices:read'], 'output' => $output] + $this->address());
        rewind($output);

        return [$agent, (string) stream_get_contents($output)];
    }

    /** @return array<string, mixed> the 200 answer of the vector's poll cases */
    private function approved(): array
    {
        foreach ($this->vector['poll_cases'] as $case) {
            if (($case['status'] ?? null) === 200 && ($case['body']['agent_id'] ?? '') !== '') {
                return $case['body'];
            }
        }
        self::fail('The vector has no approved poll case.');
    }

    /** The approved answer for the key that enroll() made (the server learns it from the start request). */
    private function approve(): void
    {
        $this->server->poll(200, $this->approved());
    }

    public function testAnApprovalThatNamesAnotherKeyStoresNothing(): void
    {
        $this->server->keepKeyId = true;
        $this->approve();
        try {
            $this->enroll();
            self::fail('An approval for another key must be refused.');
        } catch (LumoAuthValidationError) {
        }
        self::assertDirectoryDoesNotExist($this->paths());
    }

    /** @return array<string, string> */
    private static function form(RequestInterface $request): array
    {
        parse_str((string) $request->getBody(), $form);

        /** @var array<string, string> $form */
        return $form;
    }

    private function paths(): string
    {
        return $this->home . '/agents/app.lumoauth.dev/' . self::ORG;
    }

    public function testTheStartRequestHoldsThePublicKeyAndNoCredential(): void
    {
        $case = $this->vector['start_request'];
        $this->fake->queue(200, $case['answer']);
        // The client has an API key: an enrollment request must not carry it.
        $start = $this->client(baseUrl: self::BASE, orgId: self::ORG)->agents->startEnrollment(
            $case['public_jwk'],
            $case['input']['capabilities'],
            name: $case['input']['name'],
            hostLabel: $case['input']['host_label'],
            delegation: $case['input']['delegation'],
        );
        $request = $this->fake->last();
        self::assertSame('POST', $request->getMethod());
        self::assertSame(self::BASE . '/orgs/acme/api/v1/agents/enrollments', (string) $request->getUri());
        self::assertSame($case['body'], $this->fake->lastJson());
        self::assertSame($case['thumbprint'], $this->fake->lastJson()['jwks']['keys'][0]['kid']);
        self::assertFalse($request->hasHeader('Authorization'));
        self::assertFalse($request->hasHeader('X-API-Key'));
        self::assertTrue(TraceContext::isValidTraceparent($request->getHeaderLine('traceparent')));

        self::assertSame($case['shown'], $start->shown());
        self::assertSame($case['fingerprint'], EnrollmentStore::fingerprint($case['thumbprint']));
        self::assertSame($case['answer']['interval'], $start->interval);
        // The enrollment code is in no debug form and the object cannot be serialized.
        $dump = print_r($start, true) . var_export($start->__debugInfo(), true) . json_encode($start);
        self::assertStringNotContainsString($case['answer']['enrollment_code'], $dump);
        self::assertSame($case['answer']['enrollment_code'], $start->enrollmentCode());
        try {
            serialize($start);
            self::fail('An EnrollmentStart must not be serialized.');
        } catch (\LogicException) {
        }
    }

    public function testDefaultsOfTheStartRequest(): void
    {
        $key = SigningKey::generate('ES256');
        $factory = new Psr17Factory();
        $lumo = new \LumoAuth\LumoAuth(baseUrl: self::BASE, orgId: self::ORG, httpClient: $this->server, requestFactory: $factory, streamFactory: $factory);
        $lumo->agents->startEnrollment($key, ['invoices:read']);
        $body = (array) json_decode((string) $this->server->requests[0]->getBody(), true);
        $machine = (string) gethostname();
        self::assertStringEndsWith(' on ' . $machine, $body['name']);
        self::assertSame($machine, $body['host_label']);
        self::assertSame('other', $body['host']);
        self::assertFalse($body['delegation']);
        self::assertSame([['scope' => 'invoices:read', 'risk' => 'read', 'label' => 'invoices:read', 'checked' => true]], $body['capabilities']);
        // Only the public members of the key are sent.
        self::assertSame(['kty', 'crv', 'x', 'y', 'kid', 'use', 'alg'], array_keys($body['jwks']['keys'][0]));
        self::assertSame($key->thumbprint(), $body['jwks']['keys'][0]['kid']);
    }

    public function testCapabilitiesAreCheckedBeforeAnyRequest(): void
    {
        $key = SigningKey::generate('ES256');
        $agents = $this->client(baseUrl: self::BASE, orgId: self::ORG)->agents;
        foreach ([
            'an empty list' => [],
            'more than 200 entries' => array_map(static fn (int $i): string => 'res' . $i . ':read', range(1, 201)),
            'a repeated scope' => ['invoices:read', ['scope' => 'invoices:read', 'risk' => 'write']],
            'a scope with a dot and no colon' => ['invoices.read'],
            'an entry without a scope' => [['risk' => 'read']],
        ] as $what => $capabilities) {
            try {
                $agents->startEnrollment($key, $capabilities);
                self::fail($what . ' must be refused');
            } catch (LumoAuthValidationError) {
            }
        }
        self::assertSame([], $this->fake->requests);
    }

    public function testAnotherKeyFingerprintStopsTheEnrollment(): void
    {
        $this->server->fingerprint = $this->vector['fingerprint_mismatch']['answer_key_fingerprint'];
        $shown = [];
        try {
            $this->enroll(['onCode' => static function (array $code) use (&$shown): void { $shown[] = $code; }]);
            self::fail('A mismatch of the key fingerprint must stop the enrollment.');
        } catch (LumoAuthValidationError $e) {
            self::assertStringNotContainsString(EnrollmentServer::CODE, $e->getMessage());
        }
        // No poll, nothing shown and nothing stored.
        self::assertCount(1, $this->server->requests);
        self::assertSame([], $shown);
        self::assertDirectoryDoesNotExist($this->home);
    }

    public function testEveryPollCaseOfTheVector(): void
    {
        $classes = [
            'LumoAuthApprovalDeniedError' => LumoAuthApprovalDeniedError::class,
            'LumoAuthApprovalTimeoutError' => LumoAuthApprovalTimeoutError::class,
            'LumoAuthApiError' => LumoAuthApiError::class,
            'LumoAuthRateLimitError' => LumoAuthRateLimitError::class,
            'LumoAuthValidationError' => LumoAuthValidationError::class,
        ];
        foreach ($this->vector['poll_cases'] as $i => $case) {
            $this->setUp();
            $this->sleeps = [];
            $action = $case['action'];
            $transport = ($case['transport_error'] ?? false) === true;
            $transport ? $this->server->fail(new FakeTransportException('connection refused')) : $this->server->poll($case['status'], $case['body']);
            $continues = str_contains($action, 'poll again');
            if ($continues) {
                // The flow goes on: the next poll is the approval.
                $this->approve();
            }
            try {
                [$agent] = $this->enroll();
            } catch (\Throwable $e) {
                self::assertFalse($continues, "case $i: $action, but got " . $e::class . ': ' . $e->getMessage());
                preg_match('/raise (\w+)/', $action, $m);
                self::assertInstanceOf($classes[$m[1]], $e, "case $i: $action");
                self::assertStringNotContainsString(EnrollmentServer::CODE, $e->getMessage() . $e->getTraceAsString());
                // A refused or broken enrollment stores nothing.
                self::assertDirectoryDoesNotExist($this->paths(), "case $i stored something");
                $this->tearDown();
                continue;
            }
            self::assertTrue($continues || str_contains($action, 'store'), "case $i: $action, but the call returned");
            self::assertSame($this->approved()['agent_id'], $agent->clientId);
            if ($continues) {
                self::assertCount(2, $this->server->pollRequests());
                // slow_down adds 5 seconds to the interval of the next poll.
                self::assertSame(str_contains($action, 'interval += 5') ? [5.0, 10.0] : [5.0, 5.0], $this->sleeps, "case $i");
            }
            $this->sleeps = [];
            $this->tearDown();
        }
    }

    public function testPollEnrollmentAloneGivesThePendingStateAsAValue(): void
    {
        $agents = $this->client(baseUrl: self::BASE, orgId: self::ORG)->agents;
        $this->fake->queue(400, ['error' => 'authorization_pending'])->queue(400, ['error' => 'slow_down'])->queue(200, $this->approved());
        $pending = $agents->pollEnrollment('CODE-1');
        self::assertTrue($pending->pending);
        self::assertFalse($pending->slowDown);
        self::assertSame(['enrollment_code' => 'CODE-1'], $this->fake->lastJson());
        self::assertFalse($this->fake->last()->hasHeader('Authorization'));
        self::assertFalse($this->fake->last()->hasHeader('X-API-Key'));
        self::assertTrue($agents->pollEnrollment('CODE-1')->slowDown);
        $done = $agents->pollEnrollment('CODE-1');
        self::assertFalse($done->pending);
        self::assertSame($this->approved()['agent_id'], $done->result['agent_id']);
        $this->expectException(LumoAuthValidationError::class);
        $agents->pollEnrollment('');
    }

    public function testEnrollShowsTheCodeStoresTheEnrollmentAndReturnsAReadyAgent(): void
    {
        $this->server->poll(400, ['error' => 'authorization_pending']);
        $this->approve();
        [$agent, $output] = $this->enroll();

        // Three lines for a person: the link, the code and the fingerprint.
        $fingerprint = EnrollmentStore::fingerprint((string) $this->server->thumbprint);
        $lines = explode("\n", trim($output));
        self::assertCount(3, $lines);
        self::assertStringContainsString('https://app.lumoauth.dev/orgs/acme/portal/agents/enroll?code=BCDF-GHJK', $lines[0]);
        self::assertStringContainsString('BCDF-GHJK', $lines[1]);
        self::assertStringContainsString($fingerprint, $lines[2]);
        self::assertStringNotContainsString(EnrollmentServer::CODE, $output);

        // The poll holds the enrollment code and no credential.
        $poll = $this->server->pollRequests()[0];
        self::assertSame(['enrollment_code' => EnrollmentServer::CODE], json_decode((string) $poll->getBody(), true));
        self::assertFalse($poll->hasHeader('Authorization'));
        // One public call: the start and every poll share one trace ID.
        $traces = array_unique(array_map(static fn (RequestInterface $r): ?string => TraceContext::traceIdOf($r->getHeaderLine('traceparent')), $this->server->requests));
        self::assertCount(1, $traces);
        self::assertNotNull($traces[0]);

        // The files: the directory 0700, both files 0600, the key as PKCS#8 PEM.
        $json = $this->paths() . '/default.json';
        $key = $this->paths() . '/default.key.pem';
        self::assertFileExists($json);
        self::assertFileExists($key);
        if (EnrollmentStore::hasFileModes()) {
            self::assertSame(0700, fileperms($this->paths()) & 0777);
            self::assertSame(0700, fileperms($this->home . '/agents') & 0777);
            self::assertSame(0600, fileperms($json) & 0777);
            self::assertSame(0600, fileperms($key) & 0777);
        }
        self::assertStringStartsWith('-----BEGIN PRIVATE KEY-----', (string) file_get_contents($key));
        self::assertSame([], glob($this->paths() . '/.*.tmp') ?: []);

        $record = json_decode((string) file_get_contents($json), true);
        $expected = $this->vector['stored_enrollment'];
        self::assertSame(array_keys($expected), array_keys($record));
        self::assertMatchesRegularExpression('/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\z/', $record['enrolled_at']);
        $expected['key_id'] = $this->server->thumbprint;
        $expected['enrolled_at'] = $record['enrolled_at'];
        self::assertSame($expected, $record);
        // The enrollment code is in no file, and the JSON file holds no key.
        self::assertStringNotContainsString(EnrollmentServer::CODE, file_get_contents($json) . file_get_contents($key));
        self::assertStringNotContainsString('PRIVATE KEY', (string) file_get_contents($json));

        // The agent signs in with the stored key and a DPoP key of the process.
        self::assertSame('agt_0123456789abcdef', $agent->clientId);
        self::assertNotNull($agent->dpop);
        self::assertStringNotContainsString('PRIVATE KEY', print_r($agent, true));
        self::assertStringNotContainsString('PRIVATE KEY', print_r($agent->enrollment, true));
    }

    public function testTheCallbackGetsWhatAPersonNeedsAndNeverTheEnrollmentCode(): void
    {
        $this->approve();
        $shown = [];
        [, $output] = $this->enroll(['onCode' => static function (array $code) use (&$shown): void { $shown[] = $code; }]);
        self::assertSame('', $output);
        self::assertCount(1, $shown);
        self::assertSame(['user_code', 'verification_uri', 'verification_uri_complete', 'key_fingerprint', 'expires_in'], array_keys($shown[0]));
        self::assertStringNotContainsString(EnrollmentServer::CODE, json_encode($shown));
    }

    public function testTheWaitEndsWhenTheCodeExpires(): void
    {
        $this->server->expiresIn = 12;
        $this->server->poll(400, ['error' => 'authorization_pending'])->poll(400, ['error' => 'authorization_pending'])->poll(400, ['error' => 'authorization_pending']);
        try {
            $this->enroll();
            self::fail('The enrollment must time out.');
        } catch (LumoAuthApprovalTimeoutError) {
        }
        // Two polls fit in 12 seconds at an interval of 5.
        self::assertCount(2, $this->server->pollRequests());
        self::assertDirectoryDoesNotExist($this->paths());
    }

    public function testAStoredEnrollmentIsLoadedWithoutARequestAndReplacedOnlyOnRequest(): void
    {
        $this->approve();
        [$first] = $this->enroll();
        $requests = count($this->server->requests);
        $key = (string) file_get_contents($this->paths() . '/default.key.pem');

        // The same call again: no request, the same agent.
        [$again, $output] = $this->enroll();
        self::assertCount($requests, $this->server->requests);
        self::assertSame('', $output);
        self::assertSame($first->clientId, $again->clientId);
        self::assertSame($key, file_get_contents($this->paths() . '/default.key.pem'));

        // replace: true runs the flow again with a new key.
        $this->server->poll(200, ['agent_id' => 'agt_second'] + $this->approved());
        [$second] = $this->enroll(['replace' => true]);
        self::assertSame('agt_second', $second->clientId);
        self::assertNotSame($key, file_get_contents($this->paths() . '/default.key.pem'));

        // The store itself never writes over an enrollment without replace.
        $this->expectException(LumoAuthConfigError::class);
        EnrollmentStore::write(EnrollmentStore::paths(self::BASE, self::ORG, null, null, $this->home), SigningKey::generate('ES256'), ['version' => 1]);
    }

    public function testNewLumoAuthAgentLoadsTheStoredEnrollmentAndSignsInWithItsKey(): void
    {
        $this->approve();
        $this->enroll();
        $thumbprint = (string) $this->server->thumbprint;
        $before = count($this->server->requests);

        $agent = new LumoAuthAgent(...$this->address());
        // Loading makes no request.
        self::assertCount($before, $this->server->requests);
        self::assertSame('agt_0123456789abcdef', $agent->clientId);
        self::assertSame($this->paths() . '/default.json', $agent->enrollment?->jsonPath);

        $this->server->poll(200, ['access_token' => 'at-enrolled', 'token_type' => 'DPoP', 'expires_in' => 300])->poll(200, ['allowed' => true]);
        self::assertTrue($agent->isAllowed('invoices:read'));
        $token = $this->server->requests[$before];
        $form = self::form($token);
        self::assertSame('client_credentials', $form['grant_type']);
        self::assertSame('agt_0123456789abcdef', $form['client_id']);
        self::assertSame(ClientAssertionSigner::CLIENT_ASSERTION_TYPE, $form['client_assertion_type']);
        self::assertArrayNotHasKey('client_secret', $form);
        $assertion = Jws::split($form['client_assertion']);
        self::assertSame($thumbprint, $assertion['header']['kid']);
        self::assertSame('ES256', $assertion['header']['alg']);
        self::assertSame('agt_0123456789abcdef', $assertion['payload']['iss']);
        // The audience is the issuer that LumoAuth named at enrollment.
        self::assertSame($this->approved()['issuer'], $assertion['payload']['aud']);
        // The DPoP key is made for the process and is not the stored key.
        $proof = Jws::split($token->getHeaderLine('DPoP'));
        self::assertNotSame($thumbprint, \LumoAuth\Jose\Jwk::thumbprint($proof['header']['jwk']));
        $ask = $this->server->requests[$before + 1];
        self::assertSame('DPoP at-enrolled', $ask->getHeaderLine('Authorization'));
        self::assertTrue($ask->hasHeader('DPoP'));
    }

    public function testWithoutAnOrganizationTheOneStoredEnrollmentIsUsed(): void
    {
        $this->approve();
        $this->enroll();
        $options = $this->address();
        unset($options['baseUrl'], $options['orgId']);
        $agent = new LumoAuthAgent(...$options);
        self::assertSame(self::ORG, $agent->lumo->orgId);
        self::assertSame(self::BASE, $agent->lumo->baseUrl);

        // A second organization: the agent cannot choose, and says how to.
        $this->server->poll(200, ['agent_id' => 'agt_other'] + $this->approved());
        $this->enroll(['orgId' => 'northwind']);
        try {
            new LumoAuthAgent(...$options);
            self::fail('Two stored enrollments must be refused.');
        } catch (LumoAuthConfigError $e) {
            self::assertStringContainsString('/acme/default.json', $e->getMessage());
            self::assertStringContainsString('/northwind/default.json', $e->getMessage());
            self::assertStringContainsString('LUMOAUTH_ORG_ID', $e->getMessage());
        }
        self::assertSame('agt_other', (new LumoAuthAgent(...['orgId' => 'northwind'] + $this->address()))->clientId);
    }

    public function testAStoredEnrollmentThatCannotBeUsedIsAConfigurationError(): void
    {
        $this->approve();
        $this->enroll();
        $json = $this->paths() . '/default.json';
        $key = $this->paths() . '/default.key.pem';
        $record = (string) file_get_contents($json);
        $pem = (string) file_get_contents($key);
        $load = fn (array $options = []): LumoAuthAgent => new LumoAuthAgent(...$options + $this->address());
        $refused = function (string $what, array $options = [], array $needles = []) use ($load, $pem): void {
            try {
                $load($options);
                self::fail($what . ' must be refused');
            } catch (LumoAuthConfigError $e) {
                foreach ($needles as $needle) {
                    self::assertStringContainsString($needle, $e->getMessage(), $what);
                }
                // The message names the file, never the key.
                self::assertStringNotContainsString(substr($pem, 40, 40), $e->getMessage());
            }
        };

        // Another client ID than the stored agent.
        $refused('another client ID', ['clientId' => 'agt_someone_else'], ['LUMOAUTH_AGENT_CLIENT_ID']);
        self::assertSame('agt_0123456789abcdef', $load(['clientId' => 'agt_0123456789abcdef'])->clientId);

        if (EnrollmentStore::hasFileModes()) {
            chmod($key, 0644);
            $refused('a key file that others can read', [], [$key, 'chmod 600']);
            chmod($key, 0600);
            // The JSON file names the address that the client assertion goes to.
            foreach ([0666, 0620, 0644] as $mode) {
                chmod($json, $mode);
                $refused('a JSON file that is open to others', [], [$json, 'chmod 600']);
            }
            chmod($json, 0600);
            foreach ([0777, 0770, 0755] as $mode) {
                chmod($this->paths(), $mode);
                $refused('a directory that is open to others', [], [$this->paths(), 'chmod 700']);
            }
            chmod($this->paths(), 0700);
            self::assertSame('agt_0123456789abcdef', $load()->clientId);
        }

        file_put_contents($json, '{not json');
        $refused('unreadable JSON', [], [$json]);
        file_put_contents($json, json_encode(['version' => 2] + json_decode($record, true)));
        $refused('another version', [], [$json]);
        file_put_contents($json, json_encode(['key_file' => '../default.key.pem'] + json_decode($record, true)));
        $refused('a key_file with a path', [], ['key_file']);
        file_put_contents($json, $record);

        // A key that is not the key of the enrollment.
        file_put_contents($key, SigningKey::generate('ES256')->toPem());
        chmod($key, 0600);
        $refused('another key', [], [$key]);
        file_put_contents($key, 'not a key');
        $refused('a file that is not a key', [], [$key]);
        unlink($key);
        $refused('a missing key file', [], [$key]);
        self::assertSame(1 + 1, count($this->server->requests));
    }

    public function testStorePathsOfTheVector(): void
    {
        foreach ($this->vector['store_paths'] as $i => $case) {
            $paths = EnrollmentStore::paths($case['base_url'] ?? 'https://app.lumoauth.dev', $case['org_id'] ?? null, $case['custom_domain'] ?? null, $case['profile'], $case['home']);
            self::assertSame($case['json'], $paths['json'], "case $i");
            self::assertSame($case['key'], $paths['key'], "case $i");
        }
        // LUMOAUTH_HOME and LUMOAUTH_AGENT_PROFILE are the defaults of the two options.
        putenv('LUMOAUTH_HOME=/srv/agent/state');
        putenv('LUMOAUTH_AGENT_PROFILE=billing');
        try {
            self::assertSame('/srv/agent/state/agents/app.lumoauth.dev/acme/billing.json', EnrollmentStore::paths(self::BASE, 'acme')['json']);
            self::assertSame('/elsewhere/agents/app.lumoauth.dev/acme/other.json', EnrollmentStore::paths(self::BASE, 'acme', null, 'other', '/elsewhere')['json']);
        } finally {
            putenv('LUMOAUTH_HOME');
            putenv('LUMOAUTH_AGENT_PROFILE');
        }
        self::assertStringEndsWith('/.lumoauth', EnrollmentStore::home());
    }

    public function testInvalidProfilesOfTheVector(): void
    {
        foreach ($this->vector['invalid_profiles'] as $profile) {
            try {
                EnrollmentStore::paths(self::BASE, 'acme', null, $profile, $this->home);
                self::fail(sprintf('The profile "%s" must be refused.', $profile));
            } catch (LumoAuthConfigError) {
            }
            try {
                $this->enroll(['profile' => $profile]);
                self::fail(sprintf('enroll() must refuse the profile "%s".', $profile));
            } catch (LumoAuthConfigError) {
            }
        }
        self::assertSame([], $this->server->requests);
        self::assertSame('default', EnrollmentStore::profile());
    }

    public function testTheKeyOfAnEnrollmentIsWrittenAsPkcs8(): void
    {
        $key = SigningKey::generate('ES256');
        $pem = EnrollmentStore::pkcs8Pem($key);
        self::assertStringStartsWith("-----BEGIN PRIVATE KEY-----\n", $pem);
        self::assertSame($key->thumbprint(), SigningKey::fromPem($pem)->thumbprint());
        // A key that OpenSSL writes in the SEC 1 form gets the PKCS#8 wrapper.
        openssl_pkey_export(openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']), $exported);
        $loaded = SigningKey::fromPem($exported);
        self::assertSame($loaded->thumbprint(), SigningKey::fromPem(EnrollmentStore::pkcs8Pem($loaded))->thumbprint());
    }
}
