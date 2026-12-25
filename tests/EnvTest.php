<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Env;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\LumoAuth;
use LumoAuth\LumoAuthAgent;
use LumoAuth\Tests\Support\ContractFiles;
use Nyholm\Psr7\Factory\Psr17Factory;

/** sdk-contract/env.json: one set of environment names. */
final class EnvTest extends TestCase
{
    /** @var list<string> */
    private array $set = [];

    private function env(string $name, ?string $value): void
    {
        $this->set[] = $name;
        $value === null ? putenv($name) : putenv($name . '=' . $value);
    }

    #[\Override]
    protected function tearDown(): void
    {
        foreach ($this->set as $name) {
            putenv($name);
        }
    }

    public function testTheStandardNameWinsALegacyNameAloneWorksAndAnEmptyStandardNameFallsBack(): void
    {
        self::assertNotSame([], Env::LEGACY);
        // This test sets two different values on purpose: its warnings are not wanted in the output.
        $pairs = [];
        foreach (Env::LEGACY as $name => $legacy) {
            foreach ($legacy as $old) {
                $pairs[$name . ' ' . $old] = true;
            }
        }
        (new \ReflectionProperty(Env::class, 'conflictsLogged'))->setValue(null, $pairs);
        foreach (Env::LEGACY as $name => $legacy) {
            self::assertStringStartsWith('LUMOAUTH_', $name);
            foreach ($legacy as $old) {
                $this->env($name, null);
                $this->env($old, null);
                self::assertNull(Env::get($name));
                // The legacy name alone.
                $this->env($old, 'legacy-value');
                self::assertSame('legacy-value', Env::get($name), $old);
                // Both: the standard name wins.
                $this->env($name, 'standard-value');
                self::assertSame('standard-value', Env::get($name), $name);
                // An empty standard name counts as unset.
                $this->env($name, '');
                self::assertSame('legacy-value', Env::get($name), $name);
                $this->env($old, null);
                $this->env($name, null);
            }
        }
        // $_ENV and $_SERVER are read when getenv() has nothing.
        $_ENV['LUMOAUTH_ORG_ID'] = 'from-env-array';
        try {
            self::assertSame('from-env-array', Env::get('LUMOAUTH_ORG_ID'));
        } finally {
            unset($_ENV['LUMOAUTH_ORG_ID']);
        }
    }

    public function testTwoDifferentValuesGiveOneWarningWithoutTheValues(): void
    {
        [$name, $old] = ['LUMOAUTH_AGENT_CLIENT_SECRET', 'AGENT_CLIENT_SECRET'];
        (new \ReflectionProperty(Env::class, 'conflictsLogged'))->setValue(null, []);
        $file = (string) tempnam(sys_get_temp_dir(), 'lumoauth-env');
        $before = ini_set('error_log', $file);
        try {
            $this->env($name, 'same-value');
            $this->env($old, 'same-value');
            Env::get($name);
            self::assertSame('', file_get_contents($file));
            $this->env($name, 'new-value');
            self::assertSame(['new-value', 'new-value'], [Env::get($name), Env::get($name)]);
            $log = (string) file_get_contents($file);
        } finally {
            ini_set('error_log', (string) $before);
            unlink($file);
        }
        self::assertSame(1, substr_count($log, "\n"));
        self::assertStringContainsString("LumoAuth: $name and $old are both set, with different values. $name is used: remove $old.", $log);
        self::assertStringNotContainsString('-value', $log);
    }

    public function testTheLegacyNamesAreThoseOfTheContract(): void
    {
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract is not checked out next to sdk-php.');
        }
        $contract = ContractFiles::load('env.json');
        $expected = [];
        $read = [];
        foreach ($contract['names'] as $entry) {
            if (!in_array('php', $entry['read_by'], true)) {
                // A value of another SDK: neither its name nor its legacy names are read here.
                self::assertArrayNotHasKey($entry['name'], Env::LEGACY);
                continue;
            }
            $read[] = $entry['name'];
            if ($entry['legacy'] !== []) {
                $expected[$entry['name']] = $entry['legacy'];
            }
        }
        self::assertSame($expected, Env::LEGACY);

        // Every LUMOAUTH_ name in the source of the three packages is a name that the contract lists for PHP.
        $source = '';
        $root = dirname(__DIR__, 2);
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS)) as $file) {
            $path = $file->getPathname();
            if (str_ends_with($path, '.php') && !str_contains($path, '/tests/') && !str_contains($path, '/vendor/')) {
                $code = (string) file_get_contents($path);
                $source .= $code;
                if (!str_ends_with($path, '/src/Env.php')) {
                    // One helper reads the environment. The Laravel config file uses Laravel's env().
                    self::assertSame(0, preg_match('/\bgetenv\(|\$_ENV\b|\$_SERVER\[\'(?!SCRIPT_NAME|argv|REQUEST_)/', $code), $path . ' reads the environment itself');
                }
            }
        }
        preg_match_all('/\bLUMOAUTH_[A-Z0-9_]+\b/', $source, $m);
        // LUMOAUTH_ERROR is the error code of LumoAuthError, not a name of the environment.
        $used = array_values(array_diff(array_unique($m[0]), ['LUMOAUTH_ERROR']));
        $retired = array_map(static fn ($entry): string => is_array($entry) ? $entry['name'] : $entry, $contract['retired']);
        foreach ($used as $name) {
            self::assertContains($name, $read, $name . ' is not a name of sdk-contract/env.json for PHP');
            self::assertNotContains($name, $retired);
        }
        foreach ($read as $name) {
            self::assertContains($name, $used, $name . ' is listed for PHP and is not read');
        }
    }

    public function testNoDocumentOrMessageShowsALegacyName(): void
    {
        $legacy = array_merge(...array_values(Env::LEGACY));
        $root = dirname(__DIR__, 3);
        $files = [$root . '/README.md', ...(glob($root . '/packages/*/README.md') ?: []), $root . '/release-notes/unreleased.md'];
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root . '/packages', \FilesystemIterator::SKIP_DOTS)) as $file) {
            $path = $file->getPathname();
            if (str_ends_with($path, '.php') && str_contains(substr($path, strlen($root)), '/src/') && !str_ends_with($path, '/src/Env.php')) {
                $files[] = $path;
            }
        }
        foreach ($files as $path) {
            $text = (string) file_get_contents($path);
            foreach ($legacy as $old) {
                if (str_ends_with($path, 'unreleased.md')) {
                    continue; // the migration lines name the old names
                }
                self::assertSame(0, preg_match('/(?<![A-Z_])' . preg_quote($old, '/') . '\b/', $text), sprintf('%s shows the legacy name %s', $path, $old));
            }
        }
    }

    public function testTheClientAndTheAgentReadTheStandardNamesFirst(): void
    {
        $factory = new Psr17Factory();
        $this->env('LUMOAUTH_ORG_ID', null);
        $this->env('LUMO_ORG_ID', 'legacy-org');
        $this->env('LUMO_CLIENT_ID', 'legacy-client');
        $this->env('LUMO_CLIENT_SECRET', 'legacy-secret');
        $this->env('LUMOAUTH_API_KEY', null);
        $lumo = new LumoAuth(httpClient: $this->fake, requestFactory: $factory, streamFactory: $factory);
        self::assertSame('legacy-org', $lumo->orgId);
        $this->fake->queue(200, ['access_token' => 'TXN', 'issued_token_type' => 'urn:ietf:params:oauth:token-type:txn_token']);
        $lumo->auth->requestTransactionToken('subject');
        self::assertSame('Basic ' . base64_encode('legacy-client:legacy-secret'), $this->fake->last()->getHeaderLine('Authorization'));
        $this->env('LUMOAUTH_ORG_ID', 'standard-org');
        self::assertSame('standard-org', (new LumoAuth(httpClient: $this->fake, requestFactory: $factory, streamFactory: $factory))->orgId);
        // An argument wins over both.
        self::assertSame('argument-org', (new LumoAuth(orgId: 'argument-org', httpClient: $this->fake, requestFactory: $factory, streamFactory: $factory))->orgId);

        $this->env('AGENT_CLIENT_ID', 'agt_legacy');
        $this->env('AGENT_CLIENT_SECRET', 'legacy-agent-secret');
        $agent = new LumoAuthAgent(httpClient: $this->fake, requestFactory: $factory, streamFactory: $factory);
        self::assertSame('agt_legacy', $agent->clientId);
        $this->env('LUMOAUTH_AGENT_CLIENT_ID', 'agt_standard');
        $this->env('LUMOAUTH_AGENT_CLIENT_SECRET', 'standard-agent-secret');
        $agent = new LumoAuthAgent(httpClient: $this->fake, requestFactory: $factory, streamFactory: $factory);
        self::assertSame('agt_standard', $agent->clientId);
        $this->fake->queue(200, ['access_token' => 'at', 'expires_in' => 300]);
        $agent->authenticate();
        parse_str((string) $this->fake->last()->getBody(), $form);
        self::assertSame('standard-agent-secret', $form['client_secret']);
        self::assertSame('agt_standard', $form['client_id']);
    }

    public function testAttestationReadsTheAgentIdOfTheEnvironment(): void
    {
        $this->env('LUMOAUTH_AGENT_ID', null);
        $lumo = $this->client(apiKey: null);
        try {
            $lumo->agents->attest(null, 'OIDC.TOKEN');
            self::fail('An attestation without an agent ID must be refused.');
        } catch (\LumoAuth\Error\LumoAuthValidationError $e) {
            self::assertStringContainsString('LUMOAUTH_AGENT_ID', $e->getMessage());
        }
        self::assertSame([], $this->fake->requests);
        $this->env('LUMOAUTH_AGENT_ID', 'agt_from_env');
        $this->fake->queue(200, ['access_token' => 'at', 'expires_in' => 900])->queue(200, ['access_token' => 'at', 'expires_in' => 900]);
        $lumo->agents->attest(null, 'OIDC.TOKEN');
        self::assertStringContainsString('/agents/agt_from_env/', (string) $this->fake->last()->getUri());
        // An argument wins over the environment.
        $lumo->agents->attest('agt_argument', 'OIDC.TOKEN');
        self::assertStringContainsString('/agents/agt_argument/', (string) $this->fake->last()->getUri());
    }

    public function testARetiredNameIsNeverACredential(): void
    {
        $factory = new Psr17Factory();
        $home = sys_get_temp_dir() . '/lumoauth-env-' . bin2hex(random_bytes(6));
        foreach (['LUMOAUTH_API_KEY', 'LUMOAUTH_AGENT_CLIENT_SECRET', 'AGENT_CLIENT_SECRET', 'LUMOAUTH_AGENT_API_KEY', 'LUMOAUTH_AGENT_PRIVATE_KEY', 'AGENT_PRIVATE_KEY'] as $name) {
            $this->env($name, null);
        }
        foreach (['LUMOAUTH_SECRET_KEY' => 'lmk_retired', 'LUMOAUTH_AGENT_TOKEN' => 'retired-token', 'SECRET_KEY' => 'django', 'SESSION_SECRET' => 's', 'APP_PRIVATE_KEY' => 'k', 'DPOP_PRIVATE_KEY' => 'k', 'API_KEY' => 'other'] as $name => $value) {
            $this->env($name, $value);
        }
        $lumo = new LumoAuth(baseUrl: 'https://auth.acme.test', orgId: 'acme-corp', httpClient: $this->fake, requestFactory: $factory, streamFactory: $factory);
        self::assertNull($lumo->http()->apiKey());
        $this->fake->queue(200, []);
        $lumo->agents->ask('doc:read');
        self::assertFalse($this->fake->last()->hasHeader('X-API-Key'));
        self::assertFalse($this->fake->last()->hasHeader('Authorization'));

        $agent = new LumoAuthAgent(clientId: 'agt_1', baseUrl: 'https://auth.acme.test', orgId: 'acme-corp', httpClient: $this->fake, requestFactory: $factory, streamFactory: $factory, home: $home);
        $before = count($this->fake->requests);
        try {
            $agent->isAllowed('refunds:issue');
            self::fail('An agent without a credential must be refused.');
        } catch (LumoAuthConfigError) {
        }
        self::assertCount($before, $this->fake->requests);
    }
}
