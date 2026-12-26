<?php

declare(strict_types=1);

namespace LumoAuth\Enrollment;

use LumoAuth\Env;
use LumoAuth\Error\LumoAuthConfigError;
use LumoAuth\Http\HttpClient;
use LumoAuth\Jose\SigningKey;
use LumoAuth\OAuth\ClientAssertionSigner;

/**
 * The files of an agent enrollment on this machine
 * (sdk-contract/vectors/agent-enrollment.json). An enrollment is two files in
 * `<home>/agents/<deployment>/<organization>/`:
 *
 * - `<profile>.key.pem`: the private key as unencrypted PKCS#8 PEM
 * - `<profile>.json`: the public values of the enrollment
 *
 * `<home>` is LUMOAUTH_HOME, else `.lumoauth` in the home directory of the user. On a
 * POSIX system the directory has mode 0700 and the files have mode 0600. A file is
 * created with its final mode and then renamed into place. Every SDK and the CLI
 * write the same files, so each of them can load what another one stored.
 *
 * An error about the key names the file path only, never the key.
 */
final class EnrollmentStore
{
    public const VERSION = 1;
    public const DEFAULT_PROFILE = 'default';
    private const PROFILE = '/\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z/';
    private const SEGMENT = '/\A[A-Za-z0-9_\[][A-Za-z0-9._:\[\]-]{0,254}\z/';

    /** The directory of LumoAuth's files: $home, else LUMOAUTH_HOME, else `.lumoauth` in the user's home directory. */
    public static function home(?string $home = null): string
    {
        $home = $home !== null && $home !== '' ? $home : Env::get('LUMOAUTH_HOME');
        if ($home !== null) {
            return rtrim($home, '/\\') ?: $home;
        }
        $user = Env::get('HOME');
        if ($user === null && function_exists('posix_getpwuid') && function_exists('posix_geteuid')) {
            $entry = posix_getpwuid(posix_geteuid());
            $user = is_array($entry) && is_string($entry['dir'] ?? null) && $entry['dir'] !== '' ? $entry['dir'] : null;
        }
        $user ??= Env::get('USERPROFILE');
        if ($user === null) {
            throw new LumoAuthConfigError('The home directory of this user is not known. Set LUMOAUTH_HOME to the directory that keeps the agent enrollment.');
        }

        return rtrim($user, '/\\') . DIRECTORY_SEPARATOR . '.lumoauth';
    }

    /** The profile name: $profile, else LUMOAUTH_AGENT_PROFILE, else `default`. */
    public static function profile(?string $profile = null): string
    {
        $name = $profile ?? Env::get('LUMOAUTH_AGENT_PROFILE') ?? self::DEFAULT_PROFILE;
        if (preg_match(self::PROFILE, $name) !== 1) {
            throw new LumoAuthConfigError('The profile name of an enrollment starts with a letter or a digit and has at most 64 letters, digits, dots, underscores and hyphens.');
        }

        return $name;
    }

    /** The directory name of a deployment: the host in lower case, with `:<port>` written as `_<port>`. */
    public static function deployment(string $url): string
    {
        $parts = parse_url(preg_match('#\Ahttps?://#i', $url) === 1 ? $url : 'https://' . $url);
        $host = is_array($parts) && is_string($parts['host'] ?? null) ? strtolower($parts['host']) : '';
        if ($host === '' || preg_match(self::SEGMENT, $host) !== 1 || str_contains($host, '..')) {
            throw new LumoAuthConfigError('The base URL has no host name, so the enrollment has no place on this machine.');
        }

        return isset($parts['port']) ? $host . '_' . $parts['port'] : $host;
    }

    /**
     * The paths of one enrollment.
     *
     * @return array{dir: string, json: string, key: string, profile: string}
     */
    public static function paths(string $baseUrl, ?string $orgId, ?string $customDomain = null, ?string $profile = null, ?string $home = null): array
    {
        $profile = self::profile($profile);
        $domain = HttpClient::normalizeCustomDomain($customDomain);
        if ($domain !== null) {
            $deployment = self::deployment($domain);
            $organization = '_';
        } else {
            $deployment = self::deployment($baseUrl);
            $organization = (string) $orgId;
            if (preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,254}\z/', $organization) !== 1 || str_contains($organization, '..')) {
                throw new LumoAuthConfigError('An enrollment is stored for one organization. Set LUMOAUTH_ORG_ID (or pass orgId) to the slug of the organization.');
            }
        }
        $dir = self::home($home) . DIRECTORY_SEPARATOR . 'agents' . DIRECTORY_SEPARATOR . $deployment . DIRECTORY_SEPARATOR . $organization;

        return [
            'dir' => $dir,
            'json' => $dir . DIRECTORY_SEPARATOR . $profile . '.json',
            'key' => $dir . DIRECTORY_SEPARATOR . $profile . '.key.pem',
            'profile' => $profile,
        ];
    }

    /**
     * Every stored enrollment of a profile: `<home>/agents/<deployment>/<organization>/<profile>.json`.
     * With $baseUrl, only those of that deployment.
     *
     * @return list<array{dir: string, json: string, key: string, profile: string}>
     */
    public static function find(?string $profile = null, ?string $home = null, ?string $baseUrl = null): array
    {
        $profile = self::profile($profile);
        $root = self::home($home) . DIRECTORY_SEPARATOR . 'agents';
        $deployment = $baseUrl === null || $baseUrl === '' ? '*' : self::deployment($baseUrl);
        $found = glob($root . DIRECTORY_SEPARATOR . $deployment . DIRECTORY_SEPARATOR . '*' . DIRECTORY_SEPARATOR . $profile . '.json') ?: [];
        sort($found);

        return array_map(static fn (string $json): array => [
            'dir' => dirname($json),
            'json' => $json,
            'key' => dirname($json) . DIRECTORY_SEPARATOR . $profile . '.key.pem',
            'profile' => $profile,
        ], $found);
    }

    /** True when both files of the enrollment exist. @param array{json: string, key: string} $paths */
    public static function exists(array $paths): bool
    {
        return is_file($paths['json']) && is_file($paths['key']);
    }

    /**
     * Store an enrollment: the key file first, then the JSON file.
     *
     * @param array{dir: string, json: string, key: string, profile: string} $paths
     * @param array<string, mixed> $record the object of `<profile>.json`; it holds public values only
     *
     * @throws LumoAuthConfigError when an enrollment is stored already and $replace is false, or a file cannot be written safely
     */
    public static function write(array $paths, SigningKey $key, array $record, bool $replace = false): void
    {
        if (!$replace && is_file($paths['json'])) {
            throw new LumoAuthConfigError(sprintf('An enrollment is stored already at %s. Pass replace: true to enroll again, or delete %s and %s.', $paths['json'], basename($paths['json']), basename($paths['key'])));
        }
        self::makeDirectory($paths['dir']);
        self::writeFile($paths['key'], self::pkcs8Pem($key));
        self::writeFile($paths['json'], json_encode($record, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n");
    }

    /**
     * Read a stored enrollment, or null when none is stored at $paths.
     *
     * @param array{dir: string, json: string, key: string, profile: string} $paths
     *
     * @throws LumoAuthConfigError for an enrollment that is stored but cannot be used
     */
    public static function read(array $paths): ?StoredEnrollment
    {
        if (!is_file($paths['json'])) {
            return null;
        }
        // The JSON file says where the client assertion goes, so nobody else may write it.
        self::assertPrivate($paths['dir'], 'directory', '700');
        self::assertPrivate($paths['json'], 'file', '600');
        $json = @file_get_contents($paths['json']);
        $record = is_string($json) ? json_decode($json, true) : null;
        if (!is_array($record) || array_is_list($record)) {
            throw new LumoAuthConfigError(sprintf('The stored enrollment %s cannot be read as a JSON object. Enroll again with replace: true.', $paths['json']));
        }
        if (($record['version'] ?? null) !== self::VERSION) {
            throw new LumoAuthConfigError(sprintf('The stored enrollment %s has a version that this SDK does not read. Update the SDK, or enroll again with replace: true.', $paths['json']));
        }
        foreach (['agent_id', 'issuer', 'token_endpoint', 'key_id', 'base_url'] as $member) {
            if (!is_string($record[$member] ?? null) || $record[$member] === '') {
                throw new LumoAuthConfigError(sprintf('The stored enrollment %s has no %s. Enroll again with replace: true.', $paths['json'], $member));
            }
        }
        $keyFile = $record['key_file'] ?? basename($paths['key']);
        if (!is_string($keyFile) || $keyFile === '' || $keyFile !== basename($keyFile) || str_contains($keyFile, '\\') || $keyFile === '.' || $keyFile === '..') {
            throw new LumoAuthConfigError(sprintf('key_file in %s must be a file name in the same directory, not a path.', $paths['json']));
        }
        $keyPath = $paths['dir'] . DIRECTORY_SEPARATOR . $keyFile;
        if (!is_file($keyPath)) {
            throw new LumoAuthConfigError(sprintf('The key file %s of the stored enrollment is missing. Enroll again with replace: true.', $keyPath));
        }
        self::assertPrivate($keyPath, 'key file', '600');
        $pem = @file_get_contents($keyPath);
        try {
            $key = SigningKey::fromPem(is_string($pem) ? $pem : '', kid: $record['key_id']);
            $matches = hash_equals($record['key_id'], $key->thumbprint());
        } catch (\Throwable) {
            // The message of a key parser can quote its input: only the path is named.
            throw new LumoAuthConfigError(sprintf('The key file %s is not a PEM private key. Enroll again with replace: true.', $keyPath));
        }
        if (!$matches) {
            throw new LumoAuthConfigError(sprintf('The key file %s is not the key of the stored enrollment %s. Enroll again with replace: true.', $keyPath, $paths['json']));
        }

        return new StoredEnrollment($record, new ClientAssertionSigner($key), $paths['json'], $keyPath);
    }

    /**
     * The private key as unencrypted PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`). An
     * OpenSSL that writes an EC key in the SEC 1 form gets the PKCS#8 wrapper here.
     */
    public static function pkcs8Pem(SigningKey $key): string
    {
        $pem = $key->toPem();
        if (str_contains($pem, '-----BEGIN PRIVATE KEY-----')) {
            return $pem;
        }
        if (!str_contains($pem, '-----BEGIN EC PRIVATE KEY-----') || $key->alg !== 'ES256') {
            throw new LumoAuthConfigError('The key of an enrollment is a P-256 key that OpenSSL can write as PKCS#8.');
        }
        $sec1 = base64_decode((string) preg_replace('/-----[^-]+-----|\s+/', '', $pem), true);
        if (!is_string($sec1) || $sec1 === '') {
            throw new LumoAuthConfigError('OpenSSL wrote a key that cannot be read back.');
        }
        // PrivateKeyInfo { version 0, AlgorithmIdentifier { id-ecPublicKey, prime256v1 }, OCTET STRING { ECPrivateKey } }
        $algorithm = "\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";
        $inner = "\x02\x01\x00" . $algorithm . "\x04" . self::derLength(strlen($sec1)) . $sec1;
        $der = "\x30" . self::derLength(strlen($inner)) . $inner;

        return "-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PRIVATE KEY-----\n";
    }

    /** The first 16 characters of a key thumbprint in four groups of four, joined by `-`. */
    public static function fingerprint(string $thumbprint): string
    {
        return implode('-', str_split(substr($thumbprint, 0, 16), 4));
    }

    /** True on a system with POSIX file modes. */
    public static function hasFileModes(): bool
    {
        return DIRECTORY_SEPARATOR === '/';
    }

    private static function makeDirectory(string $dir): void
    {
        if (!is_dir($dir)) {
            $old = umask(0077);
            try {
                $made = @mkdir($dir, 0700, true);
            } finally {
                umask($old);
            }
            if (!$made && !is_dir($dir)) {
                throw new LumoAuthConfigError(sprintf('The directory %s cannot be created. Set LUMOAUTH_HOME to a directory that this user can write.', $dir));
            }
        }
        if (!self::hasFileModes()) {
            return;
        }
        clearstatcache(true, $dir);
        if ((fileperms($dir) & 0077) !== 0 && !@chmod($dir, 0700)) {
            throw new LumoAuthConfigError(sprintf('The directory %s is open to other users, and its mode cannot be changed. Run chmod 700 on it.', $dir));
        }
        clearstatcache(true, $dir);
        if ((fileperms($dir) & 0077) !== 0 || !self::ownedByThisUser($dir)) {
            throw new LumoAuthConfigError(sprintf('The directory %s must belong to this user and have mode 0700.', $dir));
        }
    }

    /** Create the file with its final mode under a temporary name, then rename it into place. */
    private static function writeFile(string $path, #[\SensitiveParameter] string $content): void
    {
        $tmp = dirname($path) . DIRECTORY_SEPARATOR . '.' . basename($path) . '.' . bin2hex(random_bytes(8)) . '.tmp';
        $old = umask(0077);
        try {
            $handle = @fopen($tmp, 'x');
        } finally {
            umask($old);
        }
        if ($handle === false) {
            throw new LumoAuthConfigError(sprintf('The file %s cannot be created.', $path));
        }
        try {
            $written = fwrite($handle, $content);
            $flushed = fflush($handle);
            fclose($handle);
            if ($written !== strlen($content) || !$flushed) {
                throw new LumoAuthConfigError(sprintf('The file %s cannot be written.', $path));
            }
            if (self::hasFileModes() && !chmod($tmp, 0600)) {
                throw new LumoAuthConfigError(sprintf('The mode of %s cannot be set to 0600.', $path));
            }
            if (!@rename($tmp, $path)) {
                throw new LumoAuthConfigError(sprintf('The file %s cannot be put in place.', $path));
            }
        } finally {
            if (is_file($tmp)) {
                @unlink($tmp);
            }
        }
    }

    /** Refuse a file or a directory that the group or others can read or write, or that another user owns. */
    private static function assertPrivate(string $path, string $what, string $chmod): void
    {
        if (!self::hasFileModes()) {
            return;
        }
        clearstatcache(true, $path);
        $mode = fileperms($path);
        if ($mode === false || ($mode & 0077) !== 0) {
            throw new LumoAuthConfigError(sprintf('The %1$s %2$s is open to other users. Run chmod %3$s %2$s, and enroll again when another user may have read or changed it.', $what, $path, $chmod));
        }
        if (!self::ownedByThisUser($path)) {
            throw new LumoAuthConfigError(sprintf('The %s %s belongs to another user. The agent must run as the user who enrolled it. It needs that owner and chmod %s.', $what, $path, $chmod));
        }
    }

    private static function ownedByThisUser(string $path): bool
    {
        if (!function_exists('posix_geteuid')) {
            return true;
        }
        $owner = fileowner($path);

        return $owner !== false && $owner === posix_geteuid();
    }

    private static function derLength(int $length): string
    {
        if ($length < 0x80) {
            return chr($length);
        }
        $bytes = ltrim(pack('N', $length), "\x00");

        return chr(0x80 | strlen($bytes)) . $bytes;
    }
}
