<?php

declare(strict_types=1);

namespace LumoAuth\Dpop;

use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Jose\Base64Url;
use LumoAuth\Jose\Jws;
use LumoAuth\Jose\SigningKey;
use Psr\Http\Message\ResponseInterface;

/**
 * RFC 9449 DPoP proofs for sender-constrained access tokens. One signer holds one
 * private key (ES256 by default; EdDSA, ES384, ES512 and RSA keys work too) and
 * remembers the latest `DPoP-Nonce` per origin.
 *
 *     $dpop = DpopProofSigner::generate();                 // or new DpopProofSigner(SigningKey::fromPem($pem))
 *     $agent = new LumoAuthAgent(clientId: 'agt_…', clientSecret: '…', dpop: $dpop);
 *     $headers = $dpop->headers('POST', 'https://mcp.example.com/mcp', $accessToken);
 *
 * A proof carries `typ: dpop+jwt`, `alg`, the public `jwk`, and the claims `jti`
 * (32 random characters), `htm`, `htu` (scheme, host and path of the URL), `iat`,
 * `ath` (the hash of the access token it accompanies) and `nonce` (when the server
 * sent one).
 */
final class DpopProofSigner
{
    public const SCHEME = 'DPoP';

    public readonly SigningKey $key;
    /** @var array<string, string> origin => nonce */
    private array $nonces = [];
    /** @var \Closure(): int */
    private readonly \Closure $clock;

    /** @param (callable(): int)|null $clock seconds since the epoch, for tests */
    public function __construct(?SigningKey $key = null, ?callable $clock = null)
    {
        $this->key = $key ?? SigningKey::generate('ES256');
        $this->clock = $clock === null ? static fn (): int => time() : \Closure::fromCallable($clock);
    }

    /** A signer with a new key: ES256 (default), ES384, ES512 or EdDSA. */
    public static function generate(string $alg = 'ES256'): self
    {
        if (!in_array($alg, ['ES256', 'ES384', 'ES512', 'EdDSA'], true)) {
            throw new LumoAuthValidationError(sprintf('Unsupported DPoP algorithm "%s": use ES256, ES384, ES512 or EdDSA.', $alg));
        }

        return new self(SigningKey::generate($alg));
    }

    /** The RFC 7638 thumbprint of the key: what the `cnf.jkt` of a bound token holds. */
    public function thumbprint(): string
    {
        return $this->key->thumbprint();
    }

    /**
     * One proof for one request.
     *
     * @param string|null $nonce explicit `nonce`; defaults to the nonce last seen from the URL's origin
     * @param array<string, mixed> $extraClaims
     */
    public function createProof(string $method, string $url, #[\SensitiveParameter] ?string $accessToken = null, ?string $nonce = null, ?int $now = null, array $extraClaims = []): string
    {
        if (trim($method) === '') {
            throw new LumoAuthValidationError('A DPoP proof needs the HTTP method.');
        }
        $claims = [
            'jti' => Base64Url::encode(random_bytes(24)),
            'htm' => strtoupper($method),
            'htu' => self::canonicalHtu($url),
            'iat' => $now ?? ($this->clock)(),
        ];
        if ($accessToken !== null && $accessToken !== '') {
            $claims['ath'] = self::accessTokenHash($accessToken);
        }
        $nonce ??= $this->nonceFor($url);
        if ($nonce !== null && $nonce !== '') {
            $claims['nonce'] = $nonce;
        }
        $header = ['typ' => 'dpop+jwt', 'alg' => $this->key->alg, 'jwk' => $this->key->jwkMembers()];

        return Jws::sign($header, $claims + $extraClaims, $this->key->withKid(null));
    }

    /**
     * The headers of one request: `DPoP`, and with a token `Authorization: DPoP <token>`.
     *
     * @return array<string, string>
     */
    public function headers(string $method, string $url, #[\SensitiveParameter] ?string $accessToken = null, ?string $nonce = null): array
    {
        $headers = ['DPoP' => $this->createProof($method, $url, $accessToken, $nonce)];
        if ($accessToken !== null && $accessToken !== '') {
            $headers['Authorization'] = self::SCHEME . ' ' . $accessToken;
        }

        return $headers;
    }

    public function rememberNonce(string $url, ?string $nonce): void
    {
        if ($nonce !== null && $nonce !== '') {
            $this->nonces[self::origin($url)] = $nonce;
        }
    }

    public function nonceFor(string $url): ?string
    {
        return $this->nonces[self::origin($url)] ?? null;
    }

    /** Remember the `DPoP-Nonce` of a response to $url. */
    public function observeResponse(string $url, ResponseInterface $response): void
    {
        $this->rememberNonce($url, $response->getHeaderLine('DPoP-Nonce'));
    }

    /**
     * Whether a response asks for a new nonce (RFC 9449 sections 8 and 9): the token
     * endpoint answers 400 `{"error":"use_dpop_nonce"}`, a resource server 401 with
     * `WWW-Authenticate: DPoP error="use_dpop_nonce"`; both send `DPoP-Nonce`.
     */
    public static function wantsNewNonce(ResponseInterface $response): bool
    {
        if ($response->getHeaderLine('DPoP-Nonce') === '') {
            return false;
        }
        if ($response->getStatusCode() === 401) {
            return str_contains($response->getHeaderLine('WWW-Authenticate'), 'use_dpop_nonce');
        }
        if ($response->getStatusCode() !== 400) {
            return false;
        }
        $body = (string) $response->getBody();
        if ($response->getBody()->isSeekable()) {
            $response->getBody()->rewind();
        }
        $decoded = json_decode($body, true);

        return is_array($decoded) && ($decoded['error'] ?? null) === 'use_dpop_nonce';
    }

    /** The `htu` of a URL: `scheme://host[:port]/path`, without query and fragment. */
    public static function canonicalHtu(string $url): string
    {
        $parts = parse_url($url);
        $scheme = is_array($parts) ? strtolower((string) ($parts['scheme'] ?? '')) : '';
        if (!is_array($parts) || !in_array($scheme, ['http', 'https'], true) || ($parts['host'] ?? '') === '') {
            throw new LumoAuthValidationError('A DPoP htu needs an absolute http(s) URL.');
        }
        $port = isset($parts['port']) ? ':' . $parts['port'] : '';
        $path = ($parts['path'] ?? '') !== '' ? $parts['path'] : '/';

        return $scheme . '://' . strtolower($parts['host']) . $port . $path;
    }

    /** The `ath` claim: base64url(SHA-256(access token)). */
    public static function accessTokenHash(#[\SensitiveParameter] string $accessToken): string
    {
        return Base64Url::encode(hash('sha256', $accessToken, true));
    }

    private static function origin(string $url): string
    {
        $parts = parse_url($url);
        if (!is_array($parts)) {
            return '';
        }

        return strtolower((string) ($parts['scheme'] ?? '')) . '://' . strtolower((string) ($parts['host'] ?? '')) . (isset($parts['port']) ? ':' . $parts['port'] : '');
    }
}
