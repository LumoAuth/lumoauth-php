<?php

declare(strict_types=1);

namespace LumoAuth\AAuth;

use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthAuthenticationError;
use LumoAuth\Error\LumoAuthError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Http\HttpClient;
use LumoAuth\Input;
use LumoAuth\Routes;
use Psr\Http\Message\ResponseInterface;

/**
 * AAuth agent client: signed token requests against `/aauth/agent/token`
 * (request_type auth | code | refresh), signed resource requests, and
 * discovery. Mirrors `AAuthClient` in Python and `@lumoauth/agent` in JS.
 *
 *     $aauth = new AAuthClient($privateKeyPem, orgId: 'acme-corp', http: $lumo->http());
 *     $grant = $aauth->requestAuthorization($resourceToken, 'read write', agentToken: $agentJwt);
 *
 * The addresses come from the transport. When `$lumo` has a custom domain, the token
 * endpoint and the issuer metadata are on that domain without `/orgs/{orgId}`, the
 * signature covers that URL, and `orgId` is not needed.
 *
 * The AAuth issuer is an exception to the custom domain rule: LumoAuth names it with
 * the platform address on every host. See {@see self::issuer()}.
 */
final class AAuthClient
{
    private readonly Signer $signer;
    private ?string $issuer;

    /**
     * @param string|null $issuer the AAuth issuer, when you want to set it yourself; by default issuer() finds it
     */
    public function __construct(#[\SensitiveParameter] string $privateKey, private readonly HttpClient $http, private readonly ?string $orgId = null, ?string $issuer = null)
    {
        $this->signer = new Signer($privateKey);
        $this->issuer = $issuer !== null && trim($issuer) !== '' ? rtrim(trim($issuer), '/') : null;
    }

    public function signer(): Signer
    {
        return $this->signer;
    }

    /**
     * Ask for an access token for a resource.
     *
     * When the user must consent first, LumoAuth answers 200 with a `request_token`
     * and an `authorization_uri`, and no `auth_token`. That answer is returned with
     * `authorization_required` true and `auth_url` (the same value as
     * `authorization_uri`): send the user there, then call exchangeCode().
     *
     * A 401 means that LumoAuth refused the agent token or the signature
     * (`authentication_required`): it throws LumoAuthAuthenticationError. Only a 401
     * that carries a consent address is still read as the consent case.
     *
     * @return array<string, mixed> the token response, or the consent answer with
     *         `authorization_required`, `auth_url`, `authorization_uri`, `request_token`, `expires_in`
     *
     * @throws LumoAuthAuthenticationError 401: the agent token or the signature was not accepted
     * @throws LumoAuthApiError any other error status
     */
    public function requestAuthorization(#[\SensitiveParameter] string $resourceToken, string $scope, #[\SensitiveParameter] ?string $agentToken = null, ?string $redirectUri = null): array
    {
        if ($agentToken === null || $agentToken === '') {
            throw new LumoAuthValidationError('agentToken is required — the /agent/token endpoint authenticates the agent via the Agent-Auth header, not the request body.');
        }
        $body = ['request_type' => 'auth', 'resource_token' => $resourceToken, 'scope' => $scope];
        if ($redirectUri) {
            $body['redirect_uri'] = $redirectUri;
        }
        $response = $this->post($body, $agentToken);
        $status = $response->getStatusCode();
        $data = self::json($response);
        if ($status === 200 && $data !== null && !isset($data['auth_token'])
            && (self::filled($data['request_token'] ?? null) || self::filled($data['authorization_uri'] ?? null))) {
            return $data + [
                'authorization_required' => true,
                'auth_url' => (string) ($data['authorization_uri'] ?? ''),
            ];
        }
        if ($status === 401) {
            $consentUrl = $data['authorization_uri'] ?? $data['auth_url'] ?? null;
            if (self::filled($consentUrl)) {
                // LumoAuth never asks for consent with a 401; an answer of this shape is still accepted.
                return [
                    'authorization_required' => true,
                    'auth_url' => (string) $consentUrl,
                    'request_token' => (string) ($data['request_token'] ?? ''),
                ];
            }
            $text = (string) $response->getBody();
            throw new LumoAuthAuthenticationError(
                sprintf('AAuth authorization failed: HTTP 401 — %s', $text),
                is_string($data['error'] ?? null) && $data['error'] !== '' ? $data['error'] : 'AUTHENTICATION_ERROR',
                401,
                $data ?? $text,
            );
        }

        return $this->ok($response, 'AAuth authorization failed');
    }

    private static function filled(mixed $value): bool
    {
        return is_string($value) && trim($value) !== '';
    }

    /** Redeem a consent code (single use; `$redirectUri` must match exactly). @return array<string, mixed> */
    public function exchangeCode(#[\SensitiveParameter] string $code, string $redirectUri, #[\SensitiveParameter] string $agentToken): array
    {
        return $this->ok($this->post(['request_type' => 'code', 'code' => $code, 'redirect_uri' => $redirectUri], $agentToken), 'AAuth code exchange failed');
    }

    /** Refresh; the server requires a fresh resource token every time. @return array<string, mixed> */
    public function refresh(#[\SensitiveParameter] string $refreshToken, #[\SensitiveParameter] string $resourceToken, #[\SensitiveParameter] string $agentToken, ?string $scope = null): array
    {
        $body = ['request_type' => 'refresh', 'refresh_token' => $refreshToken, 'resource_token' => $resourceToken];
        if ($scope) {
            $body['scope'] = $scope;
        }

        return $this->ok($this->post($body, $agentToken), 'AAuth refresh failed');
    }

    /**
     * Send a request to a resource server carrying the Bearer access token
     * AND an RFC 9421 signature proving possession of the key bound to the
     * token's `cnf.jwk`. The signature covers the actual Authorization value.
     *
     * @param array<string, mixed>|null $data JSON body
     */
    public function signedRequest(string $method, string $url, #[\SensitiveParameter] string $authToken, ?array $data = null): ResponseInterface
    {
        $body = $data === null ? '' : json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $authorization = 'Bearer ' . $authToken;
        $headers = $this->signer->sign($method, $url, $body, authorization: $authorization);
        $headers['Authorization'] = $authorization;
        /** @var ResponseInterface $response */
        $response = $this->http->request($method, $url, headers: $headers, auth: false, raw: true, rawBody: $body);

        return $response;
    }

    /**
     * The AAuth issuer: the `iss` of the organization's AAuth tokens, and the audience
     * that an agent token addresses. It always has the platform form,
     * `https://app.lumoauth.dev/orgs/acme-corp/api/v1`, also when the requests go to a
     * custom domain. It is not LumoAuth::issuer(), which is the OAuth and OpenID Connect
     * issuer and is the bare domain there.
     *
     * - An issuer that was given to the constructor is returned as it is.
     * - On the platform host with an organization ID, the issuer is built from the base
     *   URL and the organization.
     * - Otherwise, and always with a custom domain, the issuer is read from the `issuer`
     *   member of the issuer metadata document and kept for later calls. It is never
     *   built from the custom domain.
     *
     * @throws LumoAuthError when the metadata document names no issuer
     */
    public function issuer(): string
    {
        if ($this->issuer !== null) {
            return $this->issuer;
        }
        $orgId = $this->orgId ?? $this->http->orgId();
        if ($this->http->customDomain() === null && $orgId !== null && $orgId !== '') {
            return $this->issuer = $this->http->baseUrl() . '/orgs/' . rawurlencode(Input::pathSegment($orgId, 'orgId')) . '/api/v1';
        }
        $issuer = $this->discoverIssuer()['issuer'] ?? null;
        if (!is_string($issuer) || trim($issuer) === '') {
            throw new LumoAuthError('The AAuth issuer metadata names no issuer. Pass the issuer to the AAuthClient constructor.');
        }

        return $this->issuer = rtrim($issuer, '/');
    }

    /**
     * The AAuth issuer metadata of the authorization server: the organization's
     * document when this client has an organization ID or the transport has a custom
     * domain, otherwise the platform's `/.well-known/aauth-issuer`. On a custom domain
     * the document is fetched from the domain, and the issuer and the endpoints that it
     * names have the platform form.
     *
     * @return array<string, mixed>
     */
    public function discoverIssuer(): array
    {
        $ofOrganization = $this->orgId !== null || $this->http->customDomain() !== null;
        $url = $ofOrganization ? $this->http->url(Routes::AAUTH_ISSUER_METADATA, $this->orgParams()) : $this->http->url(Routes::WELLKNOWN_AAUTH_ISSUER);

        return (array) $this->http->request('GET', $url, auth: false, maxBody: HttpClient::MAX_METADATA_BYTES);
    }

    /** `/.well-known/aauth-resource` of a resource server. @return array<string, mixed> */
    public function discoverResource(string $resourceUrl): array
    {
        return (array) $this->http->request('GET', rtrim($resourceUrl, '/') . '/.well-known/aauth-resource', auth: false, maxBody: HttpClient::MAX_METADATA_BYTES);
    }

    /** The token endpoint. Requests to it are signed over exactly this URL. */
    public function tokenUrl(): string
    {
        return $this->http->url(Routes::AAUTH_AGENT_TOKEN, $this->orgParams());
    }

    /** @return array<string, string> */
    private function orgParams(): array
    {
        return $this->orgId !== null ? ['orgId' => $this->orgId] : [];
    }

    /** @param array<string, mixed> $body */
    private function post(#[\SensitiveParameter] array $body, #[\SensitiveParameter] string $agentToken): ResponseInterface
    {
        $url = $this->tokenUrl();
        // Encode once and sign exactly the bytes that are sent.
        $bytes = json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $headers = $this->signer->sign('POST', $url, $bytes, agentToken: $agentToken);
        /** @var ResponseInterface $response */
        $response = $this->http->request('POST', $url, headers: $headers, auth: false, raw: true, rawBody: $bytes, maxBody: HttpClient::MAX_BODY_BYTES);

        return $response;
    }

    /** @return array<string, mixed> */
    private function ok(ResponseInterface $response, string $what): array
    {
        if ($response->getStatusCode() !== 200) {
            $text = (string) $response->getBody();
            throw new LumoAuthApiError(sprintf('%s: HTTP %d — %s', $what, $response->getStatusCode(), $text), 'API_ERROR', $response->getStatusCode(), self::json($response) ?? $text);
        }

        return self::json($response) ?? [];
    }

    /** @return array<string, mixed>|null */
    private static function json(ResponseInterface $response): ?array
    {
        $decoded = json_decode((string) $response->getBody(), true);

        return is_array($decoded) ? $decoded : null;
    }
}
