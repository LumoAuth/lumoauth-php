<?php

declare(strict_types=1);

namespace LumoAuth\Tests\Support;

use LumoAuth\Enrollment\EnrollmentStore;
use LumoAuth\Jose\Jwk;
use Nyholm\Psr7\Response;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * An in-memory LumoAuth for the enrollment flow: it answers the start request with
 * the fingerprint of the key that the request holds, and each poll with the next
 * queued answer. Every other request gets the next queued answer too.
 */
final class EnrollmentServer implements ClientInterface
{
    public const CODE = 'ENROLLMENT_CODE_SECRET';

    /** @var list<RequestInterface> */
    public array $requests = [];
    /** @var list<array{0: int, 1: mixed}|\Throwable> */
    public array $polls = [];
    /** The key fingerprint of the start answer; null: the one of the key in the request. */
    public ?string $fingerprint = null;
    public int $interval = 5;
    public int $expiresIn = 900;
    /** True: a poll answer keeps its own `key_id`. False: it gets the one of the registered key. */
    public bool $keepKeyId = false;
    /** The thumbprint of the key that the last start request held. */
    public ?string $thumbprint = null;

    public function poll(int $status, mixed $body): self
    {
        $this->polls[] = [$status, $body];

        return $this;
    }

    public function fail(\Throwable $e): self
    {
        $this->polls[] = $e;

        return $this;
    }

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $this->requests[] = $request;
        $path = $request->getUri()->getPath();
        if (str_ends_with($path, '/agents/enrollments')) {
            $body = (array) json_decode((string) $request->getBody(), true, 512, JSON_THROW_ON_ERROR);
            $jwk = $body['jwks']['keys'][0];
            $this->thumbprint = Jwk::thumbprint(['kty' => $jwk['kty'], 'crv' => $jwk['crv'], 'x' => $jwk['x'], 'y' => $jwk['y']]);

            return self::json(200, [
                'enrollment_code' => self::CODE,
                'user_code' => 'BCDF-GHJK',
                'verification_uri' => 'https://app.lumoauth.dev/orgs/acme/portal/agents/enroll',
                'verification_uri_complete' => 'https://app.lumoauth.dev/orgs/acme/portal/agents/enroll?code=BCDF-GHJK',
                'key_fingerprint' => $this->fingerprint ?? EnrollmentStore::fingerprint($this->thumbprint),
                'pre_ticked' => 1,
                'expires_in' => $this->expiresIn,
                'interval' => $this->interval,
            ]);
        }
        $next = array_shift($this->polls) ?? [200, null];
        if ($next instanceof \Throwable) {
            throw $next;
        }
        [$status, $body] = $next;
        if (is_array($body) && isset($body['key_id'], $body['agent_id']) && !$this->keepKeyId) {
            // The approval names the key that the start request registered.
            $body['key_id'] = $this->thumbprint;
        }

        return self::json($status, $body);
    }

    /** @return list<RequestInterface> the poll requests */
    public function pollRequests(): array
    {
        return array_values(array_filter($this->requests, static fn (RequestInterface $r): bool => str_ends_with($r->getUri()->getPath(), '/agents/enrollments/token')));
    }

    private static function json(int $status, mixed $body): ResponseInterface
    {
        return new Response($status, ['Content-Type' => 'application/json'], $body === null ? '' : json_encode($body, JSON_THROW_ON_ERROR));
    }
}
