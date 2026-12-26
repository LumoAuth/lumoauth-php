<?php

declare(strict_types=1);

namespace LumoAuth\Http;

use Symfony\Contracts\HttpClient\HttpClientInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;
use Symfony\Contracts\HttpClient\ResponseStreamInterface;

/**
 * Symfony's HTTP client with `max_redirects: 0` on every request. The option of a
 * request wins over the options of a scoped client (`framework.http_client`), and all
 * other options (proxy, TLS, headers, timeouts) stay as they are.
 *
 * @internal
 */
final class NoRedirectHttpClient implements HttpClientInterface
{
    /** @var array<string, mixed> the options that every request gets */
    private readonly array $defaultOptions;

    /** @param array<string, mixed> $defaultOptions more options for every request */
    public function __construct(private readonly HttpClientInterface $client, array $defaultOptions = [])
    {
        $this->defaultOptions = ['max_redirects' => 0] + $defaultOptions;
    }

    public function request(string $method, string $url, array $options = []): ResponseInterface
    {
        return $this->client->request($method, $url, ['max_redirects' => 0] + $options + $this->defaultOptions);
    }

    public function stream(ResponseInterface|iterable $responses, ?float $timeout = null): ResponseStreamInterface
    {
        return $this->client->stream($responses, $timeout);
    }

    public function withOptions(array $options): static
    {
        return new static($this->client->withOptions($options), $this->defaultOptions);
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return ['client' => $this->client::class, 'defaultOptions' => $this->defaultOptions];
    }
}
