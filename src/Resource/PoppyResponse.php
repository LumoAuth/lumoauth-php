<?php

declare(strict_types=1);

namespace LumoAuth\Resource;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamFactoryInterface;

/**
 * The response that the personal agent must get for a refused request
 * ({@see PoppyVerification::$response}). Relay it unchanged: the status, every
 * header and the body. Use send(), toPsrResponse(), or relayHeaders() and
 * content() with your framework's own response class.
 *
 * The protocol puts Session errors in a JSON body. It puts access token errors in
 * `WWW-Authenticate` with no body, and $body is then null.
 */
final class PoppyResponse
{
    /**
     * @param array<string, string> $headers
     * @param array<array-key, mixed>|null $body the decoded JSON object, or null for a response without a body
     */
    public function __construct(
        public readonly int $status,
        public readonly array $headers,
        public readonly ?array $body,
    ) {
    }

    /**
     * @internal the `response` member of a refusal; throws when it is not well formed
     *
     * @param array<array-key, mixed> $response
     */
    public static function fromArray(array $response): self
    {
        $status = $response['status'] ?? null;
        if (!is_int($status) || $status < 400 || $status > 599) {
            throw PoppyVerification::malformed('the status of a refusal is not an HTTP error status');
        }
        $given = $response['headers'] ?? [];
        if (!is_array($given)) {
            throw PoppyVerification::malformed('the headers of a refusal are not a JSON object');
        }
        $headers = [];
        foreach ($given as $name => $value) {
            $name = (string) $name;
            if (
                !is_string($value)
                || preg_match('/^[A-Za-z0-9!#$%&\'*+.^_`|~-]+\z/', $name) !== 1
                || preg_match('/[\r\n\x00]/', $value) === 1
            ) {
                throw PoppyVerification::malformed('a header of a refusal is not a valid HTTP header');
            }
            $headers[$name] = $value;
        }
        $body = $response['body'] ?? null;
        if ($body !== null && (!is_array($body) || ($body !== [] && array_is_list($body)))) {
            throw PoppyVerification::malformed('the body of a refusal is not a JSON object');
        }

        return new self($status, $headers, $body);
    }

    /** `application/json` when the response has a body, otherwise null. */
    public function contentType(): ?string
    {
        return $this->body === null ? null : 'application/json';
    }

    /**
     * The headers to send: every header that LumoAuth gave, and `Content-Type` when
     * the response has a body. A response without a body has no `Content-Type`.
     *
     * @return array<string, string>
     */
    public function relayHeaders(): array
    {
        if ($this->body === null) {
            return $this->headers;
        }
        $headers = array_filter($this->headers, static fn (string $name): bool => strcasecmp($name, 'Content-Type') !== 0, ARRAY_FILTER_USE_KEY);
        $headers['Content-Type'] = 'application/json';

        return $headers;
    }

    /** The body to send: the JSON text, or an empty string when the response has no body. */
    public function content(): string
    {
        if ($this->body === null) {
            return '';
        }

        return $this->body === [] ? '{}' : json_encode($this->body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }

    /** The same response as a PSR-7 response, for PSR-15 middleware and PSR-7 frameworks. */
    public function toPsrResponse(ResponseFactoryInterface $responseFactory, StreamFactoryInterface $streamFactory): ResponseInterface
    {
        $response = $responseFactory->createResponse($this->status);
        foreach ($this->relayHeaders() as $name => $value) {
            $response = $response->withHeader($name, $value);
        }

        return $this->body === null ? $response : $response->withBody($streamFactory->createStream($this->content()));
    }

    /**
     * Send the response with PHP's own functions, for an application without a
     * framework. Call it before any output, and end the script after it.
     */
    public function send(): void
    {
        http_response_code($this->status);
        $headers = $this->relayHeaders();
        foreach ($headers as $name => $value) {
            header($name . ': ' . $value);
        }
        if ($this->body !== null) {
            echo $this->content();

            return;
        }
        if (!in_array('content-type', array_map('strtolower', array_keys($headers)), true)) {
            header_remove('Content-Type');
            self::flushHeadersWithoutDefaultContentType();
        }
    }

    /**
     * Send the headers now, without the `Content-Type` that PHP adds to a response
     * that sets none. A response without a body has no `Content-Type`. The framework
     * packages call this after they set their headers.
     *
     * @internal
     */
    public static function flushHeadersWithoutDefaultContentType(): void
    {
        if (headers_sent() || !function_exists('ini_set')) {
            return;
        }
        $default = ini_set('default_mimetype', '');
        flush();
        if (is_string($default)) {
            ini_set('default_mimetype', $default);
        }
    }
}
