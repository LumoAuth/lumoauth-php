<?php

declare(strict_types=1);

namespace LumoAuth\Tests\Support;

use PHPUnit\Framework\Assert;
use Symfony\Component\HttpFoundation\Response;

/** What a Symfony or Laravel response must look like when it relays a refusal of the vector. */
final class RelayAssertions
{
    /**
     * Exactly the status, the headers, the content type and the body of `expect.relay`.
     * `Date` is the one header that HttpFoundation sets on every response.
     *
     * @param array{status: int, headers: array<string, string>, content_type: ?string, body: ?array<string, mixed>} $relay
     */
    public static function assertRelayed(array $relay, Response $response, string $name): void
    {
        Assert::assertSame($relay['status'], $response->getStatusCode(), $name);

        $expected = $relay['headers'] + ($relay['content_type'] === null ? [] : ['Content-Type' => $relay['content_type']]);
        $actual = $response->headers->allPreserveCase();
        unset($actual['Date']);
        ksort($expected);
        ksort($actual);
        Assert::assertSame(array_map(static fn (string $value): array => [$value], $expected), $actual, "$name: every header and nothing else");
        Assert::assertSame($relay['content_type'], $response->headers->get('Content-Type'), $name);

        if ($relay['body'] === null) {
            Assert::assertSame('', $response->getContent(), "$name: no body");
        } else {
            Assert::assertSame($relay['body'], json_decode((string) $response->getContent(), true, 512, JSON_THROW_ON_ERROR), $name);
        }
    }
}
