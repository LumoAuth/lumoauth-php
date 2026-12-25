<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\CallDigest;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Resource\ToolCallReceipt;
use LumoAuth\Tests\Support\ContractFiles;

/** The call digest (sdk-contract/vectors/call-digest.json). */
final class CallDigestTest extends TestCase
{
    public function testEveryCaseOfTheVector(): void
    {
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract is not checked out next to sdk-php.');
        }
        $cases = ContractFiles::load('vectors/call-digest.json')['cases'];
        self::assertCount(27, $cases);
        foreach ($cases as $case) {
            $what = $case['description'];
            // Objects, not arrays: json_decode($json, true) loses the difference between {} and [].
            $arguments = $case['arguments_json'] === null ? null : json_decode($case['arguments_json'], false, 512, JSON_THROW_ON_ERROR);
            self::assertSame($case['canonical'], CallDigest::canonical($case['name'], $arguments), $what);
            self::assertSame($case['call_sha256'], CallDigest::of($case['name'], $arguments), $what);
            self::assertTrue(CallDigest::isDigest(CallDigest::of($case['name'], $arguments)), $what);
            self::assertSame([$case['name'], $case['call_sha256']], CallDigest::ofCall(['name' => $case['name'], 'arguments' => $arguments]), $what);
        }
    }

    public function testHowPhpValuesAreRead(): void
    {
        $empty = '{"arguments":{},"name":"ping"}';
        // No arguments: null, an empty array and an empty object are the empty object.
        self::assertSame($empty, CallDigest::canonical('ping'));
        self::assertSame($empty, CallDigest::canonical('ping', []));
        self::assertSame($empty, CallDigest::canonical('ping', new \stdClass()));
        self::assertSame(hash('sha256', $empty), CallDigest::of('ping', []));

        // Inside the arguments an empty array stays a list, and a list stays a list.
        self::assertSame('{"arguments":{"ids":[],"o":{},"tags":["b","a"]},"name":"n"}', CallDigest::canonical('n', ['tags' => ['b', 'a'], 'o' => new \stdClass(), 'ids' => []]));
        // An array with other keys than 0, 1, 2, … is an object, and its members are sorted.
        self::assertSame('{"arguments":{"1":"b","a":{"x":1,"y":2}},"name":"n"}', CallDigest::canonical('n', ['a' => ['y' => 2, 'x' => 1], 1 => 'b']));
        // Numbers have the ECMAScript form: 3.0 is 3, and an integer is not written with an exponent below 1e21.
        self::assertSame('{"arguments":{"a":3,"b":0.1,"c":1e+21,"d":-0.5,"e":0,"f":100000000000000000000},"name":"n"}', CallDigest::canonical('n', ['a' => 3.0, 'b' => 0.1, 'c' => 1e21, 'd' => -0.5, 'e' => -0.0, 'f' => 1e20]));
        // Members are sorted by UTF-16 code units (U+1F600 is D83D DE00, so it sorts before U+E000),
        // and text is not escaped beyond what JSON needs.
        self::assertSame("{\"arguments\":{\"a/b\":\"ä \\\" \\\\ \\n \\u0001 \u{2028}\",\"\u{1f600}\":2,\"\u{e000}\":1},\"name\":\"n\"}", CallDigest::canonical('n', ["\u{e000}" => 1, "\u{1f600}" => 2, 'a/b' => "ä \" \\ \n \x01 \u{2028}"]));
        // An integer outside ±2^53 has the text of its nearest double, as in JavaScript.
        self::assertSame('{"arguments":{"n":9223372036854776000},"name":"n"}', CallDigest::canonical('n', ['n' => PHP_INT_MAX]));
        // An object with public properties and a JsonSerializable object are objects.
        $object = new class () implements \JsonSerializable {
            public function jsonSerialize(): array
            {
                return ['order_id' => 'order_8841'];
            }
        };
        self::assertSame(CallDigest::of('create_refund', ['order_id' => 'order_8841']), CallDigest::of('create_refund', $object));
        self::assertSame(CallDigest::of('n', ['a' => ['b' => 1]]), CallDigest::of('n', (object) ['a' => (object) ['b' => 1]]));
    }

    public function testValuesWithoutACanonicalFormAreRefused(): void
    {
        $self = [];
        $self['self'] = &$self;
        foreach ([
            'a list as the arguments' => ['a', 'b'],
            'text as the arguments' => 'x',
            'a number as the arguments' => 7,
            'NaN' => ['x' => NAN],
            'an infinity' => ['x' => -INF],
            'text that is not UTF-8' => ['x' => "\xff"],
            'a member name that is not UTF-8' => ["\xff" => 1],
            'a closure' => ['x' => static fn (): int => 1],
            'a resource' => ['x' => STDOUT],
            'a value that contains itself' => $self,
        ] as $what => $arguments) {
            try {
                CallDigest::of('n', $arguments);
                self::fail("$what must be refused");
            } catch (LumoAuthValidationError $e) {
                self::assertNotSame('', $e->getMessage(), $what);
            }
        }
        foreach ([null, '', 'ABCDEF', str_repeat('A', 64), str_repeat('a', 63), str_repeat('a', 64) . "\n", 7] as $notADigest) {
            self::assertFalse(CallDigest::isDigest($notADigest));
        }
    }

    /** One canonical routine: the arguments digest of a tool-call receipt is the hash of the same text. */
    public function testTheReceiptDigestUsesTheSameRoutine(): void
    {
        $arguments = ['to' => 'cfo@example.com', 'n' => 3.0, 'nested' => ['b' => [], 'a' => "\u{1f600}"]];
        self::assertSame(CallDigest::canonicalJson($arguments), ToolCallReceipt::canonicalJson($arguments));
        self::assertSame(hash('sha256', CallDigest::canonicalJson($arguments)), ToolCallReceipt::argumentsSha256($arguments));
        $receipt = ToolCallReceipt::fromArray(['tool' => 'send_email', 'decision' => 'allowed', 'arguments' => $arguments])->toArray();
        self::assertSame(ToolCallReceipt::argumentsSha256($arguments), $receipt['arguments_sha256']);
        // The call digest covers the name too, so the two digests of one call differ.
        self::assertNotSame($receipt['arguments_sha256'], CallDigest::of('send_email', $arguments));
    }
}
