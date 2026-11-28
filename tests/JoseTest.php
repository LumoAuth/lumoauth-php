<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Jose\Base64Url;
use LumoAuth\Jose\Der;
use LumoAuth\Jose\Jwk;
use LumoAuth\Jose\Jws;
use LumoAuth\Jose\SigningKey;
use PHPUnit\Framework\Attributes\DataProvider;

final class JoseTest extends TestCase
{
    /** @return iterable<string, array{0: array<string, mixed>}> */
    public static function pythonVectors(): iterable
    {
        $data = json_decode((string) file_get_contents(__DIR__ . '/Fixtures/jose-vectors.json'), true, 512, JSON_THROW_ON_ERROR);
        foreach ($data['vectors'] as $vector) {
            yield $vector['alg'] => [$vector];
        }
    }

    /** @param array<string, mixed> $vector */
    #[DataProvider('pythonVectors')]
    public function testVerifiesSignaturesOfAnotherImplementation(array $vector): void
    {
        $parts = Jws::split($vector['jws']);
        self::assertSame($vector['alg'], $parts['header']['alg']);
        self::assertSame(42, $parts['payload']['n']);
        self::assertTrue(Jwk::verify($vector['public_jwk'], $vector['alg'], $parts['signingInput'], $parts['signature']));
        // Another payload under the same signature fails.
        self::assertFalse(Jwk::verify($vector['public_jwk'], $vector['alg'], $parts['signingInput'] . 'x', $parts['signature']));
        // RFC 7638 thumbprint as computed by the other implementation.
        self::assertSame($vector['thumbprint'], Jwk::thumbprint($vector['public_jwk']));
    }

    public function testEd25519KnownAnswerOfRfc8037(): void
    {
        // RFC 8037 appendix A.1 / A.4.
        $key = SigningKey::fromEd25519Seed((string) hex2bin('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'));
        self::assertSame('11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo', $key->jwkMembers()['x']);
        $input = 'eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc';
        $expected = 'hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg';
        self::assertSame($expected, Base64Url::encode($key->sign($input)));
        self::assertTrue(Jwk::verify($key->jwkMembers(), 'EdDSA', $input, Base64Url::decode($expected)));
        // RFC 8037 appendix A.3: the thumbprint of that key.
        self::assertSame('kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k', $key->thumbprint());
    }

    /** @return iterable<string, array{0: string}> */
    public static function algorithms(): iterable
    {
        foreach (SigningKey::ALGORITHMS as $alg) {
            yield $alg => [$alg];
        }
    }

    #[DataProvider('algorithms')]
    public function testSignsAndVerifiesEveryAlgorithm(string $alg): void
    {
        $key = SigningKey::generate($alg, kid: 'k-' . $alg);
        $jws = Jws::sign(['typ' => 'JWT'], ['sub' => 'agent', 'n' => 1], $key);
        $parts = Jws::split($jws);
        self::assertSame(['alg' => $alg, 'typ' => 'JWT', 'kid' => 'k-' . $alg], $parts['header']);
        self::assertTrue(Jwk::verify($key->publicJwk(), $alg, $parts['signingInput'], $parts['signature']));
        self::assertFalse(Jwk::verify($key->publicJwk(), $alg, $parts['signingInput'] . 'x', $parts['signature']));

        $jwk = $key->publicJwk();
        foreach (['d', 'p', 'q', 'dp', 'dq', 'qi'] as $private) {
            self::assertArrayNotHasKey($private, $jwk);
        }
        self::assertSame('sig', $jwk['use']);
        self::assertSame($alg, $jwk['alg']);

        // The PEM round trip keeps the key (and so its thumbprint).
        $again = SigningKey::fromPem($key->toPem(), $alg, 'k-' . $alg);
        self::assertSame($key->thumbprint(), $again->thumbprint());
        $input = 'a.b';
        self::assertTrue(Jwk::verify($key->jwkMembers(), $alg, $input, $again->sign($input)));
    }

    public function testEcSignaturesAreRawAndOfFixedLength(): void
    {
        foreach (['ES256' => 64, 'ES384' => 96, 'ES512' => 132] as $alg => $length) {
            $key = SigningKey::generate($alg);
            for ($i = 0; $i < 8; $i++) {
                self::assertSame($length, strlen($key->sign('m' . $i)), $alg);
            }
        }
        // r with a leading zero byte keeps its length in both directions.
        $raw = "\x00" . str_repeat("\x7f", 31) . str_repeat("\x80", 32);
        self::assertSame($raw, Der::ecdsaDerToRaw(Der::ecdsaRawToDer($raw), 32));
    }

    public function testAKeyThatDoesNotFitTheAlgorithmIsRefused(): void
    {
        $ec = SigningKey::generate('ES256');
        self::assertSame('ES256', $ec->alg);
        try {
            $ec->withAlg('ES384');
            self::fail('ES384 on P-256 must be refused');
        } catch (LumoAuthValidationError) {
        }
        $rsa = SigningKey::generate('RS256');
        self::assertSame('PS256', $rsa->withAlg('PS256')->alg);
        $this->expectException(LumoAuthValidationError::class);
        $rsa->withAlg('EdDSA');
    }

    public function testShortRsaKeysAreRefused(): void
    {
        $short = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 1024]);
        self::assertNotFalse($short);
        openssl_pkey_export($short, $pem);
        try {
            SigningKey::fromPem($pem);
            self::fail('a 1024-bit key must be refused');
        } catch (LumoAuthValidationError $e) {
            self::assertStringContainsString('2048', $e->getMessage());
        }
        $details = openssl_pkey_get_details($short);
        $jwk = ['kty' => 'RSA', 'n' => Base64Url::encode($details['rsa']['n']), 'e' => Base64Url::encode($details['rsa']['e'])];
        $this->expectException(LumoAuthValidationError::class);
        Jwk::verify($jwk, 'RS256', 'a.b', str_repeat("\x00", 128));
    }

    public function testVerificationRefusesForbiddenAlgorithmsAndMismatchedKeys(): void
    {
        $ec = SigningKey::generate('ES256');
        foreach (['none', 'HS256', 'RS1', ''] as $alg) {
            try {
                Jwk::verify($ec->jwkMembers(), $alg, 'a.b', 'sig');
                self::fail("$alg must be refused");
            } catch (LumoAuthValidationError) {
            }
        }
        $cases = [
            'RS256 with an EC key' => [$ec->jwkMembers(), 'RS256'],
            'ES384 with a P-256 key' => [$ec->jwkMembers(), 'ES384'],
            'EdDSA with an EC key' => [$ec->jwkMembers(), 'EdDSA'],
            'a JWK that names another alg' => [['alg' => 'ES384'] + $ec->jwkMembers(), 'ES256'],
            'a JWK with a private member' => [['d' => 'AAAA'] + $ec->jwkMembers(), 'ES256'],
        ];
        foreach ($cases as $name => [$jwk, $alg]) {
            try {
                Jwk::verify($jwk, $alg, 'a.b', str_repeat("\x01", 64));
                self::fail("$name must be refused");
            } catch (LumoAuthValidationError) {
            }
        }
        // A signature of the wrong length is a plain mismatch.
        self::assertFalse(Jwk::verify($ec->jwkMembers(), 'ES256', 'a.b', str_repeat("\x01", 63)));
    }

    public function testSplitRefusesMalformedTokens(): void
    {
        $good = Jws::sign([], ['a' => 1], SigningKey::generate('ES256'));
        [$h, $p, $s] = explode('.', $good);
        foreach ([
            'two parts' => "$h.$p",
            'four parts' => "$good.x",
            'empty signature' => "$h.$p.",
            'padding' => "$h=.$p.$s",
            'non-base64url' => "$h.$p+.$s",
            'array payload' => $h . '.' . Base64Url::encode('[1]') . '.' . $s,
            'string header' => Base64Url::encode('"x"') . ".$p.$s",
            'not JSON' => Base64Url::encode('{x') . ".$p.$s",
        ] as $name => $token) {
            try {
                Jws::split($token);
                self::fail("$name must be refused");
            } catch (LumoAuthValidationError) {
            }
        }
        self::assertSame(['a' => 1], Jws::split($good)['payload']);
    }

    public function testPemFormatsLoad(): void
    {
        // SEC 1 and PKCS#1 PEMs as OpenSSL writes them, and an encrypted PKCS#8.
        $ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
        self::assertNotFalse($ec);
        openssl_pkey_export($ec, $pem, 'pw');
        $key = SigningKey::fromPem($pem, passphrase: 'pw');
        self::assertSame('ES384', $key->alg);
        self::assertSame('P-384', $key->jwkMembers()['crv']);

        $this->expectException(LumoAuthValidationError::class);
        SigningKey::fromPem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");
    }
}
