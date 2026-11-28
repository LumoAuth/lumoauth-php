<?php

declare(strict_types=1);

namespace LumoAuth\Tests;

use LumoAuth\Error\LumoAuthApiError;
use LumoAuth\Error\LumoAuthError;
use LumoAuth\Error\LumoAuthValidationError;
use LumoAuth\Tests\Support\ContractFiles;

final class ErrorsTest extends TestCase
{
    public function testTaxonomyMatchesTheContract(): void
    {
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
        foreach (ContractFiles::load('errors.json')['errors'] as $spec) {
            $class = 'LumoAuth\\Error\\' . $spec['name'];
            self::assertTrue(class_exists($class), "$class missing");
            $parent = get_parent_class($class);
            $expectedParent = $spec['parent'] === null ? \RuntimeException::class : 'LumoAuth\\Error\\' . $spec['parent'];
            self::assertSame($expectedParent, $parent, "{$spec['name']} parent");
            $instance = $this->instantiate($class, $spec);
            self::assertSame($spec['code'], $instance->errorCode, "{$spec['name']} code");
            self::assertSame($spec['status'], $instance->statusCode, "{$spec['name']} status");
        }
    }

    public function testBodyCodesThrowTheContractClass(): void
    {
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
        $spec = ContractFiles::load('errors.json');
        $byName = array_column($spec['errors'], null, 'name');
        self::assertNotEmpty($spec['body_code_map'] ?? [], 'errors.json has no body_code_map');
        foreach ($spec['body_code_map'] as $bodyCode => $name) {
            $status = $byName[$name]['status'];
            $this->fake->queue($status, ['error' => $bodyCode], ['Retry-After' => '7']);
            try {
                $this->client()->http()->call(\LumoAuth\Routes::PERMISSIONS_LIST);
                self::fail("expected $name");
            } catch (LumoAuthError $e) {
                self::assertInstanceOf('LumoAuth\\Error\\' . $name, $e);
                // The class that the status alone maps to still catches it.
                self::assertInstanceOf('LumoAuth\\Error\\' . $spec['http_status_map'][(string) $status], $e);
                if (in_array('retryAfter', $byName[$name]['extra'] ?? [], true)) {
                    self::assertSame(7.0, $e->retryAfter ?? null);
                }
            }
        }
    }

    public function testBodyCodesKeepTheirClassWhateverTheStatus(): void
    {
        if (ContractFiles::dir() === null) {
            self::markTestSkipped('sdk-contract not found (set LUMO_SDK_CONTRACT)');
        }
        $spec = ContractFiles::load('errors.json');
        $codes = $spec['body_code_map'];
        self::assertArrayHasKey('invalid_client', $codes);
        foreach ($codes as $bodyCode => $name) {
            foreach ([400, 401, 403, 429] as $status) {
                $this->fake->queue($status, ['error' => $bodyCode, 'error_description' => 'refused']);
                try {
                    $this->client()->http()->call(\LumoAuth\Routes::OAUTH_TOKEN, form: ['grant_type' => 'client_credentials'], auth: false);
                    self::fail("expected $name");
                } catch (LumoAuthApiError $e) {
                    self::assertInstanceOf('LumoAuth\\Error\\' . $name, $e, "$bodyCode on $status");
                    self::assertSame($bodyCode, $e->errorCode);
                    self::assertSame($status, $e->statusCode, 'the status stays what LumoAuth answered');
                    self::assertSame('refused', $e->getMessage());
                }
            }
        }
    }

    public function testBudgetErrorKeepsItsPositionalBudgetArgument(): void
    {
        $e = new \LumoAuth\Error\LumoAuthBudgetExceededError('spent', ['max_tokens_per_day' => 10]);
        self::assertSame(['max_tokens_per_day' => 10], $e->budget);
        self::assertSame('BUDGET_EXCEEDED', $e->errorCode);
        self::assertSame(429, $e->statusCode);
        self::assertNull($e->retryAfter);
    }

    public function testRateLimitCarriesRetryAfterAndValidationCarriesIssues(): void
    {
        $e = new \LumoAuth\Error\LumoAuthRateLimitError(retryAfter: 2.5, body: ['x' => 1]);
        self::assertSame(2.5, $e->retryAfter);
        self::assertSame(['x' => 1], $e->body);
        self::assertSame(429, $e->getCode(), 'HTTP status doubles as the exception code');
        self::assertSame(['a'], (new LumoAuthValidationError('bad', ['a']))->issues);
    }

    /** @param array<string, mixed> $spec */
    private function instantiate(string $class, array $spec): LumoAuthError
    {
        return match ($spec['name']) {
            'LumoAuthError' => new LumoAuthError('m'),
            'LumoAuthApiError' => new LumoAuthApiError('m'),
            'LumoAuthValidationError' => new LumoAuthValidationError('m'),
            'LumoAuthConfigError', 'LumoAuthNetworkError' => new $class('m'),
            default => new $class(),
        };
    }
}
