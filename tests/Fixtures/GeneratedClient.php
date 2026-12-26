<?php

declare(strict_types=1);

// Stand-ins for the two parts of lumoauth/api-client that LumoAuth::api() and apiClient()
// use. A test loads this file in its own process.

namespace LumoAuth\ApiClient {
    final class Configuration
    {
        public ?string $host = null;
        public ?string $accessToken = null;
        /** @var array<string, string> */
        public array $apiKeys = [];

        public function setHost(string $host): self
        {
            $this->host = $host;

            return $this;
        }

        public function setAccessToken(string $token): self
        {
            $this->accessToken = $token;

            return $this;
        }

        public function setApiKey(string $name, string $key): self
        {
            $this->apiKeys[$name] = $key;

            return $this;
        }
    }
}

namespace LumoAuth\ApiClient\Api {
    final class AdminUsersApi
    {
        public function __construct(public readonly ?\GuzzleHttp\ClientInterface $client = null, public readonly ?\LumoAuth\ApiClient\Configuration $config = null)
        {
        }
    }
}
