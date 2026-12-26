<?php

declare(strict_types=1);

namespace LumoAuth\Error;

/**
 * A token that was checked locally is not acceptable: an access token
 * (AccessTokenVerifier), its DPoP proof, a JIT token (JitTokenVerifier) or an
 * authorization response JWT (JARM). `$errorCode` says why and is stable:
 * TOKEN_MISSING, TOKEN_MALFORMED, TOKEN_WRONG_TYPE, TOKEN_BAD_ALG,
 * TOKEN_UNKNOWN_KEY, TOKEN_KEYS_UNAVAILABLE, TOKEN_BAD_SIGNATURE,
 * TOKEN_WRONG_ISSUER, TOKEN_WRONG_AUDIENCE, TOKEN_EXPIRED, TOKEN_NOT_YET_VALID,
 * TOKEN_MISSING_CLAIM, TOKEN_TEST_TOKEN, TOKEN_UNSUPPORTED_BINDING,
 * DPOP_REQUIRED, DPOP_NOT_BOUND, DPOP_WRONG_SCHEME, DPOP_INVALID,
 * DPOP_KEY_MISMATCH, DPOP_REPLAYED, DPOP_USE_NONCE, JIT_TOKEN_INVALID,
 * JIT_TOKEN_NOT_FOR_CALLER, RESPONSE_INVALID.
 *
 * Not part of the shared taxonomy of sdk-contract/errors.json (no HTTP status):
 * the same class as `LumoAuthTokenError` in the Python SDK. `challenge()` gives the
 * `WWW-Authenticate` value that a resource server answers with (RFC 6750 section 3,
 * RFC 9449 section 7.1).
 */
class LumoAuthTokenError extends LumoAuthError
{
    /**
     * @param string $scheme     `Bearer` or `DPoP`: the scheme of the challenge
     * @param string $oauthError `invalid_token`, or `invalid_dpop_proof` / `use_dpop_nonce` for a DPoP proof
     */
    public function __construct(
        string $message,
        string $errorCode = 'TOKEN_INVALID',
        public readonly string $scheme = 'Bearer',
        public readonly string $oauthError = 'invalid_token',
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, $errorCode, null, $previous);
    }

    /** The `WWW-Authenticate` value for this refusal, without the text of the message. */
    public function challenge(string $realm = 'api'): string
    {
        return sprintf('%s realm="%s", error="%s"', $this->scheme, addcslashes($realm, '"\\'), $this->oauthError);
    }
}
