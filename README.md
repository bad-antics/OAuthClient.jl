# OAuthClient.jl

[![CI](https://github.com/bad-antics/OAuthClient.jl/actions/workflows/ci.yml/badge.svg)](https://github.com/bad-antics/OAuthClient.jl/actions/workflows/ci.yml)

**OAuth 2.0 client library for Julia** — authorization code with PKCE, client credentials, device code, and resource owner password flows.

## Features

- **Authorization Code + PKCE** (RFC 7636) — secure browser-based authentication
- **Client Credentials** — machine-to-machine authentication
- **Device Code** (RFC 8628) — CLI/IoT device authentication
- **Resource Owner Password** — direct username/password (legacy)
- **Refresh Token** — automatic token renewal
- **PKCE S256** — cryptographically secure code challenge generation
- **CSRF protection** — automatic state parameter generation
- **Base64url encoding** — RFC 4648 §5 compliant
- **URI encoding/decoding** — full percent-encoding support
- **Query string utilities** — build and parse URL parameters
- **OpenID Connect** — ID token support in responses
- **Minimal dependencies** — only JSON3, SHA, Random, Base64 (all stdlib except JSON3)
- **157 comprehensive tests**

## Installation

```julia
using Pkg
Pkg.add(url="https://github.com/bad-antics/OAuthClient.jl")
```

## Quick Start

### Authorization Code + PKCE

```julia
using OAuthClient

provider = OAuthProvider(
    authorize_url = "https://accounts.google.com/o/oauth2/v2/auth",
    token_url     = "https://oauth2.googleapis.com/token",
)

# 1. Generate authorization URL
auth = authorize_url(provider, "YOUR_CLIENT_ID";
    redirect_uri = "http://localhost:8080/callback",
    scope = "openid email profile",
    use_pkce = true,
)

println("Open in browser: ", auth.url)
# Save auth.code_verifier for step 2

# 2. Exchange authorization code for tokens
tokens = exchange_code(provider, "YOUR_CLIENT_ID", "YOUR_CLIENT_SECRET";
    code = "AUTH_CODE_FROM_CALLBACK",
    redirect_uri = "http://localhost:8080/callback",
    code_verifier = auth.code_verifier,
)

println(tokens.access_token)
```

### Client Credentials (Server-to-Server)

```julia
tokens = client_credentials(provider, "CLIENT_ID", "CLIENT_SECRET";
    scope = "api:read api:write",
)
```

### Refresh Tokens

```julia
new_tokens = refresh_token(provider, "CLIENT_ID", "CLIENT_SECRET",
    tokens.refresh_token)
```

## API Reference

### Types

| Type | Description |
|------|-------------|
| `OAuthProvider` | Provider endpoint configuration |
| `OAuthTokens` | Token response (access, refresh, ID tokens) |
| `AuthorizationRequest` | Authorization URL with state and PKCE params |
| `StegoConfig` | Encoding configuration |

### Functions

| Function | Description |
|----------|-------------|
| `authorize_url(provider, client_id; ...)` | Build authorization URL with PKCE |
| `exchange_code(provider, client_id, secret; ...)` | Exchange auth code for tokens |
| `client_credentials(provider, id, secret)` | Client credentials grant |
| `refresh_token(provider, id, secret, token)` | Refresh access token |
| `device_authorization(provider, client_id)` | Start device flow |
| `poll_device_token(provider, id, device_code)` | Poll for device completion |
| `resource_owner_password(provider, id, secret, user, pass)` | Password grant |

### Utilities

| Function | Description |
|----------|-------------|
| `generate_state(; length=32)` | Cryptographic CSRF state parameter |
| `generate_pkce()` | PKCE verifier + S256 challenge pair |
| `base64url_encode(data)` | RFC 4648 §5 encoding |
| `build_query_string(params)` | URL parameter encoding |
| `parse_query_string(qs)` | URL parameter decoding |

## Supported Providers

Works with any OAuth 2.0 compliant provider:

- Google, GitHub, Microsoft/Azure AD, Auth0, Okta
- Keycloak, GitLab, AWS Cognito, Apple
- Any custom OAuth 2.0 server

## References

- [RFC 6749](https://tools.ietf.org/html/rfc6749) — OAuth 2.0 Authorization Framework
- [RFC 7636](https://tools.ietf.org/html/rfc7636) — PKCE (Proof Key for Code Exchange)
- [RFC 8628](https://tools.ietf.org/html/rfc8628) — Device Authorization Grant

## License

MIT — see [LICENSE](LICENSE)
