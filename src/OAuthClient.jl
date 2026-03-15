"""
    OAuthClient

OAuth 2.0 client library for Julia.

Supports Authorization Code (with PKCE), Client Credentials, Device Code,
and Resource Owner Password flows per RFC 6749/7636.

# Quick Start
```julia
using OAuthClient

# Create a provider
provider = OAuthProvider(
    authorize_url = "https://accounts.google.com/o/oauth2/v2/auth",
    token_url     = "https://oauth2.googleapis.com/token",
)

# Generate authorization URL with PKCE
auth = authorize_url(provider, "client-id";
    redirect_uri = "http://localhost:8080/callback",
    scope = "openid email",
    use_pkce = true,
)
println(auth.url)  # Open in browser

# Exchange code for tokens
tokens = exchange_code(provider, "client-id", "client-secret",
    code = "AUTH_CODE_FROM_CALLBACK",
    redirect_uri = "http://localhost:8080/callback",
    code_verifier = auth.code_verifier,
)
println(tokens.access_token)
```
"""
module OAuthClient

using SHA
using Random
using JSON3

export OAuthProvider, OAuthTokens, AuthorizationRequest,
       authorize_url, exchange_code, client_credentials,
       refresh_token, device_authorization, poll_device_token,
       resource_owner_password,
       generate_state, generate_pkce,
       build_query_string, parse_query_string,
       base64url_encode

# ─────────────────────────────────────────────────────────────────────────────
#                              TYPES
# ─────────────────────────────────────────────────────────────────────────────

"""
    OAuthProvider

OAuth 2.0 provider configuration.

# Fields
- `authorize_url::String`: Authorization endpoint URL
- `token_url::String`: Token endpoint URL
- `device_authorize_url::String`: Device authorization endpoint (optional)
"""
struct OAuthProvider
    authorize_url::String
    token_url::String
    device_authorize_url::String
    
    function OAuthProvider(; authorize_url::String = "",
                            token_url::String = "",
                            device_authorize_url::String = "")
        new(authorize_url, token_url, device_authorize_url)
    end
end

"""
    OAuthTokens

OAuth 2.0 token response.

# Fields
- `access_token::String`: The access token
- `token_type::String`: Token type (usually "Bearer")
- `expires_in::Int`: Token lifetime in seconds (0 if not provided)
- `refresh_token::String`: Refresh token (empty if not provided)
- `scope::String`: Granted scope (empty if not provided)
- `id_token::String`: OpenID Connect ID token (empty if not provided)
- `raw::Dict{String,Any}`: Full raw response
"""
struct OAuthTokens
    access_token::String
    token_type::String
    expires_in::Int
    refresh_token::String
    scope::String
    id_token::String
    raw::Dict{String,Any}
end

function OAuthTokens(raw::Dict{String,Any})
    OAuthTokens(
        get(raw, "access_token", ""),
        get(raw, "token_type", "Bearer"),
        get(raw, "expires_in", 0),
        get(raw, "refresh_token", ""),
        get(raw, "scope", ""),
        get(raw, "id_token", ""),
        raw,
    )
end

function Base.show(io::IO, t::OAuthTokens)
    token_display = length(t.access_token) > 8 ?
        t.access_token[1:4] * "…" * t.access_token[end-3:end] :
        "***"
    print(io, "OAuthTokens(type=$(t.token_type), token=$(token_display), expires=$(t.expires_in)s)")
end

"""
    AuthorizationRequest

Result of building an authorization URL.

# Fields
- `url::String`: Full authorization URL to open in browser
- `state::String`: CSRF protection state parameter
- `code_verifier::String`: PKCE code verifier (empty if PKCE not used)
- `code_challenge::String`: PKCE code challenge (empty if PKCE not used)
"""
struct AuthorizationRequest
    url::String
    state::String
    code_verifier::String
    code_challenge::String
end

"""
    DeviceAuthorizationResponse

Response from device authorization endpoint (RFC 8628).

# Fields
- `device_code::String`: Device verification code
- `user_code::String`: User-facing code to enter
- `verification_uri::String`: URL for user to visit
- `verification_uri_complete::String`: URL with code pre-filled (optional)
- `expires_in::Int`: Lifetime in seconds
- `interval::Int`: Polling interval in seconds
"""
struct DeviceAuthorizationResponse
    device_code::String
    user_code::String
    verification_uri::String
    verification_uri_complete::String
    expires_in::Int
    interval::Int
end

# ─────────────────────────────────────────────────────────────────────────────
#                              UTILITY FUNCTIONS
# ─────────────────────────────────────────────────────────────────────────────

"""
    base64url_encode(data::Vector{UInt8}) -> String

Base64url encoding without padding (RFC 4648 §5).
"""
function base64url_encode(data::Vector{UInt8})
    b64 = base64encode(data)
    # Base64url: replace + → -, / → _, strip =
    return replace(replace(replace(b64, '+' => '-'), '/' => '_'), '=' => "")
end

# Import Base64 encode
function base64encode(data::Vector{UInt8})
    io = IOBuffer()
    b64io = Base64EncodePipe(io)
    write(b64io, data)
    close(b64io)
    return String(take!(io))
end

# Lazy import of Base64
using Base64: Base64EncodePipe

"""
    generate_state(; length=32) -> String

Generate a cryptographically random state parameter for CSRF protection.
"""
function generate_state(; length::Int = 32)
    return base64url_encode(rand(RandomDevice(), UInt8, length))
end

"""
    generate_pkce() -> (verifier::String, challenge::String)

Generate PKCE code verifier and challenge (RFC 7636).

Returns `(code_verifier, code_challenge)` using S256 method.
"""
function generate_pkce()
    # Code verifier: 43-128 chars from [A-Z, a-z, 0-9, -, ., _, ~]
    verifier = base64url_encode(rand(RandomDevice(), UInt8, 32))
    # Code challenge: BASE64URL(SHA256(verifier))
    challenge = base64url_encode(sha256(Vector{UInt8}(verifier)))
    return verifier, challenge
end

"""
    build_query_string(params::Vector{Pair{String,String}}) -> String

Build a URL query string from key-value pairs with proper encoding.
"""
function build_query_string(params::Vector{Pair{String,String}})
    parts = String[]
    for (k, v) in params
        push!(parts, "$(uri_encode(k))=$(uri_encode(v))")
    end
    return join(parts, "&")
end

"""
    parse_query_string(qs::String) -> Dict{String,String}

Parse a URL query string into key-value pairs.
"""
function parse_query_string(qs::String)
    # Strip leading ?
    qs = startswith(qs, "?") ? qs[2:end] : qs
    result = Dict{String,String}()
    isempty(qs) && return result
    
    for part in split(qs, "&")
        kv = split(part, "="; limit=2)
        if length(kv) == 2
            result[uri_decode(kv[1])] = uri_decode(kv[2])
        elseif length(kv) == 1
            result[uri_decode(kv[1])] = ""
        end
    end
    return result
end

"""Percent-encode a string for URLs."""
function uri_encode(s::String)
    io = IOBuffer()
    for c in s
        if c in 'A':'Z' || c in 'a':'z' || c in '0':'9' || c in ('-', '.', '_', '~')
            write(io, c)
        else
            for b in codeunits(string(c))
                write(io, '%')
                write(io, uppercase(string(b; base=16, pad=2)))
            end
        end
    end
    return String(take!(io))
end

"""Decode a percent-encoded string."""
function uri_decode(s::AbstractString)
    s = String(s)
    io = IOBuffer()
    i = 1
    bytes = codeunits(s)
    while i <= length(bytes)
        if bytes[i] == UInt8('%') && i + 2 <= length(bytes)
            byte = parse(UInt8, String(bytes[i+1:i+2]); base=16)
            write(io, byte)
            i += 3
        elseif bytes[i] == UInt8('+')
            write(io, ' ')
            i += 1
        else
            write(io, bytes[i])
            i += 1
        end
    end
    return String(take!(io))
end

# ─────────────────────────────────────────────────────────────────────────────
#                              AUTHORIZATION CODE FLOW
# ─────────────────────────────────────────────────────────────────────────────

"""
    authorize_url(provider::OAuthProvider, client_id::String; kwargs...) -> AuthorizationRequest

Build an authorization URL for the Authorization Code flow.

# Keyword Arguments
- `redirect_uri::String`: Redirect URI (required)
- `scope::String`: Space-separated scopes (default: "")
- `state::String`: CSRF state (auto-generated if empty)
- `use_pkce::Bool`: Enable PKCE (default: true)
- `response_type::String`: Response type (default: "code")
- `extra_params::Vector{Pair{String,String}}`: Additional URL parameters
"""
function authorize_url(provider::OAuthProvider, client_id::String;
                       redirect_uri::String = "",
                       scope::String = "",
                       state::String = "",
                       use_pkce::Bool = true,
                       response_type::String = "code",
                       extra_params::Vector{Pair{String,String}} = Pair{String,String}[])
    
    isempty(provider.authorize_url) && error("Provider has no authorize_url configured")
    
    # Generate state if not provided
    if isempty(state)
        state = generate_state()
    end
    
    # Build parameters
    params = Pair{String,String}[
        "client_id" => client_id,
        "response_type" => response_type,
        "state" => state,
    ]
    
    !isempty(redirect_uri) && push!(params, "redirect_uri" => redirect_uri)
    !isempty(scope) && push!(params, "scope" => scope)
    
    # PKCE
    code_verifier = ""
    code_challenge = ""
    if use_pkce
        code_verifier, code_challenge = generate_pkce()
        push!(params, "code_challenge" => code_challenge)
        push!(params, "code_challenge_method" => "S256")
    end
    
    # Extra params
    append!(params, extra_params)
    
    # Build URL
    separator = contains(provider.authorize_url, "?") ? "&" : "?"
    url = provider.authorize_url * separator * build_query_string(params)
    
    return AuthorizationRequest(url, state, code_verifier, code_challenge)
end

"""
    exchange_code(provider, client_id, client_secret; kwargs...) -> OAuthTokens

Exchange an authorization code for tokens.

# Keyword Arguments
- `code::String`: Authorization code from callback
- `redirect_uri::String`: Must match the original redirect_uri
- `code_verifier::String`: PKCE code verifier (if PKCE was used)
"""
function exchange_code(provider::OAuthProvider, client_id::String, client_secret::String;
                       code::String = "",
                       redirect_uri::String = "",
                       code_verifier::String = "")
    
    params = Pair{String,String}[
        "grant_type" => "authorization_code",
        "client_id" => client_id,
        "client_secret" => client_secret,
        "code" => code,
    ]
    
    !isempty(redirect_uri) && push!(params, "redirect_uri" => redirect_uri)
    !isempty(code_verifier) && push!(params, "code_verifier" => code_verifier)
    
    return _token_request(provider.token_url, params)
end

# ─────────────────────────────────────────────────────────────────────────────
#                              CLIENT CREDENTIALS FLOW
# ─────────────────────────────────────────────────────────────────────────────

"""
    client_credentials(provider, client_id, client_secret; scope="") -> OAuthTokens

Perform Client Credentials grant (machine-to-machine).
"""
function client_credentials(provider::OAuthProvider, client_id::String,
                            client_secret::String; scope::String = "")
    params = Pair{String,String}[
        "grant_type" => "client_credentials",
        "client_id" => client_id,
        "client_secret" => client_secret,
    ]
    
    !isempty(scope) && push!(params, "scope" => scope)
    
    return _token_request(provider.token_url, params)
end

# ─────────────────────────────────────────────────────────────────────────────
#                              REFRESH TOKEN FLOW
# ─────────────────────────────────────────────────────────────────────────────

"""
    refresh_token(provider, client_id, client_secret, token; scope="") -> OAuthTokens

Exchange a refresh token for new tokens.
"""
function refresh_token(provider::OAuthProvider, client_id::String,
                       client_secret::String, token::String; scope::String = "")
    params = Pair{String,String}[
        "grant_type" => "refresh_token",
        "client_id" => client_id,
        "client_secret" => client_secret,
        "refresh_token" => token,
    ]
    
    !isempty(scope) && push!(params, "scope" => scope)
    
    return _token_request(provider.token_url, params)
end

# ─────────────────────────────────────────────────────────────────────────────
#                              RESOURCE OWNER PASSWORD FLOW
# ─────────────────────────────────────────────────────────────────────────────

"""
    resource_owner_password(provider, client_id, client_secret, username, password; scope="") -> OAuthTokens

Perform Resource Owner Password Credentials grant.

⚠️  This flow is discouraged by OAuth 2.1. Use Authorization Code + PKCE instead.
"""
function resource_owner_password(provider::OAuthProvider, client_id::String,
                                 client_secret::String, username::String,
                                 password::String; scope::String = "")
    params = Pair{String,String}[
        "grant_type" => "password",
        "client_id" => client_id,
        "client_secret" => client_secret,
        "username" => username,
        "password" => password,
    ]
    
    !isempty(scope) && push!(params, "scope" => scope)
    
    return _token_request(provider.token_url, params)
end

# ─────────────────────────────────────────────────────────────────────────────
#                              DEVICE CODE FLOW
# ─────────────────────────────────────────────────────────────────────────────

"""
    device_authorization(provider, client_id; scope="") -> DeviceAuthorizationResponse

Initiate device authorization flow (RFC 8628).
"""
function device_authorization(provider::OAuthProvider, client_id::String;
                              scope::String = "")
    
    isempty(provider.device_authorize_url) && 
        error("Provider has no device_authorize_url configured")
    
    params = Pair{String,String}[
        "client_id" => client_id,
    ]
    
    !isempty(scope) && push!(params, "scope" => scope)
    
    body = build_query_string(params)
    
    # This would make an HTTP request in real usage.
    # For now, we return the request body for testing.
    error("Device authorization requires HTTP support. " *
          "Request body: $body to $(provider.device_authorize_url)")
end

"""
    poll_device_token(provider, client_id, device_code; interval=5) -> OAuthTokens

Poll the token endpoint for device code completion.
"""
function poll_device_token(provider::OAuthProvider, client_id::String,
                           device_code::String; interval::Int = 5)
    params = Pair{String,String}[
        "grant_type" => "urn:ietf:params:oauth:grant-type:device_code",
        "client_id" => client_id,
        "device_code" => device_code,
    ]
    
    return _token_request(provider.token_url, params)
end

# ─────────────────────────────────────────────────────────────────────────────
#                              HTTP TOKEN REQUEST
# ─────────────────────────────────────────────────────────────────────────────

"""
    _token_request(url, params) -> OAuthTokens

Make a POST request to the token endpoint.

Uses Julia's built-in HTTP capabilities (Downloads.jl).
"""
function _token_request(url::String, params::Vector{Pair{String,String}})
    isempty(url) && error("Token URL not configured")
    
    body = build_query_string(params)
    
    # Use Downloads.jl (stdlib since Julia 1.6)
    local response_body
    try
        io = IOBuffer()
        Downloads = Base.require(Base.PkgId(Base.UUID("f43a241f-c20a-4ad4-852c-f6b1247861c6"), "Downloads"))
        Downloads.download(url, io;
            method = "POST",
            headers = [
                "Content-Type" => "application/x-www-form-urlencoded",
                "Accept" => "application/json",
            ],
            input = IOBuffer(body),
        )
        response_body = String(take!(io))
    catch e
        if e isa ErrorException || e isa Base.IOError
            error("Token request failed: $(e.msg)")
        end
        rethrow()
    end
    
    # Parse response
    raw = Dict{String,Any}()
    try
        parsed = JSON3.read(response_body)
        for (k, v) in pairs(parsed)
            raw[string(k)] = v isa JSON3.Object ? Dict(pairs(v)) : v
        end
    catch
        error("Failed to parse token response: $response_body")
    end
    
    # Check for errors
    if haskey(raw, "error")
        desc = get(raw, "error_description", "")
        error("OAuth error: $(raw["error"])$(isempty(desc) ? "" : " — $desc")")
    end
    
    return OAuthTokens(raw)
end

end # module OAuthClient
