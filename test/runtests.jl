using OAuthClient
using Test
using SHA

@testset "OAuthClient.jl" begin

    @testset "OAuthProvider Construction" begin
        p = OAuthProvider(
            authorize_url = "https://auth.example.com/authorize",
            token_url = "https://auth.example.com/token",
        )
        @test p.authorize_url == "https://auth.example.com/authorize"
        @test p.token_url == "https://auth.example.com/token"
        @test p.device_authorize_url == ""
        
        p2 = OAuthProvider(
            authorize_url = "https://auth.example.com/authorize",
            token_url = "https://auth.example.com/token",
            device_authorize_url = "https://auth.example.com/device",
        )
        @test p2.device_authorize_url == "https://auth.example.com/device"
    end

    @testset "OAuthTokens Construction" begin
        raw = Dict{String,Any}(
            "access_token" => "test-access-token-12345",
            "token_type" => "Bearer",
            "expires_in" => 3600,
            "refresh_token" => "test-refresh-token",
            "scope" => "openid email",
        )
        tokens = OAuthTokens(raw)
        
        @test tokens.access_token == "test-access-token-12345"
        @test tokens.token_type == "Bearer"
        @test tokens.expires_in == 3600
        @test tokens.refresh_token == "test-refresh-token"
        @test tokens.scope == "openid email"
        @test tokens.id_token == ""
        @test tokens.raw === raw
    end

    @testset "OAuthTokens Defaults" begin
        raw = Dict{String,Any}("access_token" => "abc")
        tokens = OAuthTokens(raw)
        
        @test tokens.access_token == "abc"
        @test tokens.token_type == "Bearer"
        @test tokens.expires_in == 0
        @test tokens.refresh_token == ""
        @test tokens.scope == ""
    end

    @testset "OAuthTokens Display" begin
        raw = Dict{String,Any}("access_token" => "abcdefghijklmnop")
        tokens = OAuthTokens(raw)
        io = IOBuffer()
        show(io, tokens)
        s = String(take!(io))
        @test occursin("OAuthTokens", s)
        @test occursin("Bearer", s)
        # Should not expose full token
        @test !occursin("abcdefghijklmnop", s)
    end

    @testset "Base64url Encoding" begin
        # RFC 4648 test vectors
        @test base64url_encode(UInt8[]) == ""
        @test base64url_encode(Vector{UInt8}("f")) == "Zg"
        @test base64url_encode(Vector{UInt8}("fo")) == "Zm8"
        @test base64url_encode(Vector{UInt8}("foo")) == "Zm9v"
        @test base64url_encode(Vector{UInt8}("foob")) == "Zm9vYg"
        @test base64url_encode(Vector{UInt8}("fooba")) == "Zm9vYmE"
        @test base64url_encode(Vector{UInt8}("foobar")) == "Zm9vYmFy"
        
        # No + / or = in output
        for _ in 1:20
            encoded = base64url_encode(rand(UInt8, 32))
            @test !occursin('+', encoded)
            @test !occursin('/', encoded)
            @test !occursin('=', encoded)
        end
    end

    @testset "URI Encoding" begin
        @test OAuthClient.uri_encode("hello world") == "hello%20world"
        @test OAuthClient.uri_encode("a+b=c&d") == "a%2Bb%3Dc%26d"
        @test OAuthClient.uri_encode("simple") == "simple"
        @test OAuthClient.uri_encode("") == ""
        @test OAuthClient.uri_encode("hello@world.com") == "hello%40world.com"
        
        # Unreserved characters should NOT be encoded
        @test OAuthClient.uri_encode("abc-._~123") == "abc-._~123"
    end

    @testset "URI Decoding" begin
        @test OAuthClient.uri_decode("hello%20world") == "hello world"
        @test OAuthClient.uri_decode("a%2Bb%3Dc%26d") == "a+b=c&d"
        @test OAuthClient.uri_decode("simple") == "simple"
        @test OAuthClient.uri_decode("") == ""
        @test OAuthClient.uri_decode("hello+world") == "hello world"
    end

    @testset "URI Encode/Decode Roundtrip" begin
        strings = ["hello world", "key=value&foo=bar", "user@example.com",
                   "path/to/file", "100%", "日本語", "🔐"]
        for s in strings
            @test OAuthClient.uri_decode(OAuthClient.uri_encode(s)) == s
        end
    end

    @testset "Query String Building" begin
        params = ["key1" => "value1", "key2" => "value2"]
        qs = build_query_string(params)
        @test qs == "key1=value1&key2=value2"
        
        # With special characters
        params2 = ["q" => "hello world", "redirect" => "http://localhost:8080"]
        qs2 = build_query_string(params2)
        @test occursin("q=hello%20world", qs2)
        @test occursin("redirect=http%3A%2F%2Flocalhost%3A8080", qs2)
    end

    @testset "Query String Parsing" begin
        qs = "key1=value1&key2=value2"
        parsed = parse_query_string(qs)
        @test parsed["key1"] == "value1"
        @test parsed["key2"] == "value2"
        
        # With leading ?
        parsed2 = parse_query_string("?foo=bar&baz=qux")
        @test parsed2["foo"] == "bar"
        @test parsed2["baz"] == "qux"
        
        # Empty
        @test isempty(parse_query_string(""))
        @test isempty(parse_query_string("?"))
    end

    @testset "Query String Roundtrip" begin
        params = ["client_id" => "my-app", "scope" => "openid email", "state" => "abc123"]
        qs = build_query_string(params)
        parsed = parse_query_string(qs)
        @test parsed["client_id"] == "my-app"
        @test parsed["scope"] == "openid email"
        @test parsed["state"] == "abc123"
    end

    @testset "Generate State" begin
        s1 = generate_state()
        s2 = generate_state()
        
        # Should be non-empty
        @test !isempty(s1)
        @test !isempty(s2)
        
        # Should be different (cryptographically random)
        @test s1 != s2
        
        # Should be base64url-safe
        @test !occursin('+', s1)
        @test !occursin('/', s1)
        @test !occursin('=', s1)
        
        # Custom length
        short = generate_state(length=8)
        long = generate_state(length=64)
        @test length(short) < length(long)
    end

    @testset "PKCE Generation" begin
        verifier, challenge = generate_pkce()
        
        # Verifier should be base64url-encoded
        @test !isempty(verifier)
        @test !occursin('+', verifier)
        @test !occursin('/', verifier)
        @test !occursin('=', verifier)
        
        # Challenge should be S256(verifier)
        expected_challenge = base64url_encode(sha256(Vector{UInt8}(verifier)))
        @test challenge == expected_challenge
        
        # Different calls should produce different pairs
        v2, c2 = generate_pkce()
        @test verifier != v2
        @test challenge != c2
    end

    @testset "PKCE S256 Verification" begin
        # RFC 7636 Appendix B test-like verification
        verifier, challenge = generate_pkce()
        
        # Manually compute challenge
        hash = sha256(Vector{UInt8}(verifier))
        manual_challenge = base64url_encode(hash)
        
        @test challenge == manual_challenge
    end

    @testset "Authorization URL — Basic" begin
        provider = OAuthProvider(
            authorize_url = "https://auth.example.com/authorize",
            token_url = "https://auth.example.com/token",
        )
        
        auth = authorize_url(provider, "my-client-id";
            redirect_uri = "http://localhost:8080/callback",
            scope = "openid email",
            use_pkce = false,
            state = "test-state-123",
        )
        
        @test occursin("https://auth.example.com/authorize?", auth.url)
        @test occursin("client_id=my-client-id", auth.url)
        @test occursin("response_type=code", auth.url)
        @test occursin("state=test-state-123", auth.url)
        @test occursin("redirect_uri=", auth.url)
        @test occursin("scope=openid%20email", auth.url)
        @test auth.state == "test-state-123"
        @test auth.code_verifier == ""
        @test auth.code_challenge == ""
    end

    @testset "Authorization URL — With PKCE" begin
        provider = OAuthProvider(
            authorize_url = "https://auth.example.com/authorize",
            token_url = "https://auth.example.com/token",
        )
        
        auth = authorize_url(provider, "my-client-id";
            redirect_uri = "http://localhost:8080/callback",
            use_pkce = true,
        )
        
        @test occursin("code_challenge=", auth.url)
        @test occursin("code_challenge_method=S256", auth.url)
        @test !isempty(auth.code_verifier)
        @test !isempty(auth.code_challenge)
        
        # Verify PKCE integrity
        expected = base64url_encode(sha256(Vector{UInt8}(auth.code_verifier)))
        @test auth.code_challenge == expected
    end

    @testset "Authorization URL — Auto State" begin
        provider = OAuthProvider(
            authorize_url = "https://auth.example.com/authorize",
            token_url = "https://auth.example.com/token",
        )
        
        auth1 = authorize_url(provider, "client"; use_pkce=false)
        auth2 = authorize_url(provider, "client"; use_pkce=false)
        
        # Auto-generated states should be different
        @test auth1.state != auth2.state
        @test !isempty(auth1.state)
    end

    @testset "Authorization URL — Extra Params" begin
        provider = OAuthProvider(
            authorize_url = "https://auth.example.com/authorize",
            token_url = "https://auth.example.com/token",
        )
        
        auth = authorize_url(provider, "client";
            use_pkce = false,
            extra_params = ["prompt" => "consent", "login_hint" => "user@example.com"],
        )
        
        @test occursin("prompt=consent", auth.url)
        @test occursin("login_hint=user%40example.com", auth.url)
    end

    @testset "Authorization URL — No Provider URL Error" begin
        provider = OAuthProvider(token_url = "https://auth.example.com/token")
        @test_throws ErrorException authorize_url(provider, "client")
    end

    @testset "Token Request — No URL Error" begin
        provider = OAuthProvider(authorize_url = "https://auth.example.com/authorize")
        @test_throws ErrorException exchange_code(provider, "id", "secret"; code="abc")
    end

    @testset "Device Authorization — No URL Error" begin
        provider = OAuthProvider(
            authorize_url = "https://auth.example.com/authorize",
            token_url = "https://auth.example.com/token",
        )
        @test_throws ErrorException device_authorization(provider, "client")
    end

    @testset "AuthorizationRequest Type" begin
        auth = AuthorizationRequest("https://example.com", "state", "verifier", "challenge")
        @test auth.url == "https://example.com"
        @test auth.state == "state"
        @test auth.code_verifier == "verifier"
        @test auth.code_challenge == "challenge"
    end

    @testset "URL Already Has Query String" begin
        provider = OAuthProvider(
            authorize_url = "https://auth.example.com/authorize?existing=param",
            token_url = "https://auth.example.com/token",
        )
        
        auth = authorize_url(provider, "client"; use_pkce=false, state="s")
        # Should use & not ? since URL already has query params
        @test occursin("?existing=param&", auth.url)
    end

end
