package it.serasoft.garminmcp;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.function.Consumer;
import java.util.stream.Stream;

import com.nimbusds.jwt.JWTClaimsSet;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import tools.jackson.databind.json.JsonMapper;

/** Challenges (RFC 6750), resource metadata (RFC 9728) and everything that is not /mcp. */
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class ResourceServerTest {

    private static final String METADATA_PATH = "/.well-known/oauth-protected-resource/mcp";

    private static final String PARAMETERS =
            "resource_metadata=\"https://mcp.example.com" + METADATA_PATH + "\", scope=\"garmin:read\"";

    private static final TestIdentityProvider IDP = new TestIdentityProvider();

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    @DynamicPropertySource
    static void identityProvider(DynamicPropertyRegistry registry) {
        IDP.register(registry);
    }

    @AfterAll
    static void stop() {
        IDP.close();
    }

    @Test
    void challengesARequestWithoutAToken() throws Exception {
        HttpResponse<String> response = send(AccessMatrixTest.toolsCall(port));

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.headers().allValues("WWW-Authenticate")).containsExactly("Bearer " + PARAMETERS);
    }

    static Stream<String> invalidTokens() {
        return Stream.of(
                "not-a-token",
                "two words",
                IDP.token(expired()),
                IDP.token(c -> c.audience("https://other.example.com/mcp")),
                IDP.token(c -> c.subject("someone-else")));
    }

    /** One answer for every reason: the client must not learn which check failed. */
    @ParameterizedTest
    @MethodSource("invalidTokens")
    void challengesAnInvalidTokenWithoutSayingWhy(String token) throws Exception {
        HttpResponse<String> response = send(AccessMatrixTest.toolsCall(port)
                .header("Authorization", "Bearer " + token));

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.headers().allValues("WWW-Authenticate"))
                .containsExactly("Bearer error=\"invalid_token\", " + PARAMETERS);
        assertThat(response.body()).isEmpty();
    }

    @Test
    void challengesATokenWithoutTheScope() throws Exception {
        HttpResponse<String> response = send(AccessMatrixTest.toolsCall(port)
                .header("Authorization", "Bearer " + IDP.token(c -> c.claim("scope", "profile"))));

        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.headers().allValues("WWW-Authenticate"))
                .containsExactly("Bearer error=\"insufficient_scope\", " + PARAMETERS);
        assertThat(response.body()).isEmpty();
    }

    /** The metadata comes from the configuration, never from what the request claims to be. */
    @Test
    void publishesTheResourceMetadataWhateverTheHostHeaderSays() throws Exception {
        // A socket, because HttpClient does not let a caller set Host. HTTP/1.0: no chunked body
        String response;
        try (var socket = new Socket("127.0.0.1", port)) {
            socket.getOutputStream().write(("GET " + METADATA_PATH + " HTTP/1.0\r\n"
                    + "Host: evil.example\r\nX-Forwarded-Host: evil.example\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            response = new String(socket.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        }
        String[] parts = response.split("\r\n\r\n", 2);

        assertThat(parts[0]).startsWith("HTTP/1.1 200").doesNotContainIgnoringCase("Set-Cookie");
        var json = JsonMapper.builder().build();
        assertThat(json.readTree(parts[1])).isEqualTo(json.readTree("""
                {"resource":"https://mcp.example.com/mcp","bearer_methods_supported":["header"],\
                "authorization_servers":["https://auth.example.com/realms/garmin-mcp"],\
                "scopes_supported":["garmin:read"]}"""));
    }

    @ParameterizedTest
    @ValueSource(strings = { "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/other",
            "/.well-known/oauth-protected-resource/mcp/other", "/.well-known/%6Fauth-protected-resource/other" })
    void servesTheMetadataOnItsExactPathOnly(String path) throws Exception {
        for (HttpRequest.Builder request : List.of(get(path), get(path).header("Authorization",
                "Bearer " + IDP.validToken()))) {
            HttpResponse<String> response = send(request);

            assertThat(response.statusCode()).isEqualTo(403);
            assertThat(response.body()).isEmpty();
        }
    }

    @Test
    void ignoresATokenInTheQueryString() throws Exception {
        var uri = URI.create("http://127.0.0.1:" + port + "/mcp?access_token=" + IDP.validToken());

        assertThat(send(AccessMatrixTest.toolsCall(port).uri(uri)).statusCode()).isEqualTo(401);
    }

    @Test
    void ignoresATokenInAFormBody() throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/mcp"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("access_token=" + IDP.validToken()));

        assertThat(send(request).statusCode()).isEqualTo(401);
    }

    @ParameterizedTest
    @ValueSource(strings = { "/other", "/actuator/health" })
    void deniesEveryUndeclaredPath(String path) throws Exception {
        assertThat(send(get(path)).statusCode()).isEqualTo(401);

        HttpResponse<String> authenticated = send(get(path).header("Authorization", "Bearer " + IDP.validToken()));
        assertThat(authenticated.statusCode()).isEqualTo(403);
        // More scope would not help: no insufficient_scope here
        assertThat(authenticated.headers().firstValue("WWW-Authenticate")).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = { "/mcp/", "//mcp", "/MCP", "/mcp;x=1" })
    void neverServesAVariantOfTheEndpointPathWithoutAToken(String path) throws Exception {
        var uri = URI.create("http://127.0.0.1:" + port + path);

        assertThat(send(AccessMatrixTest.toolsCall(port).uri(uri)).statusCode()).isGreaterThanOrEqualTo(400);
        // A firewall rejection must keep its own status, not turn into a misleading 401
        if (path.equals("//mcp")) {
            assertThat(send(AccessMatrixTest.toolsCall(port).uri(uri)).statusCode()).isEqualTo(400);
        }
    }

    @Test
    void grantsNothingToACrossOriginPreflight() throws Exception {
        HttpResponse<String> response = send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/mcp"))
                .header("Origin", "https://evil.example")
                .header("Access-Control-Request-Method", "POST")
                .header("Access-Control-Request-Headers", "authorization")
                .method("OPTIONS", HttpRequest.BodyPublishers.noBody()));

        assertThat(response.headers().map().keySet())
                .noneMatch(name -> name.toLowerCase().startsWith("access-control-"));
    }

    /** INV-6 */
    @Test
    void neverWritesATokenToTheOutputOrAResponse(CapturedOutput output) throws Exception {
        List<String> tokens = List.of(IDP.validToken(), IDP.token(expired()),
                IDP.token(c -> c.subject("someone-else")), IDP.token(c -> c.claim("scope", "profile")));

        for (String token : tokens) {
            String signature = token.substring(token.lastIndexOf('.') + 1);
            for (HttpRequest.Builder request : List.of(AccessMatrixTest.toolsCall(port), get("/other"))) {
                HttpResponse<String> response = send(request.header("Authorization", "Bearer " + token));

                assertThat(response.body()).doesNotContain(token, signature);
                assertThat(response.headers().map().toString()).doesNotContain(token, signature);
            }
            assertThat(output.getAll()).doesNotContain(token, signature);
        }
    }

    private static Consumer<JWTClaimsSet.Builder> expired() {
        return claims -> claims.expirationTime(Date.from(Instant.now().minusSeconds(90)));
    }

    private HttpRequest.Builder get(String path) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path));
    }

    /** No response of a stateless server sets a cookie. */
    private HttpResponse<String> send(HttpRequest.Builder request) throws IOException, InterruptedException {
        HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
        return response;
    }
}
