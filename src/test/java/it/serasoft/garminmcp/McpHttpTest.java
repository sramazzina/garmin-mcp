package it.serasoft.garminmcp;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Exercises the MCP endpoint over real HTTP. Expected values come from the MCP
 * specification, revision 2026-07-28.
 */
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT)
class McpHttpTest {

    private static final String REVISION = "2026-07-28";

    private static final String TOOL_NAME = "phase0_connectivity_check";

    private static final String META = """
            "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",\
            "io.modelcontextprotocol/clientInfo":{"name":"test-client","version":"1.0.0"},\
            "io.modelcontextprotocol/clientCapabilities":{}}""";

    private static final TestIdentityProvider IDP = new TestIdentityProvider();

    private final HttpClient http = HttpClient.newHttpClient();

    private final JsonMapper json = JsonMapper.builder().build();

    @LocalServerPort
    private int port;

    @Value("${server.address}")
    private InetAddress bindAddress;

    @DynamicPropertySource
    static void identityProvider(DynamicPropertyRegistry registry) {
        IDP.register(registry);
    }

    @AfterAll
    static void stop() {
        IDP.close();
    }

    @Test
    void serverBindsToLoopbackOnly() {
        assertThat(bindAddress.isLoopbackAddress()).isTrue();
    }

    @Test
    void discoverAdvertisesOnlyTheModernRevisionAndTools() throws Exception {
        JsonNode result = result(call("server/discover", null, "{" + META + "}"));

        assertThat(result.path("resultType").asString()).isEqualTo("complete");
        assertThat(result.path("supportedVersions").valueStream().map(JsonNode::asString))
                .containsExactly(REVISION);
        // Only what exists is advertised. listChanged stays off: the tool list is fixed, and a
        // client that sees it opens a long-lived subscriptions/listen stream.
        JsonNode capabilities = result.path("capabilities");
        assertThat(capabilities.propertyNames()).containsExactly("tools");
        assertThat(capabilities.path("tools").path("listChanged").asBoolean(false)).isFalse();
    }

    @Test
    void toolsListReturnsOnlyTheReadOnlyConnectivityCheck() throws Exception {
        JsonNode tools = result(call("tools/list", null, "{" + META + "}")).path("tools");

        assertThat(tools.size()).isEqualTo(1);
        assertThat(tools.path(0).path("name").asString()).isEqualTo(TOOL_NAME);
        // Both hints must be explicit: the specification defaults destructiveHint to true.
        JsonNode annotations = tools.path(0).path("annotations");
        assertThat(annotations.path("readOnlyHint").isBoolean()).isTrue();
        assertThat(annotations.path("readOnlyHint").asBoolean()).isTrue();
        assertThat(annotations.path("destructiveHint").isBoolean()).isTrue();
        assertThat(annotations.path("destructiveHint").asBoolean()).isFalse();
    }

    @Test
    void toolsCallReturnsTheFixedText() throws Exception {
        JsonNode result = result(call("tools/call", TOOL_NAME,
                "{\"name\":\"" + TOOL_NAME + "\",\"arguments\":{}," + META + "}"));

        assertThat(result.path("resultType").asString()).isEqualTo("complete");
        assertThat(result.path("isError").asBoolean(false)).isFalse();
        assertThat(result.path("content").size()).isEqualTo(1);
        assertThat(result.path("content").path(0).path("type").asString()).isEqualTo("text");
        assertThat(result.path("content").path(0).path("text").asString())
                .isEqualTo("garmin-mcp phase 0 connectivity check: OK");
    }

    @Test
    void legacyInitializeIsRejectedWithoutASession() throws Exception {
        // A 2025-11-25 client: no modern request headers and no per-request _meta.
        HttpResponse<String> response = send(request("""
                {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25",\
                "capabilities":{},"clientInfo":{"name":"legacy-client","version":"1.0.0"}}}"""));

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.headers().firstValue("Mcp-Session-Id")).isEmpty();
        JsonNode body = json.readTree(response.body());
        assertThat(body.has("result")).isFalse();
        // Missing required request headers are a HeaderMismatch (-32020) under server validation.
        assertThat(body.path("error").path("code").asInt()).isEqualTo(-32020);
    }

    @Test
    void foreignOriginIsRejected() throws Exception {
        HttpResponse<String> response = send(request("{}").header("Origin", "https://evil.example"));

        assertThat(response.statusCode()).isEqualTo(403);
    }

    @Test
    void unknownMethodIsNotFound() throws Exception {
        HttpResponse<String> response = call("unknown/method", null, "{" + META + "}");

        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(json.readTree(response.body()).path("error").path("code").asInt()).isEqualTo(-32601);
    }

    @Test
    void getIsNotAllowed() throws Exception {
        assertThat(send(request("").GET()).statusCode()).isEqualTo(405);
    }

    /** docs/SPEC.md, section 10: at most 1 MB, and no body is looked at before authentication. */
    @Test
    void oversizedBodyIsRejected() throws Exception {
        // Below the 2 MiB that Tomcat still reads after a refusal, so the answer reaches the client
        String body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"padding\":\""
                + "x".repeat(2_000_000) + "\"," + META + "}}";
        HttpRequest.Builder authenticated = request(body)
                .header("MCP-Protocol-Version", REVISION)
                .header("Mcp-Method", "tools/list");

        assertThat(send(authenticated).statusCode()).isEqualTo(413);

        var anonymous = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/mcp"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        assertThat(send(anonymous).statusCode()).isEqualTo(401);
    }

    private HttpResponse<String> call(String method, String name, String params) throws Exception {
        HttpRequest.Builder builder = request(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"" + method + "\",\"params\":" + params + "}")
                .header("MCP-Protocol-Version", REVISION)
                .header("Mcp-Method", method);
        if (name != null) {
            builder.header("Mcp-Name", name);
        }
        return send(builder);
    }

    private HttpRequest.Builder request(String body) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/mcp"))
                .header("Authorization", "Bearer " + IDP.validToken())
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .POST(HttpRequest.BodyPublishers.ofString(body));
    }

    private HttpResponse<String> send(HttpRequest.Builder request) throws IOException, InterruptedException {
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private JsonNode result(HttpResponse<String> response) {
        assertThat(response.statusCode()).isEqualTo(200);
        return json.readTree(response.body()).path("result");
    }
}
