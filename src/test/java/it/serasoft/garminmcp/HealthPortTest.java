package it.serasoft.garminmcp;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Properties;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalManagementPort;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.support.PropertiesLoaderUtils;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The internal port serves health and nothing else (docs/SPEC.md, section 10; decisions.md, D5). */
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT)
class HealthPortTest {

    private static final TestIdentityProvider IDP = new TestIdentityProvider();

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalManagementPort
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
    void reportsHealthWithoutATokenAndWithoutDetails() throws Exception {
        HttpResponse<String> response = send(request("/actuator/health"));

        assertThat(response.statusCode()).isEqualTo(200);
        JsonNode body = JsonMapper.builder().build().readTree(response.body());
        assertThat(body.path("status").asString()).isEqualTo("UP");
        assertThat(body.has("components")).isFalse();
        assertThat(body.has("details")).isFalse();
    }

    @Test
    void refusesToWriteToHealth() throws Exception {
        var post = request("/actuator/health").POST(HttpRequest.BodyPublishers.noBody());

        assertThat(send(post).statusCode()).isEqualTo(403);
    }

    @Test
    void servesNothingElseWithOrWithoutAToken() throws Exception {
        for (String path : List.of("/.well-known/oauth-protected-resource/mcp",
                "/.well-known/oauth-protected-resource", "/other", "/mcp", "/actuator", "/actuator/env")) {
            var requests = List.of(request(path), AccessMatrixTest.toolsCall(port).uri(uri(path)));
            for (HttpRequest.Builder request : requests) {
                assertNotServed(request, path);
                request.setHeader("Authorization", "Bearer " + IDP.validToken());
                assertNotServed(request, path + " with a token");
            }
        }
    }

    /**
     * No IP filter runs on this port, so it must stay on loopback. Read from the shipped file: the
     * test environment replaces both ports with random ones.
     */
    @Test
    void isConfiguredOnLoopbackAndApartFromTheMainPort() throws Exception {
        Properties shipped = PropertiesLoaderUtils.loadProperties(new ClassPathResource("application.properties"));

        String address = shipped.getProperty("management.server.address");
        assertThat(address).isNotBlank();
        assertThat(InetAddress.getByName(address).isLoopbackAddress()).isTrue();
        assertThat(shipped.getProperty("management.server.port"))
                .isNotBlank()
                .isNotEqualTo(shipped.getProperty("server.port"));
    }

    private void assertNotServed(HttpRequest.Builder request, String description)
            throws IOException, InterruptedException {
        assertThat(send(request).statusCode()).as(description)
                .matches(status -> status < 200 || status > 299, "not 2xx");
    }

    private URI uri(String path) {
        return URI.create("http://127.0.0.1:" + port + path);
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(uri(path));
    }

    private HttpResponse<String> send(HttpRequest.Builder request) throws IOException, InterruptedException {
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
}
