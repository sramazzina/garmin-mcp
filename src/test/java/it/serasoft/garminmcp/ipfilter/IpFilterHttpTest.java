package it.serasoft.garminmcp.ipfilter;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalServerPort;

/** The test allowlist holds only 127.0.0.1/32, so 127.0.0.2 is a disallowed IP. */
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT)
class IpFilterHttpTest {

    @LocalServerPort
    private int port;

    @ParameterizedTest
    @ValueSource(strings = { "/mcp", "/other", "/.well-known/oauth-protected-resource/mcp" })
    void answersADisallowedIpWithAnEmpty403(String path) throws Exception {
        HttpResponse<String> response = get("127.0.0.2", path);

        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({ "X-Forwarded-For, 127.0.0.1", "Forwarded, for=127.0.0.1" })
    void ignoresForwardingHeadersFromADisallowedPeer(String header, String value) throws Exception {
        HttpResponse<String> response = get("127.0.0.2", "/mcp", header, value);

        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({ "X-Forwarded-For, 203.0.113.9", "Forwarded, for=203.0.113.9" })
    void judgesAnAllowedPeerByItsSocketAddress(String header, String value) throws Exception {
        // 401: past the filter, and the security chain asks for a token
        assertThat(get("127.0.0.1", "/other", header, value).statusCode()).isEqualTo(401);
    }

    private HttpResponse<String> get(String from, String path, String... headers)
            throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path));
        if (headers.length > 0) {
            request.headers(headers);
        }
        try (var http = HttpClient.newBuilder().localAddress(InetAddress.getByName(from)).build()) {
            return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        }
    }
}
