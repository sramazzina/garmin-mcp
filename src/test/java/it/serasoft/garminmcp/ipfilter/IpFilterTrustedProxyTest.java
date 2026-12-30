package it.serasoft.garminmcp.ipfilter;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * Behind a trusted proxy the forwarded address is judged, not the socket one. Here the test client
 * is the proxy, and the allowlist holds only 127.0.0.1/32.
 */
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT, properties = "app.ip-filter.trusted-proxies=127.0.0.1")
class IpFilterTrustedProxyTest {

    @LocalServerPort
    private int port;

    @Test
    void judgesTheForwardedAddressNotTheProxy() throws Exception {
        assertThat(status("X-Forwarded-For", "203.0.113.9")).isEqualTo(403);
        // Only "not blocked": what answers behind the filter is not this test's concern
        assertThat(status("X-Forwarded-For", "127.0.0.1")).isNotEqualTo(403);
    }

    @Test
    void deniesAProxyRequestWithoutTheHeader() throws Exception {
        assertThat(status()).isEqualTo(403);
    }

    /** An undeclared path: later security rules answer 401 or 404 there for anonymous requests. */
    private int status(String... headers) throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/other"));
        if (headers.length > 0) {
            request.headers(headers);
        }
        try (var http = HttpClient.newHttpClient()) {
            return http.send(request.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
        }
    }
}
