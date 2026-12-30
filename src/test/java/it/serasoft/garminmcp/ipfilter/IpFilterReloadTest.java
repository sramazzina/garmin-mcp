package it.serasoft.garminmcp.ipfilter;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** The running application picks up a changed allowlist file by itself. */
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT)
class IpFilterReloadTest {

    private static final String BEFORE = "rules:\n  - cidr: 127.0.0.1/32\n    label: first\n";

    private static final String ADDED = "  - cidr: 127.0.0.3/32\n    label: added\n";

    @TempDir
    static Path dir;

    @LocalServerPort
    private int port;

    @DynamicPropertySource
    static void allowlist(DynamicPropertyRegistry registry) throws IOException {
        Path file = Files.writeString(dir.resolve("ip-allowlist.yml"), BEFORE);
        registry.add("app.ip-filter.allowlist-file", file::toString);
    }

    @Test
    void appliesAChangedFileWithoutARestart() throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/other")).build();
        try (var http = HttpClient.newBuilder().localAddress(InetAddress.getByName("127.0.0.3")).build()) {
            assertThat(http.send(request, HttpResponse.BodyHandlers.discarding()).statusCode()).isEqualTo(403);

            Files.writeString(dir.resolve("ip-allowlist.yml"), BEFORE + ADDED);

            Instant deadline = Instant.now().plus(Duration.ofSeconds(15));
            int status;
            do {
                Thread.sleep(200);
                status = http.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
            } while (status == 403 && Instant.now().isBefore(deadline));
            assertThat(status).isEqualTo(404);
        }
    }
}
