package it.serasoft.garminmcp;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

import org.apache.tomcat.util.http.parser.Cookie;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.slf4j.LoggerFactory;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalManagementPort;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.annotation.DirtiesContext.ClassMode;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * INV-6: Tomcat parses a request before any filter and, when it cannot, logs the offending text.
 * A token in that text must not reach the log. Raw sockets, since HTTP clients refuse to send such
 * requests. Each test needs a new server: Tomcat logs only the first failure of a processor at
 * INFO and the later ones at DEBUG, so on a used server a test could not fail.
 */
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT)
@DirtiesContext(classMode = ClassMode.BEFORE_EACH_TEST_METHOD)
@ExtendWith(OutputCaptureExtension.class)
class TokenLoggingTest {

    private static final TestIdentityProvider IDP = new TestIdentityProvider();

    @LocalServerPort
    private int port;

    @LocalManagementPort
    private int managementPort;

    @DynamicPropertySource
    static void identityProvider(DynamicPropertyRegistry registry) {
        IDP.register(registry);
    }

    @AfterAll
    static void stop() {
        IDP.close();
    }

    @Test
    void aMalformedAuthorizationHeaderIsNotLogged(CapturedOutput output) throws IOException {
        String token = IDP.validToken();

        assertRejectedWithoutLogging(output, token, port, "127.0.0.1",
                "GET /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer " + token + "\u0001\r\n\r\n");
    }

    @Test
    void aMalformedRequestTargetFromADisallowedIpIsNotLogged(CapturedOutput output) throws IOException {
        String token = IDP.validToken();

        assertRejectedWithoutLogging(output, token, port, "127.0.0.2",
                "GET /mcp?access_token=" + token + "|{ HTTP/1.1\r\nHost: localhost\r\n\r\n");
    }

    @Test
    void anInvalidHostHeaderIsNotLogged(CapturedOutput output) throws IOException {
        String token = IDP.validToken();

        assertRejectedWithoutLogging(output, token, port, "127.0.0.1",
                "GET /mcp HTTP/1.1\r\nHost: {" + token + "\r\n\r\n");
    }

    @Test
    void theManagementPortDoesNotLogItEither(CapturedOutput output) throws IOException {
        String token = IDP.validToken();

        assertRejectedWithoutLogging(output, token, managementPort, "127.0.0.1",
                "GET /actuator/health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer " + token
                        + "\u0001\r\n\r\n");
    }

    /**
     * The cookie parser logs a rejected header value at INFO. Nothing parses cookies today, so no
     * request shows it: check the level itself.
     */
    @Test
    void theCookieParserDoesNotLogAtInfo() {
        assertThat(LoggerFactory.getLogger(Cookie.class).isInfoEnabled()).isFalse();
    }

    private void assertRejectedWithoutLogging(CapturedOutput output, String token, int to, String from,
            String request) throws IOException {
        try (var socket = new Socket("127.0.0.1", to, InetAddress.getByName(from), 0)) {
            socket.setSoTimeout(10_000);
            socket.getOutputStream().write(request.getBytes(StandardCharsets.ISO_8859_1));
            // Read to the end: Tomcat closes the connection after it has logged the failure
            String response = new String(socket.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
            assertThat(response).startsWith("HTTP/1.1 400");
        }
        assertThat(output.getAll()).doesNotContain(token);
    }
}
