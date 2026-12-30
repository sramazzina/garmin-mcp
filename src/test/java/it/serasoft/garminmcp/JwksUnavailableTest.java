package it.serasoft.garminmcp;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpClient;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.logging.LogLevel;
import org.springframework.boot.logging.LoggingSystem;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** The signing keys cannot be fetched: no access, and no detail for the client. */
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT)
class JwksUnavailableTest {

    /** Tomcat reports the expected failure here: keep it out of the build output. */
    private static final String SERVLET_LOGGER = "org.apache.catalina.core.ContainerBase";

    private static final TestIdentityProvider IDP = new TestIdentityProvider();

    @LocalServerPort
    private int port;

    /** Stopped before the server has ever fetched the keys. */
    @DynamicPropertySource
    static void identityProvider(DynamicPropertyRegistry registry) {
        IDP.register(registry);
        IDP.close();
    }

    @BeforeEach
    void silenceServletLogger() {
        level(LogLevel.OFF);
    }

    @AfterEach
    void restoreServletLogger() {
        level(null);
    }

    @Test
    void answers500WithoutInternalDetails() throws Exception {
        HttpResponse<String> response;
        try (var http = HttpClient.newHttpClient()) {
            response = http.send(AccessMatrixTest.toolsCall(port)
                    .header("Authorization", "Bearer " + IDP.validToken())
                    .build(), HttpResponse.BodyHandlers.ofString());
        }

        assertThat(response.statusCode()).isEqualTo(500);
        assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
        assertThat(response.body()).doesNotContainIgnoringCase("exception", "jwk", "http://", "refused", "message",
                "connectivity check");
    }

    private void level(LogLevel level) {
        LoggingSystem.get(getClass().getClassLoader()).setLogLevel(SERVLET_LOGGER, level);
    }
}
