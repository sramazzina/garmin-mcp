package it.serasoft.garminmcp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.logging.LogLevel;
import org.springframework.boot.logging.LoggingSystem;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.support.PropertiesLoaderUtils;

/** INV-8: without a complete and valid external configuration the process does not start. */
class ExternalConfigurationTest {

    /** A placeholder of the configuration directory, with its default if it has one. */
    private static final Pattern CONFIG_DIR = Pattern.compile("\\$\\{GARMIN_MCP_CONFIG_DIR[^}]*}");

    @TempDir
    Path dir;

    /** The startup failures are expected: keep their reports out of the build output. */
    @BeforeEach
    void silenceLogging() {
        rootLevel(LogLevel.OFF);
    }

    /** The level is JVM-wide: put it back for the other tests. */
    @AfterEach
    void restoreLogging() {
        rootLevel(LogLevel.INFO);
    }

    @Test
    void doesNotStartWithAnEmptyConfigurationDirectory() {
        assertThatThrownBy(this::start).hasMessageContaining(dir.resolve("application.properties").toString());
    }

    @Test
    void doesNotStartWithAnInvalidAllowlist() throws IOException {
        // Complete security settings, so that only the allowlist is wrong
        Files.writeString(dir.resolve("application.properties"), """
                app.security.resource=https://mcp.example.com/mcp
                app.security.issuer=https://auth.example.com/realms/garmin-mcp
                app.security.jwk-set-uri=http://127.0.0.1:1/jwks
                app.security.allowed-subjects=test-owner
                """);
        Files.writeString(dir.resolve("ip-allowlist.yml"), "rules:\n  - cidr: 0.0.0.0/0\n    label: everyone\n");

        assertThatThrownBy(this::start).hasStackTraceContaining("Invalid allowlist: rule everyone");
    }

    /** Read from the shipped file: a default would let the application start from another directory. */
    @Test
    void theShippedConfigurationNamesNoDirectoryAndNoSecuritySetting() throws IOException {
        Properties shipped = PropertiesLoaderUtils.loadProperties(new ClassPathResource("application.properties"));

        List<String> placeholders = shipped.stringPropertyNames().stream()
                .flatMap(key -> CONFIG_DIR.matcher(shipped.getProperty(key)).results())
                .map(MatchResult::group)
                .toList();
        assertThat(placeholders).isNotEmpty().containsOnly("${GARMIN_MCP_CONFIG_DIR}");
        assertThat(shipped.stringPropertyNames()).noneMatch(key -> key.startsWith("app.security"));
    }

    private void start() {
        // The argument is needed too: once the configuration is read, Boot sets the levels anew
        SpringApplication.run(GarminMcpApplication.class, "--GARMIN_MCP_CONFIG_DIR=" + dir, "--server.port=0",
                "--spring.main.banner-mode=off", "--logging.level.root=off").close();
    }

    private void rootLevel(LogLevel level) {
        LoggingSystem.get(getClass().getClassLoader()).setLogLevel(LoggingSystem.ROOT_LOGGER_NAME, level);
    }
}
