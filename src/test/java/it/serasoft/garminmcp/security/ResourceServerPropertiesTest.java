package it.serasoft.garminmcp.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.logging.LogLevel;
import org.springframework.boot.logging.LoggingSystem;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

/** An incomplete or unsafe security configuration stops the startup. */
class ResourceServerPropertiesTest {

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(ResourceServerProperties.class)
    static class Binding {
    }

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

    @ParameterizedTest
    @CsvSource(nullValues = "unset", value = {
            "allowed-subjects, unset",
            "allowed-subjects, ''",
            "allowed-subjects, ' '",
            "allowed-subjects, 'test-owner, '",
            "resource,         unset",
            "resource,         http://mcp.example.com/mcp",
            "resource,         http://localhost.example.com/mcp",
            "resource,         mcp.example.com/mcp",
            "issuer,           unset",
            "issuer,           http://auth.example.com/realms/garmin-mcp",
            "jwk-set-uri,      unset",
            "jwk-set-uri,      http://auth.example.com/certs",
            "jwk-set-uri,      http://203.0.113.10/certs",
            "jwk-set-uri,      http://[2001:db8::1]/certs",
            "jwk-set-uri,      http://3405803786/certs" })
    void refusesToStart(String property, String value) {
        runner(property, value).run(context -> assertThat(context).hasFailed()
                .getFailure().hasStackTraceContaining("app.security." + property));
    }

    @ParameterizedTest
    @CsvSource({
            "resource, https://mcp.example.com/mcp",
            "resource, http://localhost:18090/mcp",
            "resource, http://127.0.0.1:18090/mcp",
            "issuer,   'http://[::1]:8080/realms/garmin-mcp'",
            "jwk-set-uri, http://keycloak:8080/realms/garmin-mcp/protocol/openid-connect/certs",
            "jwk-set-uri, https://auth.example.com/certs",
            "jwk-set-uri, http://127.0.0.1:1/jwks" })
    void acceptsHttpsAndHttpOnTrustedHosts(String property, String value) {
        runner(property, value).run(context -> assertThat(context).hasNotFailed());
    }

    private void rootLevel(LogLevel level) {
        LoggingSystem.get(getClass().getClassLoader()).setLogLevel(LoggingSystem.ROOT_LOGGER_NAME, level);
    }

    /** A complete configuration with one property changed or removed. */
    private ApplicationContextRunner runner(String property, String value) {
        Map<String, String> properties = new LinkedHashMap<>();
        properties.put("resource", "https://mcp.example.com/mcp");
        properties.put("issuer", "https://auth.example.com/realms/garmin-mcp");
        properties.put("jwk-set-uri", "http://127.0.0.1:1/jwks");
        properties.put("allowed-subjects", "test-owner");
        if (value == null) {
            properties.remove(property);
        }
        else {
            properties.put(property, value);
        }
        return new ApplicationContextRunner()
                .withUserConfiguration(Binding.class)
                .withPropertyValues(properties.entrySet().stream()
                        .map(entry -> "app.security." + entry.getKey() + "=" + entry.getValue())
                        .toArray(String[]::new));
    }
}
