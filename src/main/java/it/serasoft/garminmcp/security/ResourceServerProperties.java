package it.serasoft.garminmcp.security;

import java.net.URI;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Pattern;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.util.StringUtils;

/** Who may call this server, and whose tokens it believes. An incomplete or unsafe value stops the startup. */
@ConfigurationProperties("app.security")
record ResourceServerProperties(URI resource, URI issuer, URI jwkSetUri, @DefaultValue Set<String> allowedSubjects) {

    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]");

    private static final Pattern SINGLE_LABEL = Pattern.compile("[A-Za-z][A-Za-z0-9-]*");

    ResourceServerProperties {
        requireSecureUrl(resource, "app.security.resource", LOOPBACK_HOSTS::contains, "a loopback host");
        requireSecureUrl(issuer, "app.security.issuer", LOOPBACK_HOSTS::contains, "a loopback host");
        // The keys decide whose tokens are believed. A single-label name is a container on the internal
        // Docker network (docs/SPEC.md, section 4); IP literals, also in integer form, are not names.
        requireSecureUrl(jwkSetUri, "app.security.jwk-set-uri",
                host -> LOOPBACK_HOSTS.contains(host) || SINGLE_LABEL.matcher(host).matches(),
                "a loopback host or a single-label name");
        if (allowedSubjects.isEmpty() || !allowedSubjects.stream().allMatch(StringUtils::hasText)) {
            throw new IllegalArgumentException("app.security.allowed-subjects needs at least one non-blank subject");
        }
    }

    private static void requireSecureUrl(URI url, String property, Predicate<String> plainHttpHost,
            String plainHttpAllowance) {
        if (url == null || url.getHost() == null || !("https".equals(url.getScheme())
                || "http".equals(url.getScheme()) && plainHttpHost.test(url.getHost()))) {
            throw new IllegalArgumentException(
                    property + " must be an https URL (http only on " + plainHttpAllowance + ")");
        }
    }
}
