package it.serasoft.garminmcp.security;

import java.time.Duration;
import java.util.List;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.JwtTypeValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.AndRequestMatcher;
import org.springframework.security.web.util.matcher.NegatedRequestMatcher;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;

/** OAuth2 resource server (docs/SPEC.md, section 5). The IP filter runs before these chains. */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(ResourceServerProperties.class)
class SecurityConfig {

    private static final String ENDPOINT = "/mcp";

    private static final String SCOPE = "garmin:read";

    /** RFC 9728: the well-known segment goes between the host and the path of the resource. */
    private static final String METADATA_PREFIX = "/.well-known/oauth-protected-resource";

    /**
     * The metadata filter of Spring Security answers every path below the prefix: all but the one of
     * this resource are denied here.
     */
    @Bean
    @Order(1)
    SecurityFilterChain otherMetadataPathsChain(HttpSecurity http, ResourceServerProperties properties) {
        String metadataPath = METADATA_PREFIX + properties.resource().getRawPath();
        return http
                .securityMatcher(new AndRequestMatcher(
                        // Same path matching as the metadata filter, so an encoded path cannot slip past
                        PathPatternRequestMatcher.pathPattern(METADATA_PREFIX + "/**"),
                        new NegatedRequestMatcher(PathPatternRequestMatcher.pathPattern(metadataPath))))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(csrf -> csrf.disable())
                .logout(logout -> logout.disable())
                .requestCache(cache -> cache.disable())
                .authorizeHttpRequests(authorize -> authorize.anyRequest().denyAll())
                // Only the status: sendError would add an error page
                .exceptionHandling(errors -> errors.authenticationEntryPoint(
                        (request, response, ex) -> response.setStatus(HttpServletResponse.SC_FORBIDDEN)))
                .build();
    }

    @Bean
    @Order(2)
    SecurityFilterChain mainChain(HttpSecurity http, ResourceServerProperties properties) {
        String metadataUrl = UriComponentsBuilder.fromUri(properties.resource())
                .replacePath(METADATA_PREFIX + properties.resource().getRawPath())
                .toUriString();
        String challenge = "resource_metadata=\"" + metadataUrl + "\", scope=\"" + SCOPE + "\"";
        // No error description: the default one tells which check failed
        AuthenticationEntryPoint entryPoint = (request, response, ex) -> {
            String error = ex instanceof OAuth2AuthenticationException oauth2
                    ? "error=\"" + oauth2.getError().getErrorCode() + "\", " : "";
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer " + error + challenge);
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        };
        AccessDeniedHandler accessDenied = (request, response, ex) -> {
            // Elsewhere no scope would help
            if (request.getRequestURI().equals(ENDPOINT)) {
                response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"insufficient_scope\", " + challenge);
            }
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        };
        return http
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(csrf -> csrf.disable())
                .cors(cors -> cors.disable())
                .logout(logout -> logout.disable())
                .requestCache(cache -> cache.disable())
                .authorizeHttpRequests(authorize -> authorize
                        // Keeps the status of an error: without this a rejected //mcp becomes a 401
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(ENDPOINT).hasAuthority("SCOPE_" + SCOPE)
                        .anyRequest().denyAll())
                .oauth2ResourceServer(server -> server
                        .jwt(jwt -> {
                        })
                        .protectedResourceMetadata(metadata -> metadata
                                .protectedResourceMetadataCustomizer(builder -> builder
                                        .resource(properties.resource().toString())
                                        .authorizationServer(properties.issuer().toString())
                                        .scope(SCOPE)
                                        // Added by default, and not true of this server
                                        .claims(claims -> claims.remove("tls_client_certificate_bound_access_tokens"))))
                        .authenticationEntryPoint(entryPoint)
                        .accessDeniedHandler(accessDenied))
                .exceptionHandling(errors -> errors
                        .authenticationEntryPoint(entryPoint)
                        .accessDeniedHandler(accessDenied))
                .build();
    }

    // NimbusJwtDecoder accepts its HTTP timeouts only through RestOperations, whose implementation
    // RestTemplate is deprecated
    @SuppressWarnings("removal")
    @Bean
    JwtDecoder jwtDecoder(ResourceServerProperties properties) {
        var requests = new SimpleClientHttpRequestFactory();
        requests.setConnectTimeout(Duration.ofSeconds(2));
        requests.setReadTimeout(Duration.ofSeconds(5));
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(properties.jwkSetUri().toString())
                .jwsAlgorithm(SignatureAlgorithm.RS256)
                .restOperations(new RestTemplate(requests))
                // The built-in check refuses "at+jwt"; JwtTypeValidator below replaces it
                .validateType(false)
                .build();

        var type = new JwtTypeValidator("at+jwt");
        type.setAllowEmpty(false);
        var timestamps = new JwtTimestampValidator(Duration.ofSeconds(60));
        timestamps.setAllowEmptyExpiryClaim(false);
        String issuer = properties.issuer().toString();
        String audience = properties.resource().toString();
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<Jwt>(
                type,
                timestamps,
                new JwtIssuerValidator(issuer),
                new JwtClaimValidator<List<String>>("aud", aud -> aud != null && aud.contains(audience)),
                new JwtClaimValidator<String>("sub",
                        sub -> sub != null && properties.allowedSubjects().contains(sub))));
        return decoder;
    }
}
