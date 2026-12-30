package it.serasoft.garminmcp;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Stream;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.PlainHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * INV-1, INV-2, INV-3: the IP allowlist and the access token are in AND. Only an allowed address
 * with a fully valid token reaches a tool. The test allowlist holds only 127.0.0.1/32.
 */
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT)
class AccessMatrixTest {

    private static final String ALLOWED_IP = "127.0.0.1";

    private static final String DISALLOWED_IP = "127.0.0.2";

    private static final TestIdentityProvider IDP = new TestIdentityProvider();

    @LocalServerPort
    private int port;

    @DynamicPropertySource
    static void identityProvider(DynamicPropertyRegistry registry) {
        IDP.register(registry);
    }

    @AfterAll
    static void stop() {
        IDP.close();
    }

    static Stream<Arguments> matrix() {
        return Stream.of(
                row("valid", 200, TestIdentityProvider::validToken),
                row("absent", 401, idp -> null),
                row("expired 90 s ago", 401, claims(c -> c.expirationTime(fromNow(-90)))),
                row("no exp", 401, claims(c -> c.expirationTime(null))),
                row("nbf 5 minutes ahead", 401, claims(c -> c.notBeforeTime(fromNow(300)))),
                row("signed by another key", 401, AccessMatrixTest::signedByAnotherKey),
                row("alg=none", 401, AccessMatrixTest::unsigned),
                row("HS256 keyed with the public key", 401, AccessMatrixTest::hmacWithThePublicKey),
                row("PS256", 401, idp -> TestIdentityProvider.sign(idp.header(JWSAlgorithm.PS256).build(),
                        idp.signer(), idp.claims(c -> {
                        }))),
                row("aud with a trailing slash", 401, claims(c -> c.audience("https://mcp.example.com/mcp/"))),
                row("aud absent", 401, claims(c -> c.claim("aud", null))),
                row("wrong iss", 401, claims(c -> c.issuer("https://auth.example.com/realms/other"))),
                row("no iss", 401, claims(c -> c.issuer(null))),
                row("other sub", 401, claims(c -> c.subject("someone-else"))),
                row("no sub", 401, claims(c -> c.subject(null))),
                row("typ JWT (an ID token)", 401, idp -> TestIdentityProvider.sign(
                        idp.header(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).build(), idp.signer(),
                        idp.claims(c -> {
                        }))),
                row("typ absent", 401, idp -> TestIdentityProvider.sign(
                        idp.header(JWSAlgorithm.RS256).type(null).build(), idp.signer(),
                        idp.claims(c -> {
                        }))),
                row("scope missing", 403, claims(c -> c.claim("scope", null))),
                row("scope garmin:readx", 403, claims(c -> c.claim("scope", "garmin:readx"))))
                .flatMap(row -> row);
    }

    @ParameterizedTest(name = "{0} from {1}: {2}")
    @MethodSource("matrix")
    void onlyAnAllowedAddressWithAValidTokenReachesTheTool(String name, String ip, int status,
            Function<TestIdentityProvider, String> token) throws Exception {
        HttpRequest.Builder request = toolsCall(port);
        String bearer = token.apply(IDP);
        if (bearer != null) {
            request.header("Authorization", "Bearer " + bearer);
        }

        HttpResponse<String> response;
        try (var http = HttpClient.newBuilder().localAddress(InetAddress.getByName(ip)).build()) {
            response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        }

        assertThat(response.statusCode()).isEqualTo(status);
        assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
        if (status == 200) {
            assertThat(response.body()).contains("garmin-mcp phase 0 connectivity check: OK");
        }
        else {
            assertThat(response.body()).doesNotContain("connectivity check");
        }
        if (ip.equals(DISALLOWED_IP)) {
            assertThat(response.headers().firstValue("WWW-Authenticate")).isEmpty();
        }
    }

    /** A complete MCP tools/call, so that a request that gets through runs the tool. */
    static HttpRequest.Builder toolsCall(int port) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/mcp"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2026-07-28")
                .header("Mcp-Method", "tools/call")
                .header("Mcp-Name", "phase0_connectivity_check")
                .POST(HttpRequest.BodyPublishers.ofString("""
                        {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"phase0_connectivity_check",\
                        "arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",\
                        "io.modelcontextprotocol/clientInfo":{"name":"test-client","version":"1.0.0"},\
                        "io.modelcontextprotocol/clientCapabilities":{}}}}"""));
    }

    private static Stream<Arguments> row(String name, int fromAllowedIp,
            Function<TestIdentityProvider, String> token) {
        return Stream.of(Arguments.of(name, ALLOWED_IP, fromAllowedIp, token),
                Arguments.of(name, DISALLOWED_IP, 403, token));
    }

    private static Function<TestIdentityProvider, String> claims(Consumer<JWTClaimsSet.Builder> change) {
        return idp -> idp.token(change);
    }

    private static Date fromNow(long seconds) {
        return Date.from(Instant.now().plusSeconds(seconds));
    }

    private static String signedByAnotherKey(TestIdentityProvider idp) {
        return TestIdentityProvider.sign(idp.header(JWSAlgorithm.RS256).build(),
                TestIdentityProvider.signer(TestIdentityProvider.newKey()), idp.claims(c -> {
                }));
    }

    private static String unsigned(TestIdentityProvider idp) {
        var header = new PlainHeader.Builder().type(TestIdentityProvider.ACCESS_TOKEN).build();
        return new PlainJWT(header, idp.claims(c -> {
        })).serialize();
    }

    /** The classic confusion attack: the public key used as a shared secret. */
    private static String hmacWithThePublicKey(TestIdentityProvider idp) {
        RSAPublicKey publicKey = idp.publicKey();
        try {
            return TestIdentityProvider.sign(idp.header(JWSAlgorithm.HS256).build(),
                    new MACSigner(publicKey.getEncoded()), idp.claims(c -> {
                    }));
        }
        catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }
}
