package it.serasoft.garminmcp.ipfilter;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetAddress;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;

class ClientIpResolverTest {

    private static final String PROXY = "172.18.0.2";

    private final ClientIpResolver resolver = new ClientIpResolver(List.of(PROXY));

    @Test
    void ignoresTheHeaderFromAnUntrustedPeer() {
        assertThat(resolver.resolve(request("198.51.100.7", "203.0.113.10"))).contains(ip("198.51.100.7"));
    }

    @Test
    void takesTheSingleLiteralFromTheTrustedProxy() {
        assertThat(resolver.resolve(request(PROXY, "203.0.113.10"))).contains(ip("203.0.113.10"));
        assertThat(resolver.resolve(request(PROXY, "::ffff:203.0.113.10"))).contains(ip("203.0.113.10"));
    }

    @Test
    void recognizesTheProxyInIpv4MappedForm() {
        assertThat(resolver.resolve(request("::ffff:" + PROXY, "203.0.113.10"))).contains(ip("203.0.113.10"));
    }

    @Test
    void givesNothingWhenTheProxySendsNoHeader() {
        assertThat(resolver.resolve(request(PROXY))).isEqualTo(Optional.empty());
    }

    @Test
    void givesNothingWhenTheProxySendsTwoHeaders() {
        assertThat(resolver.resolve(request(PROXY, "203.0.113.10", "203.0.113.10"))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = { "203.0.113.10, 198.51.100.7", "client.example.com", "" })
    void givesNothingWhenTheHeaderIsNotOneLiteral(String header) {
        assertThat(resolver.resolve(request(PROXY, header))).isEmpty();
    }

    @Test
    void refusesATrustedProxyThatIsNotAnIpLiteral() {
        assertThatThrownBy(() -> new ClientIpResolver(List.of("proxy.example.com")))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("proxy.example.com");
    }

    private static MockHttpServletRequest request(String peer, String... forwardedFor) {
        var request = new MockHttpServletRequest();
        request.setRemoteAddr(peer);
        for (String value : forwardedFor) {
            request.addHeader("X-Forwarded-For", value);
        }
        return request;
    }

    private static InetAddress ip(String literal) {
        return IpLiterals.parse(literal);
    }
}
