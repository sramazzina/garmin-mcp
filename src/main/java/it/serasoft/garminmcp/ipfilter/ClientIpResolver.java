package it.serasoft.garminmcp.ipfilter;

import java.net.InetAddress;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import jakarta.servlet.http.HttpServletRequest;

/** The client address: {@code X-Forwarded-For} counts only when a trusted proxy is the socket peer. */
class ClientIpResolver {

    private final Set<InetAddress> trustedProxies;

    ClientIpResolver(List<String> trustedProxies) {
        this.trustedProxies = trustedProxies.stream().map(IpLiterals::parse).collect(Collectors.toUnmodifiableSet());
    }

    /** Empty when the address cannot be established: the caller must deny. */
    Optional<InetAddress> resolve(HttpServletRequest request) {
        try {
            InetAddress peer = IpLiterals.parse(request.getRemoteAddr());
            if (!trustedProxies.contains(peer)) {
                return Optional.of(peer);
            }
            // The proxy overwrites the header, so anything but one literal is not from it
            List<String> forwardedFor = Collections.list(request.getHeaders("X-Forwarded-For"));
            return forwardedFor.size() == 1 ? Optional.of(IpLiterals.parse(forwardedFor.getFirst())) : Optional.empty();
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }
}
