package it.serasoft.garminmcp.ipfilter;

import java.io.IOException;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Denies by default. Plain {@link Filter}, so that it also runs on error dispatches. */
class IpFilter implements Filter {

    private static final Logger log = LoggerFactory.getLogger(IpFilter.class);

    private final ClientIpResolver resolver;

    private final AllowlistStore allowlist;

    IpFilter(ClientIpResolver resolver, AllowlistStore allowlist) {
        this.resolver = resolver;
        this.allowlist = allowlist;
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        if (resolver.resolve((HttpServletRequest) request).filter(allowlist::permits).isEmpty()) {
            log.debug("Request denied by the IP filter, peer {}", request.getRemoteAddr());
            // No sendError: the answer carries no body and no error page
            ((HttpServletResponse) response).setStatus(HttpServletResponse.SC_FORBIDDEN);
            return;
        }
        chain.doFilter(request, response);
    }
}
