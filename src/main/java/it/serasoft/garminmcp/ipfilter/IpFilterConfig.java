package it.serasoft.garminmcp.ipfilter;

import java.time.Clock;
import java.util.EnumSet;

import jakarta.servlet.DispatcherType;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.scheduling.annotation.EnableScheduling;

@Configuration(proxyBeanMethods = false)
@EnableScheduling
@EnableConfigurationProperties(IpFilterProperties.class)
class IpFilterConfig {

    @Bean
    AllowlistStore allowlistStore(IpFilterProperties properties) {
        return new AllowlistStore(properties.allowlistFile(), Clock.systemUTC());
    }

    /** First of all filters: a disallowed address must not reach the security chain. */
    @Bean
    FilterRegistrationBean<IpFilter> ipFilter(IpFilterProperties properties, AllowlistStore allowlist) {
        var filter = new IpFilter(new ClientIpResolver(properties.trustedProxies()), allowlist);
        var registration = new FilterRegistrationBean<>(filter);
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        registration.setDispatcherTypes(EnumSet.allOf(DispatcherType.class));
        return registration;
    }
}
