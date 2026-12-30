package it.serasoft.garminmcp.ipfilter;

import java.nio.file.Path;
import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

@ConfigurationProperties("app.ip-filter")
record IpFilterProperties(Path allowlistFile, @DefaultValue List<String> trustedProxies) {
}
