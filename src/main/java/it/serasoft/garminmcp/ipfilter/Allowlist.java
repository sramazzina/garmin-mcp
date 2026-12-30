package it.serasoft.garminmcp.ipfilter;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.dataformat.yaml.YAMLMapper;

record Allowlist(List<Rule> rules) {

    private static final Logger log = LoggerFactory.getLogger(Allowlist.class);

    private static final YAMLMapper YAML = YAMLMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES,
                    DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    record Rule(CidrBlock cidr, String label, LocalDate expires) {
    }

    private record Document(List<Entry> rules) {
    }

    private record Entry(String cidr, String label, String expires) {
    }

    /** All or nothing: one invalid rule rejects the whole file. */
    static Allowlist parse(byte[] yaml) {
        Document document;
        try {
            document = YAML.readValue(yaml, Document.class);
        } catch (JacksonException e) {
            throw new IllegalArgumentException("Invalid allowlist: " + e.getMessage(), e);
        }
        if (document == null || document.rules() == null) {
            throw new IllegalArgumentException("Invalid allowlist: no rules list");
        }
        List<Rule> rules = new ArrayList<>();
        for (Entry entry : document.rules()) {
            rules.add(rule(entry));
        }
        rules.forEach(Allowlist::warnIfWide);
        return new Allowlist(List.copyOf(rules));
    }

    /** A rule with an expiry date is valid through that whole day. */
    boolean permits(InetAddress address, LocalDate today) {
        return rules.stream().anyMatch(rule -> rule.cidr().contains(address)
                && (rule.expires() == null || !today.isAfter(rule.expires())));
    }

    private static Rule rule(Entry entry) {
        if (entry == null) {
            throw new IllegalArgumentException("Invalid allowlist: empty rule");
        }
        if (entry.label() == null || entry.label().isBlank()) {
            throw new IllegalArgumentException("Invalid allowlist: rule without a label");
        }
        if (entry.cidr() == null) {
            throw new IllegalArgumentException("Invalid allowlist: rule " + entry.label() + ": missing cidr");
        }
        try {
            LocalDate expires = entry.expires() == null ? null : LocalDate.parse(entry.expires());
            return new Rule(CidrBlock.parse(entry.cidr()), entry.label(), expires);
        } catch (DateTimeParseException | IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid allowlist: rule " + entry.label() + ": " + e.getMessage(), e);
        }
    }

    private static void warnIfWide(Rule rule) {
        int widest = rule.cidr().network() instanceof Inet4Address ? 16 : 32;
        if (rule.cidr().prefix() < widest) {
            log.warn("Allowlist rule {} has a wide prefix: /{}", rule.label(), rule.cidr().prefix());
        }
    }
}
