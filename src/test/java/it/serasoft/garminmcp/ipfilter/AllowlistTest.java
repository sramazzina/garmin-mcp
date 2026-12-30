package it.serasoft.garminmcp.ipfilter;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.time.LocalDate;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

@ExtendWith(OutputCaptureExtension.class)
class AllowlistTest {

    private static final LocalDate TODAY = LocalDate.of(2026, 12, 30);

    @Test
    void parsesTheSpecExample() {
        var allowlist = parse("""
                rules:
                  - cidr: 203.0.113.10/32
                    label: casa
                    expires: null          # data ISO facoltativa, per accessi temporanei
                  - cidr: 10.8.0.0/24
                    label: vpn
                    expires: null
                """);

        assertThat(allowlist.rules()).extracting(Allowlist.Rule::label).containsExactly("casa", "vpn");
        assertThat(allowlist.permits(IpLiterals.parse("10.8.0.7"), TODAY)).isTrue();
        assertThat(allowlist.permits(IpLiterals.parse("198.51.100.1"), TODAY)).isFalse();
    }

    @Test
    void anEmptyRuleListPermitsNothing() {
        assertThat(parse("rules: []").permits(IpLiterals.parse("127.0.0.1"), TODAY)).isFalse();
    }

    @Test
    void aTemporaryRuleIsValidThroughItsExpiryDay() {
        var allowlist = parse("""
                rules:
                  - cidr: 203.0.113.10/32
                    label: hotel
                    expires: 2027-01-31
                """);
        var address = IpLiterals.parse("203.0.113.10");

        assertThat(allowlist.permits(address, LocalDate.of(2027, 1, 31))).isTrue();
        assertThat(allowlist.permits(address, LocalDate.of(2027, 2, 1))).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "rules:",
            "rules: [null]",
            "rules: []\nextra: 1",
            "rules: [{cidr: 10.0.0.1/32, label: a, expires: null, port: 443}]",
            "rules: [{cidr: 10.0.0.1/32, cidr: 10.0.0.2/32, label: a, expires: null}]",
            "rules: []\n---\nrules: []",
            "rules: [{cidr: 10.0.0.1/32, label: ' ', expires: null}]",
            "rules: [{cidr: 10.0.0.1/32, label: a, expires: 20000}]",
            "rules: [{cidr: 10.0.0.1/32, label: a, expires: 31/01/2027}]",
            "rules: [",
    })
    void rejectsAnInvalidFile(String yaml) {
        assertThatIllegalArgumentException().isThrownBy(() -> parse(yaml));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "{}                                  | no rules list",
            "rules: [{label: a}]                 | missing cidr",
            "rules: [{cidr: 10.0.0.1/32}]        | without a label",
    })
    void namesWhatIsMissing(String yaml, String problem) {
        assertThatIllegalArgumentException().isThrownBy(() -> parse(yaml)).withMessageContaining(problem);
    }

    @Test
    void aRuleWithoutExpiresNeverExpires() {
        var allowlist = parse("rules: [{cidr: 203.0.113.10/32, label: casa}]");

        assertThat(allowlist.permits(IpLiterals.parse("203.0.113.10"), LocalDate.MAX)).isTrue();
    }

    @Test
    void oneInvalidRuleRejectsTheWholeFile() {
        assertThatIllegalArgumentException().isThrownBy(() -> parse("""
                rules:
                  - cidr: 203.0.113.10/32
                    label: casa
                    expires: null
                  - cidr: 0.0.0.0/0
                    label: everyone
                    expires: null
                """));
    }

    @Test
    void warnsAboutWidePrefixes(CapturedOutput output) {
        parse("""
                rules:
                  - {cidr: 10.0.0.0/15, label: wide-v4, expires: null}
                  - {cidr: '2001::/31', label: wide-v6, expires: null}
                  - {cidr: 10.0.0.0/16, label: limit-v4, expires: null}
                  - {cidr: '2001:db8::/32', label: limit-v6, expires: null}
                """);

        assertThat(output).containsPattern("WARN .*wide-v4").containsPattern("WARN .*wide-v6")
                .doesNotContain("limit-v4", "limit-v6");
    }

    private static Allowlist parse(String yaml) {
        return Allowlist.parse(yaml.getBytes(UTF_8));
    }
}
