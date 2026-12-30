package it.serasoft.garminmcp.ipfilter;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class CidrBlockTest {

    @ParameterizedTest
    @CsvSource({
            "203.0.113.10/32, 203.0.113.10, true",
            "203.0.113.10/32, 203.0.113.11, false",
            "10.8.0.0/23, 10.8.1.255, true",
            "10.8.0.0/23, 10.8.2.0, false",
            "2001:db8::/33, 2001:db8:7fff::1, true",
            "2001:db8::/33, 2001:db8:8000::1, false",
            "203.0.113.10/32, ::ffff:203.0.113.10, true",
    })
    void containsOnlyAddressesInsideThePrefix(String cidr, String address, boolean expected) {
        assertThat(CidrBlock.parse(cidr).contains(IpLiterals.parse(address))).isEqualTo(expected);
    }

    @Test
    void ipv4MappedBlockEqualsTheIpv4Block() {
        assertThat(CidrBlock.parse("::ffff:203.0.113.0/120")).isEqualTo(CidrBlock.parse("203.0.113.0/24"));
    }

    @Test
    void addressFamiliesNeverMatchEachOther() {
        // Same leading bytes (0a000000), so only the family check can keep them apart
        assertThat(CidrBlock.parse("10.0.0.0/8").contains(IpLiterals.parse("a00::1"))).isFalse();
        assertThat(CidrBlock.parse("a00::/8").contains(IpLiterals.parse("10.0.0.1"))).isFalse();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {
            "0.0.0.0/0", "::/0", "::ffff:0.0.0.0/96",
            "localhost/32", "999.999.999.999/32", "1.2/16", "010.0.0.1/32", "1:2:3/64",
            "10.0.0.0", "10.0.0.0/-1", "10.0.0.0/33", "10.0.0.0/+8",
            "203.0.113.10/24", "fe80::1%eth0/128",
    })
    void rejectsAnythingButAStrictBlock(String cidr) {
        assertThatIllegalArgumentException().isThrownBy(() -> CidrBlock.parse(cidr));
    }
}
