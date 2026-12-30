package it.serasoft.garminmcp.ipfilter;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.regex.Pattern;

record CidrBlock(InetAddress network, int prefix) {

    private static final Pattern CIDR = Pattern.compile("([^/]+)/([0-9]{1,3})");

    /** Accepts {@code address/prefix} with no host bits set; a prefix of zero is never accepted. */
    static CidrBlock parse(String cidr) {
        var parts = CIDR.matcher(cidr == null ? "" : cidr);
        if (!parts.matches()) {
            throw new IllegalArgumentException("Not a CIDR block: " + cidr);
        }
        InetAddress network = IpLiterals.parse(parts.group(1));
        int prefix = Integer.parseInt(parts.group(2));
        // An IPv4-mapped block is the IPv4 block behind its 96 fixed bits
        if (network instanceof Inet4Address && parts.group(1).contains(":")) {
            prefix -= 96;
        }
        byte[] bytes = network.getAddress();
        if (prefix < 1 || prefix > bytes.length * 8) {
            throw new IllegalArgumentException("Prefix out of range: " + cidr);
        }
        if (!Arrays.equals(bytes, mask(bytes, prefix))) {
            throw new IllegalArgumentException("Host bits set: " + cidr);
        }
        return new CidrBlock(network, prefix);
    }

    boolean contains(InetAddress address) {
        byte[] bytes = address.getAddress();
        byte[] expected = network.getAddress();
        return bytes.length == expected.length && Arrays.equals(mask(bytes, prefix), expected);
    }

    private static byte[] mask(byte[] address, int prefix) {
        byte[] masked = new byte[address.length];
        for (int i = 0; i < address.length; i++) {
            int bits = Math.clamp(prefix - i * 8, 0, 8);
            masked[i] = (byte) (address[i] & (0xff << (8 - bits)));
        }
        return masked;
    }
}
