package it.serasoft.garminmcp.ipfilter;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Pattern;

/** Parses literal IP addresses only: no input can trigger a DNS lookup. */
class IpLiterals {

    private static final String OCTET = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";

    private static final Pattern IPV4 = Pattern.compile(OCTET + "\\." + OCTET + "\\." + OCTET + "\\." + OCTET);

    private static final Pattern IPV6 = Pattern.compile("[0-9a-fA-F:.]*:[0-9a-fA-F:.]*");

    /** An IPv4-mapped IPv6 literal is returned as an IPv4 address. */
    static InetAddress parse(String literal) {
        if (literal != null) {
            try {
                var ipv4 = IPV4.matcher(literal);
                if (ipv4.matches()) {
                    byte[] bytes = new byte[4];
                    for (int i = 0; i < bytes.length; i++) {
                        bytes[i] = (byte) Integer.parseInt(ipv4.group(i + 1));
                    }
                    return InetAddress.getByAddress(bytes);
                }
                if (IPV6.matcher(literal).matches()) {
                    // The brackets make getByName accept a literal or fail, without resolving a name
                    return InetAddress.getByName("[" + literal + "]");
                }
            } catch (UnknownHostException e) {
                throw new IllegalArgumentException("Not an IP literal: " + literal, e);
            }
        }
        throw new IllegalArgumentException("Not an IP literal: " + literal);
    }
}
