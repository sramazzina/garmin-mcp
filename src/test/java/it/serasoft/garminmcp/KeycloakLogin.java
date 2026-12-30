package it.serasoft.garminmcp;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * One browser session on the login pages of a real Keycloak, plus the token requests of its client.
 * Keycloak marks its cookies Secure even on plain http, so they are replayed by hand.
 */
class KeycloakLogin {

    static final String CLIENT_ID = "garmin-claude-code";

    static final String REDIRECT_URI = "http://localhost:8765/callback";

    private static final HttpClient HTTP = HttpClient.newHttpClient();

    private final String realmUrl;

    private final Map<String, String> cookies = new LinkedHashMap<>();

    private final String verifier;

    KeycloakLogin(String realmUrl) {
        this.realmUrl = realmUrl;
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        this.verifier = base64(random);
    }

    /** A valid authorization request with PKCE S256; a {@code null} value in the changes removes a parameter. */
    HttpResponse<String> authorize(Map<String, String> changes) throws Exception {
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("client_id", CLIENT_ID);
        parameters.put("redirect_uri", REDIRECT_URI);
        parameters.put("response_type", "code");
        parameters.put("scope", "garmin:read offline_access");
        parameters.put("code_challenge", base64(MessageDigest.getInstance("SHA-256")
                .digest(verifier.getBytes(StandardCharsets.US_ASCII))));
        parameters.put("code_challenge_method", "S256");
        parameters.putAll(changes);
        parameters.values().removeIf(value -> value == null);
        return browse(URI.create(realmUrl + "/protocol/openid-connect/auth?" + form(parameters)), null);
    }

    HttpResponse<String> authorize() throws Exception {
        return authorize(Map.of());
    }

    /** Posts the form of a login page. */
    HttpResponse<String> submit(HttpResponse<String> page, Map<String, String> fields) throws Exception {
        return browse(action(page), fields);
    }

    HttpResponse<String> get(URI uri) throws Exception {
        return browse(uri, null);
    }

    /** The token request that redeems the code of a finished login. */
    HttpResponse<String> exchange(String code) throws Exception {
        return post(realmUrl + "/protocol/openid-connect/token", Map.of("grant_type", "authorization_code",
                "client_id", CLIENT_ID, "code", code, "redirect_uri", REDIRECT_URI, "code_verifier", verifier));
    }

    /** Follows the redirects of the login itself and stops at the one back to the client. */
    private HttpResponse<String> browse(URI uri, Map<String, String> fields) throws Exception {
        while (true) {
            HttpRequest.Builder request = HttpRequest.newBuilder(uri);
            if (fields != null) {
                request.header("Content-Type", "application/x-www-form-urlencoded")
                        .POST(HttpRequest.BodyPublishers.ofString(form(fields)));
            }
            if (!cookies.isEmpty()) {
                request.header("Cookie", cookies.entrySet().stream()
                        .map(cookie -> cookie.getKey() + "=" + cookie.getValue())
                        .collect(Collectors.joining("; ")));
            }
            HttpResponse<String> response = HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
            for (String header : response.headers().allValues("Set-Cookie")) {
                String[] pair = header.split(";", 2)[0].split("=", 2);
                cookies.put(pair[0], pair.length > 1 ? pair[1] : "");
            }
            String location = response.headers().firstValue("Location").orElse(null);
            // The redirect URI of the account clients is inside the realm too
            if (location == null || !isLoginStep(uri.resolve(location).toString())) {
                return response;
            }
            uri = uri.resolve(location);
            fields = null;
        }
    }

    private boolean isLoginStep(String url) {
        return url.startsWith(realmUrl + "/login-actions/") || url.startsWith(realmUrl + "/protocol/");
    }

    static URI action(HttpResponse<String> page) {
        Matcher action = Pattern.compile("\"loginAction\":\\s*\"([^\"]+)\"|<form[^>]*action=\"([^\"]+)\"")
                .matcher(page.body());
        assertThat(action.find()).as("form in %s", page.body()).isTrue();
        String url = action.group(1) != null ? action.group(1) : action.group(2);
        return URI.create(url.replace("&amp;", "&"));
    }

    /** Which login page this is, such as {@code login-otp}; {@code null} when it is not one. */
    static String pageId(HttpResponse<String> page) {
        Matcher id = Pattern.compile("data-page-id=\"([^\"]+)\"").matcher(page.body());
        return id.find() ? id.group(1) : null;
    }

    /** The parameter the client receives on its redirect URI, or {@code null}. */
    static String redirectParameter(HttpResponse<String> response, String name) {
        String location = response.headers().firstValue("Location").orElse("");
        Matcher parameter = Pattern.compile("[?&#]" + name + "=([^&#]+)").matcher(location);
        return parameter.find() ? URLDecoder.decode(parameter.group(1), StandardCharsets.UTF_8) : null;
    }

    static HttpResponse<String> post(String url, Map<String, String> fields) throws IOException, InterruptedException {
        return HTTP.send(HttpRequest.newBuilder(URI.create(url))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form(fields)))
                .build(), HttpResponse.BodyHandlers.ofString());
    }

    /** RFC 6238 with the realm's OTP policy: HmacSHA1, 6 digits, 30 seconds. */
    static String totp(String secret) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA1"));
        byte[] hash = mac.doFinal(ByteBuffer.allocate(8).putLong(System.currentTimeMillis() / 30_000).array());
        int offset = hash[hash.length - 1] & 15;
        return "%06d".formatted((ByteBuffer.wrap(hash, offset, 4).getInt() & 0x7fffffff) % 1_000_000);
    }

    private static String form(Map<String, String> fields) {
        return fields.entrySet().stream()
                .map(field -> field.getKey() + "=" + URLEncoder.encode(field.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
    }

    private static String base64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
