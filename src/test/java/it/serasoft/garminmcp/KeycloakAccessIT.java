package it.serasoft.garminmcp;

import static it.serasoft.garminmcp.KeycloakLogin.pageId;
import static it.serasoft.garminmcp.KeycloakLogin.redirectParameter;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.github.dockerjava.api.model.ExposedPort;
import com.github.dockerjava.api.model.PortBinding;
import com.github.dockerjava.api.model.Ports;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.MountableFile;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The shipped realm file, unchanged, on a real Keycloak, with the application in front of it
 * (docs/SPEC.md, sections 5 and 11). A passkey login needs a browser and is not covered here.
 */
@Testcontainers
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT)
class KeycloakAccessIT {

    /** Also the default of the realm file and the value of the test configuration. */
    private static final String RESOURCE = "https://mcp.example.com/mcp";

    private static final String ADMIN_PASSWORD = UUID.randomUUID().toString();

    @Container
    private static final GenericContainer<?> KEYCLOAK = new GenericContainer<>(
            "quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165")
            .withCommand("start-dev", "--import-realm")
            .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
            .withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", ADMIN_PASSWORD)
            .withCopyFileToContainer(MountableFile.forHostPath("deploy/keycloak/realm/garmin-mcp-realm.json", 0644),
                    "/opt/keycloak/data/import/garmin-mcp-realm.json")
            .withExposedPorts(8080)
            // Random port, loopback only
            .withCreateContainerCmdModifier(command -> command.getHostConfig().withPortBindings(
                    new PortBinding(Ports.Binding.bindIp("127.0.0.1"), ExposedPort.tcp(8080))))
            .waitingFor(Wait.forHttp("/realms/garmin-mcp").forPort(8080).withStartupTimeout(Duration.ofMinutes(3)));

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private static User owner;

    @LocalServerPort
    private int port;

    private record User(String id, String name, String password, String totpSecret) {
    }

    @DynamicPropertySource
    static void identityProvider(DynamicPropertyRegistry registry) throws Exception {
        // The owner's "sub" exists only once the user does
        owner = createUser(true);
        registry.add("app.security.issuer", KeycloakAccessIT::realmUrl);
        registry.add("app.security.jwk-set-uri", () -> realmUrl() + "/protocol/openid-connect/certs");
        registry.add("app.security.allowed-subjects", () -> owner.id());
    }

    @Test
    void theOwnerReachesTheToolWithTheTokenOfTheFullFlow() throws Exception {
        String token = login(owner).path("access_token").asString();

        JsonNode header = part(token, 0);
        assertThat(header.path("alg").asString()).isEqualTo("RS256");
        assertThat(header.path("typ").asString()).isEqualTo("at+jwt");
        JsonNode claims = part(token, 1);
        assertThat(claims.path("aud").isString()).isTrue();
        assertThat(claims.path("aud").asString()).isEqualTo(RESOURCE);
        assertThat(claims.path("sub").asString()).isEqualTo(owner.id());
        assertThat(claims.path("exp").asLong() - claims.path("iat").asLong()).isEqualTo(300);

        HttpResponse<String> response = callTool(token);
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("garmin-mcp phase 0 connectivity check: OK");
    }

    @Test
    void aValidTokenOfAnotherSubjectIsRefused() throws Exception {
        User intruder = createUser(true);

        String token = login(intruder).path("access_token").asString();

        assertThat(part(token, 1).path("aud").asString()).isEqualTo(RESOURCE);
        assertThat(callTool(token).statusCode()).isEqualTo(401);
    }

    @Test
    void aPasswordAloneLeadsOnlyToPasskeyEnrolment() throws Exception {
        User user = createUser(false);
        var browser = new KeycloakLogin(realmUrl());

        HttpResponse<String> enrolment = password(browser, user);

        assertThat(pageId(enrolment)).isEqualTo("login-webauthn-register");
        // The passkey must verify its user (PIN or biometrics), not only be present
        assertThat(enrolment.body()).containsPattern("userVerificationRequirement\\s*:\\s*\"required\"");
        assertNoCode(enrolment);
        assertNoSession(browser);

        // The form as the browser posts it when no passkey was created: cancelled, empty, failed
        Map<String, String> empty = Map.of("clientDataJSON", "", "attestationObject", "", "publicKeyCredentialId", "",
                "authenticatorLabel", "", "transports", "", "error", "");
        Map<String, String> cancelled = new HashMap<>(empty);
        cancelled.put("cancel-aia", "true");
        for (Map<String, String> registration : List.of(cancelled, empty,
                Map.of("error", "NotAllowedError: refused"))) {
            var attempt = new KeycloakLogin(realmUrl());
            // Asked for by the client too, which is what makes "cancel" meaningful to Keycloak
            HttpResponse<String> page = attempt.submit(attempt.authorize(Map.of("kc_action", "webauthn-register")),
                    Map.of("username", user.name(), "password", user.password()));
            assertThat(pageId(page)).isEqualTo("login-webauthn-register");

            HttpResponse<String> answer = attempt.submit(page, registration);

            assertThat(answer.statusCode()).isEqualTo(200);
            assertThat(pageId(answer)).isEqualTo("login-webauthn-error");
            assertNoCode(answer);
            assertNoSession(attempt);
        }
    }

    @Test
    void theSecondFactorCannotBeSkipped() throws Exception {
        User user = createUser(true);
        var browser = new KeycloakLogin(realmUrl());
        HttpResponse<String> otpPage = password(browser, user);
        assertThat(pageId(otpPage)).isEqualTo("login-login-otp");
        assertNoCode(otpPage);
        assertNoSession(browser);

        // Choosing any other step of the flow, as the "try another way" form does
        List<String> executions = admin("/authentication/flows/garmin-browser/executions").valueStream()
                .map(execution -> execution.path("id").asString())
                .toList();
        assertThat(executions).hasSizeGreaterThan(5);
        for (String execution : executions) {
            var attempt = new KeycloakLogin(realmUrl());
            HttpResponse<String> page = password(attempt, user);
            HttpResponse<String> answer = attempt.submit(page, Map.of("authenticationExecution", execution));
            assertNoCode(answer);
            assertThat(pageId(answer)).isNotEqualTo("login-webauthn-register");
            assertNoSession(attempt);
        }

        // Going straight to a required action, which would register a new second factor
        for (String action : List.of("webauthn-register", "CONFIGURE_TOTP", "CONFIGURE_RECOVERY_AUTHN_CODES")) {
            var attempt = new KeycloakLogin(realmUrl());
            URI pending = KeycloakLogin.action(password(attempt, user));
            HttpResponse<String> answer = attempt.get(URI.create(realmUrl() + "/login-actions/required-action?"
                    + pending.getRawQuery().replaceAll("execution=[^&]*&?", "") + "&execution=" + action));
            assertNoCode(answer);
            assertThat(pageId(answer)).isNotIn("login-webauthn-register", "login-login-config-totp",
                    "login-login-recovery-authn-code-config");
            assertNoSession(attempt);
        }

        // Asking for a new passkey in the authorization request does not put it before the second factor
        var asking = new KeycloakLogin(realmUrl());
        HttpResponse<String> first = asking.authorize(Map.of("kc_action", "webauthn-register"));
        HttpResponse<String> next = asking.submit(first,
                Map.of("username", user.name(), "password", user.password()));
        assertThat(pageId(next)).isEqualTo("login-login-otp");

        // The password reset flow is off
        HttpResponse<String> reset = browser.get(URI.create(
                realmUrl() + "/login-actions/reset-credentials?client_id=" + KeycloakLogin.CLIENT_ID));
        assertNoCode(reset);
        assertThat(pageId(reset)).isNotEqualTo("login-login-reset-password");

        // Control: the same user does get in with the second factor
        var complete = new KeycloakLogin(realmUrl());
        HttpResponse<String> done = complete.submit(password(complete, user),
                Map.of("otp", KeycloakLogin.totp(user.totpSecret())));
        assertThat(redirectParameter(done, "code")).isNotNull();
    }

    @Test
    void aWrongTotpGivesNoCode() throws Exception {
        User user = createUser(true);
        var browser = new KeycloakLogin(realmUrl());
        String wrong = "%06d".formatted((Integer.parseInt(KeycloakLogin.totp(user.totpSecret())) + 500_000) % 1_000_000);

        HttpResponse<String> answer = browser.submit(password(browser, user), Map.of("otp", wrong));

        assertThat(pageId(answer)).isEqualTo("login-login-otp");
        assertNoCode(answer);
        assertNoSession(browser);
    }

    static List<Arguments> refusedAuthorizationRequests() {
        Map<String, String> noPkce = new HashMap<>();
        noPkce.put("code_challenge", null);
        noPkce.put("code_challenge_method", null);
        return List.of(
                Arguments.of("no PKCE", noPkce, "invalid_request"),
                Arguments.of("PKCE plain", Map.of("code_challenge_method", "plain"), "invalid_request"),
                Arguments.of("implicit", Map.of("response_type", "token"), "unauthorized_client"),
                // An error page, never a redirect to an address that is not registered
                Arguments.of("another port", Map.of("redirect_uri", "http://localhost:8766/callback"), null),
                Arguments.of("127.0.0.1", Map.of("redirect_uri", "http://127.0.0.1:8765/callback"), null));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("refusedAuthorizationRequests")
    void onlyTheAuthorizationCodeFlowWithPkceStarts(String name, Map<String, String> changes, String error)
            throws Exception {
        HttpResponse<String> response = new KeycloakLogin(realmUrl()).authorize(changes);

        assertThat(pageId(response)).isNotEqualTo("login-login");
        assertNoCode(response);
        assertThat(redirectParameter(response, "access_token")).isNull();
        assertThat(redirectParameter(response, "error")).isEqualTo(error);
        if (error == null) {
            assertThat(response.statusCode()).isEqualTo(400);
            assertThat(response.headers().firstValue("Location")).isEmpty();
        }
    }

    @Test
    void theOtherGrantsAreRefused() throws Exception {
        // A password-only user, so that nothing but the configuration can refuse the grant
        User user = createUser(false);
        String token = realmUrl() + "/protocol/openid-connect/token";
        Map<String, String> passwordGrant = new LinkedHashMap<>(Map.of("grant_type", "password",
                "client_id", KeycloakLogin.CLIENT_ID, "username", user.name(), "password", user.password()));

        assertRefused(KeycloakLogin.post(token, passwordGrant), "unauthorized_client");
        passwordGrant.put("client_id", "admin-cli");
        assertRefused(KeycloakLogin.post(token, passwordGrant), "invalid_client");
        assertRefused(KeycloakLogin.post(token,
                Map.of("grant_type", "client_credentials", "client_id", KeycloakLogin.CLIENT_ID)),
                "unauthorized_client");
        assertRefused(KeycloakLogin.post(realmUrl() + "/protocol/openid-connect/auth/device",
                Map.of("client_id", KeycloakLogin.CLIENT_ID)), "unauthorized_client");
    }

    @Test
    void anonymousClientRegistrationIsRefused() throws Exception {
        HttpResponse<String> response = send(HttpRequest
                .newBuilder(URI.create(realmUrl() + "/clients-registrations/openid-connect"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(
                        "{\"client_name\":\"anonymous\",\"redirect_uris\":[\"http://localhost:8765/callback\"]}")));

        assertThat(response.statusCode()).isEqualTo(403);
    }

    @Test
    void reuseOfARefreshTokenEndsTheWholeSession() throws Exception {
        String first = login(createUser(true)).path("refresh_token").asString();
        assertThat(part(first, 1).path("typ").asString()).isEqualTo("Offline");

        HttpResponse<String> refreshed = refresh(first);
        assertThat(refreshed.statusCode()).isEqualTo(200);
        String second = JSON.readTree(refreshed.body()).path("refresh_token").asString();
        assertThat(second).isNotBlank().isNotEqualTo(first);

        assertRefused(refresh(first), "invalid_grant");
        assertRefused(refresh(second), "invalid_grant");
    }

    @Test
    void theRealmKeepsItsProtections() throws Exception {
        JsonNode realm = admin("");

        assertThat(realm.path("registrationAllowed").asBoolean(true)).isFalse();
        assertThat(realm.path("bruteForceProtected").asBoolean(false)).isTrue();
        assertThat(realm.path("failureFactor").asInt()).isEqualTo(5);
        assertThat(realm.path("offlineSessionIdleTimeout").asInt()).isEqualTo(2_592_000);
        assertThat(realm.path("offlineSessionMaxLifespanEnabled").asBoolean(false)).isTrue();
        assertThat(realm.path("offlineSessionMaxLifespan").asInt()).isEqualTo(2_592_000);
        // Browser sessions are short: an idle browser does not skip MFA for a month
        assertThat(realm.path("ssoSessionIdleTimeout").asInt()).isEqualTo(1800);
        assertThat(realm.path("ssoSessionMaxLifespan").asInt()).isEqualTo(36_000);
    }

    /** deploy/keycloak/garmin-claude-ai.partial.json, imported only when claude.ai is enabled. */
    @Test
    void theClaudeAiClientIsConfidentialAndUsesPkce() throws Exception {
        HttpResponse<String> imported = send(adminRequest("/partialImport").POST(HttpRequest.BodyPublishers
                .ofString(Files.readString(Path.of("deploy/keycloak/garmin-claude-ai.partial.json")))));
        assertThat(imported.statusCode()).isEqualTo(200);

        JsonNode client = admin("/clients?clientId=garmin-claude-ai").path(0);
        assertThat(client.path("publicClient").asBoolean(true)).isFalse();
        // Generated by Keycloak: the file carries no secret
        assertThat(admin("/clients/" + client.path("id").asString() + "/client-secret").path("value").asString())
                .hasSizeGreaterThanOrEqualTo(32);
        Map<String, String> request = new HashMap<>(Map.of("client_id", "garmin-claude-ai",
                "redirect_uri", "https://claude.ai/api/mcp/auth_callback"));
        assertThat(pageId(new KeycloakLogin(realmUrl()).authorize(request))).isEqualTo("login-login");
        request.put("code_challenge", null);
        request.put("code_challenge_method", null);
        assertThat(redirectParameter(new KeycloakLogin(realmUrl()).authorize(request), "error"))
                .isEqualTo("invalid_request");

        // With the right secret, so that only the grants being off refuses them
        String secret = admin("/clients/" + client.path("id").asString() + "/client-secret").path("value").asString();
        User user = createUser(false);
        String token = realmUrl() + "/protocol/openid-connect/token";
        assertRefused(KeycloakLogin.post(token, Map.of("grant_type", "password", "client_id", "garmin-claude-ai",
                "client_secret", secret, "username", user.name(), "password", user.password())),
                "unauthorized_client");
        assertRefused(KeycloakLogin.post(token, Map.of("grant_type", "client_credentials",
                "client_id", "garmin-claude-ai", "client_secret", secret)), "unauthorized_client");
        HttpResponse<String> implicit = new KeycloakLogin(realmUrl()).authorize(Map.of("client_id", "garmin-claude-ai",
                "redirect_uri", "https://claude.ai/api/mcp/auth_callback", "response_type", "token"));
        assertThat(redirectParameter(implicit, "error")).isEqualTo("unauthorized_client");
    }

    /** Keycloak's own clients included: any of them could otherwise hand out a code without PKCE. */
    @Test
    void everyClientWithTheStandardFlowRefusesALoginWithoutPkce() throws Exception {
        List<String> tested = new ArrayList<>();
        for (JsonNode client : admin("/clients")) {
            if (!client.path("enabled").asBoolean() || !client.path("standardFlowEnabled").asBoolean()) {
                continue;
            }
            String clientId = client.path("clientId").asString();
            tested.add(clientId);
            boolean registered = !client.path("redirectUris").isEmpty();
            String redirectUri = registered ? client.path("redirectUris").path(0).asString().replace("*", "")
                    : "https://unregistered.example.com/";
            Map<String, String> request = new HashMap<>(Map.of("client_id", clientId, "scope", "openid",
                    "redirect_uri", redirectUri.startsWith("/") ? baseUrl() + redirectUri : redirectUri));
            if (registered) {
                // Control: with PKCE the request is good, so PKCE is what the next one lacks
                assertThat(pageId(new KeycloakLogin(realmUrl()).authorize(request))).as(clientId)
                        .isEqualTo("login-login");
            }
            request.put("code_challenge", null);
            request.put("code_challenge_method", null);

            HttpResponse<String> response = new KeycloakLogin(realmUrl()).authorize(request);

            assertThat(pageId(response)).as(clientId).isNotEqualTo("login-login");
            assertNoCode(response);
            if (registered) {
                assertThat(redirectParameter(response, "error")).as(clientId).isEqualTo("invalid_request");
            }
            else {
                // Keycloak's internal clients: nowhere to send a code to
                assertThat(response.statusCode()).as(clientId).isIn(400, 403);
                assertThat(response.headers().firstValue("Location")).as(clientId).isEmpty();
            }
        }
        assertThat(tested).contains("account-console", "garmin-claude-code", "security-admin-console");
    }

    /** The second line behind "direct access grants off": the realm's direct grant flow denies everyone. */
    @Test
    void aClientThatAllowsThePasswordGrantIsStillDenied() throws Exception {
        User user = createUser(false);
        String clientId = "direct-" + UUID.randomUUID();
        HttpResponse<String> created = send(adminRequest("/clients").POST(HttpRequest.BodyPublishers.ofString(
                JSON.writeValueAsString(Map.of("clientId", clientId, "publicClient", true,
                        "standardFlowEnabled", false, "directAccessGrantsEnabled", true)))));
        assertThat(created.statusCode()).isEqualTo(201);
        try {
            HttpResponse<String> response = KeycloakLogin.post(realmUrl() + "/protocol/openid-connect/token",
                    Map.of("grant_type", "password", "client_id", clientId,
                            "username", user.name(), "password", user.password()));

            assertThat(response.statusCode()).isEqualTo(401);
            assertThat(response.body()).contains("Access denied").doesNotContain("access_token");
        }
        finally {
            String id = created.headers().firstValue("Location").orElseThrow().replaceAll(".*/", "");
            send(adminRequest("/clients/" + id).DELETE());
        }
    }

    private static HttpResponse<String> password(KeycloakLogin browser, User user) throws Exception {
        HttpResponse<String> page = browser.authorize();
        assertThat(pageId(page)).isEqualTo("login-login");
        return browser.submit(page, Map.of("username", user.name(), "password", user.password()));
    }

    /** Password, TOTP and code exchange. A TOTP code works once, so each user logs in once. */
    private static JsonNode login(User user) throws Exception {
        var browser = new KeycloakLogin(realmUrl());
        HttpResponse<String> done = browser.submit(password(browser, user),
                Map.of("otp", KeycloakLogin.totp(user.totpSecret())));
        String code = redirectParameter(done, "code");
        assertThat(code).as("code after %s", done.body()).isNotNull();
        HttpResponse<String> tokens = browser.exchange(code);
        assertThat(tokens.statusCode()).isEqualTo(200);
        return JSON.readTree(tokens.body());
    }

    private static void assertNoCode(HttpResponse<String> response) {
        // A crash is not a refusal
        assertThat(response.statusCode()).isLessThan(500);
        assertThat(redirectParameter(response, "code")).isNull();
    }

    /** Keycloak answers a silent request with a code only when the browser holds a finished login. */
    private static void assertNoSession(KeycloakLogin browser) throws Exception {
        HttpResponse<String> silent = browser.authorize(Map.of("prompt", "none"));
        assertNoCode(silent);
        assertThat(redirectParameter(silent, "error")).isEqualTo("login_required");
    }

    private static void assertRefused(HttpResponse<String> response, String error) {
        assertThat(response.statusCode()).isIn(400, 401);
        assertThat(JSON.readTree(response.body()).path("error").asString()).isEqualTo(error);
    }

    private static HttpResponse<String> refresh(String refreshToken) throws Exception {
        return KeycloakLogin.post(realmUrl() + "/protocol/openid-connect/token", Map.of(
                "grant_type", "refresh_token", "client_id", KeycloakLogin.CLIENT_ID, "refresh_token", refreshToken));
    }

    private HttpResponse<String> callTool(String token) throws Exception {
        return send(AccessMatrixTest.toolsCall(port).header("Authorization", "Bearer " + token));
    }

    private static JsonNode part(String jwt, int index) {
        return JSON.readTree(new String(Base64.getUrlDecoder().decode(jwt.split("\\.")[index]), StandardCharsets.UTF_8));
    }

    private static String baseUrl() {
        return "http://localhost:" + KEYCLOAK.getMappedPort(8080);
    }

    private static String realmUrl() {
        return baseUrl() + "/realms/garmin-mcp";
    }

    private static User createUser(boolean withTotp) throws Exception {
        String name = "user-" + UUID.randomUUID();
        String password = "it-" + UUID.randomUUID();
        String totpSecret = withTotp ? UUID.randomUUID().toString().replace("-", "") : null;

        List<Map<String, Object>> credentials = new ArrayList<>();
        credentials.add(Map.of("type", "password", "value", password, "temporary", false));
        if (withTotp) {
            credentials.add(Map.of("type", "otp",
                    "secretData", JSON.writeValueAsString(Map.of("value", totpSecret)),
                    "credentialData", JSON.writeValueAsString(
                            Map.of("subType", "totp", "digits", 6, "period", 30, "algorithm", "HmacSHA1"))));
        }
        HttpResponse<String> created = send(adminRequest("/users").POST(HttpRequest.BodyPublishers.ofString(
                JSON.writeValueAsString(Map.of("username", name, "enabled", true, "email", name + "@example.com",
                        "emailVerified", true, "firstName", "Test", "lastName", "User",
                        "credentials", credentials)))));
        assertThat(created.statusCode()).isEqualTo(201);
        String id = created.headers().firstValue("Location").orElseThrow().replaceAll(".*/", "");
        // The realm adds a default required action on creation; without it only the flow decides
        HttpResponse<String> updated = send(adminRequest("/users/" + id)
                .PUT(HttpRequest.BodyPublishers.ofString("{\"requiredActions\":[]}")));
        assertThat(updated.statusCode()).isEqualTo(204);
        return new User(id, name, password, totpSecret);
    }

    /** A request to the admin API of the realm; the administrator's token lives one minute. */
    private static HttpRequest.Builder adminRequest(String path) throws Exception {
        HttpResponse<String> token = KeycloakLogin.post(baseUrl() + "/realms/master/protocol/openid-connect/token",
                Map.of("grant_type", "password", "client_id", "admin-cli",
                        "username", "admin", "password", ADMIN_PASSWORD));
        return HttpRequest.newBuilder(URI.create(baseUrl() + "/admin/realms/garmin-mcp" + path))
                .header("Authorization", "Bearer " + JSON.readTree(token.body()).path("access_token").asString())
                .header("Content-Type", "application/json");
    }

    private static JsonNode admin(String path) throws Exception {
        HttpResponse<String> response = send(adminRequest(path));
        assertThat(response.statusCode()).isEqualTo(200);
        return JSON.readTree(response.body());
    }

    private static HttpResponse<String> send(HttpRequest.Builder request) throws IOException, InterruptedException {
        try (var http = HttpClient.newHttpClient()) {
            return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        }
    }
}
