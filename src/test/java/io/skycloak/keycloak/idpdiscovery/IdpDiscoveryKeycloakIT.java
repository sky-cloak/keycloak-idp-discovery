package io.skycloak.keycloak.idpdiscovery;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

/**
 * Drives the browser flow over HTTP against a real Keycloak with the built jar loaded. The unit
 * tests mock the flow context, so they cannot see how Keycloak itself treats the selected user: a
 * change there once passed them while the flow failed on a real server.
 *
 * <p>Runs in {@code mvn verify} and needs Docker; skip it with {@code -DskipITs}. The Keycloak
 * version and the jar come from the {@code keycloak.version} and {@code provider.jar} system
 * properties, which the build sets; there is no default to fall out of step with the pom. The realm is
 * {@code it/realm.json}: a split flow (cookie, then this authenticator and a password step), two
 * providers, and four users (alice has a password; bob, carol and dave have only linked providers).
 * Forgot password is on, with a mail sink behind it, so the reset flow can run to its end.
 */
class IdpDiscoveryKeycloakIT {

    private static final String CLIENT_REDIRECT = "http://localhost:9999/cb";
    private static final Pattern FORM_ACTION = Pattern.compile("<form[^>]*\\saction=\"([^\"]*)\"");
    private static final Pattern USERNAME_INPUT = Pattern.compile("<input[^>]*name=\"username\"[^>]*>");
    private static final Pattern VALUE = Pattern.compile("\\svalue=\"([^\"]*)\"");

    private static Network network;
    private static GenericContainer<?> mail;
    private static GenericContainer<?> keycloak;
    private static String baseUrl;
    private static String mailUrl;

    private Browser browser;

    @BeforeAll
    static void startKeycloak() {
        String jarPath = System.getProperty("provider.jar");
        assertNotNull(jarPath, "set the provider.jar system property (the build does)");
        Path jar = Path.of(jarPath).toAbsolutePath();
        assertTrue(Files.isRegularFile(jar), "provider jar is not built: " + jar);
        String version = System.getProperty("keycloak.version");
        assertNotNull(version, "set the keycloak.version system property (the build does)");

        network = Network.newNetwork();
        // The realm's mail server is "mail:1025".
        mail = new GenericContainer<>(DockerImageName.parse("ghcr.io/axllent/mailpit:v1.21"))
                .withNetwork(network)
                .withNetworkAliases("mail")
                .withExposedPorts(8025)
                .waitingFor(Wait.forHttp("/api/v1/info").forPort(8025).forStatusCode(200));
        mail.start();
        mailUrl = "http://" + mail.getHost() + ":" + mail.getMappedPort(8025);

        keycloak = new GenericContainer<>(DockerImageName.parse("quay.io/keycloak/keycloak:" + version))
                .withNetwork(network)
                .withCopyFileToContainer(MountableFile.forHostPath(jar),
                        "/opt/keycloak/providers/keycloak-idp-discovery.jar")
                .withCopyFileToContainer(MountableFile.forClasspathResource("it/realm.json"),
                        "/opt/keycloak/data/import/realm.json")
                .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
                .withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin")
                .withEnv("IT_LOCAL_PASSWORD", UUID.randomUUID().toString())
                .withCommand("start-dev", "--import-realm")
                .withExposedPorts(8080)
                .waitingFor(Wait.forHttp("/realms/idp-it").forStatusCode(200)
                        .withStartupTimeout(Duration.ofMinutes(4)));
        keycloak.start();
        baseUrl = "http://" + keycloak.getHost() + ":" + keycloak.getMappedPort(8080);
    }

    @AfterAll
    static void stopKeycloak() {
        if (keycloak != null) {
            keycloak.stop();
        }
        if (mail != null) {
            mail.stop();
        }
        if (network != null) {
            network.close();
        }
    }

    @BeforeEach
    void freshBrowser() {
        browser = new Browser();
    }

    @AfterEach
    void flowDidNotOverflow() {
        assertFalse(keycloak.getLogs().contains("StackOverflowError"), "Keycloak logged a StackOverflowError");
    }

    private static String authUrl(String state, String... extra) {
        StringBuilder url = new StringBuilder(baseUrl)
                .append("/realms/idp-it/protocol/openid-connect/auth?client_id=it-client&response_type=code")
                .append("&scope=openid&redirect_uri=").append(encode(CLIENT_REDIRECT))
                .append("&state=").append(state);
        for (int i = 0; i < extra.length; i += 2) {
            url.append('&').append(extra[i]).append('=').append(encode(extra[i + 1]));
        }
        return url.toString();
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    /** Signs alice in with her password, so the browser holds a live SSO session. */
    private void signInAsAlice() {
        Page username = browser.get(authUrl("alice"));
        assertEquals(200, username.status());
        Page password = browser.post(username, Map.of("username", "alice"));
        assertEquals(200, password.status());
        assertTrue(password.body().contains("type=\"password\""), "expected the password step");
        Page done = browser.post(password, Map.of("password", "alice-pw"));
        assertEquals(302, done.status());
        assertTrue(done.location().startsWith(CLIENT_REDIRECT + "?"), done.location());
    }

    @Test
    void aHintForSomeoneElseOverAReauthenticationShowsTheUsernameFormWithTheHint() {
        signInAsAlice();

        Page page = browser.get(authUrl("reauth", "prompt", "login", "login_hint", "bob@example.test"));

        assertEquals(200, page.status());
        assertEquals("bob@example.test", page.usernameValue());
        assertFalse(page.body().contains("type=\"password\""), "the hinted user must not reach a password step");
    }

    @Test
    void aUsernameForSomeoneElseOnThatFormShowsTheDifferentUserPage() {
        signInAsAlice();
        Page form = browser.get(authUrl("reauth", "prompt", "login", "login_hint", "bob@example.test"));

        Page page = browser.post(form, Map.of("username", "bob@example.test"));

        assertEquals(400, page.status());
        assertTrue(page.body().contains("already authenticated as different user"), "expected the different-user page");
    }

    @Test
    void theSignedInUsersOwnUsernameOnThatFormGoesOnToThePasswordStep() {
        signInAsAlice();
        Page form = browser.get(authUrl("reauth", "prompt", "login", "login_hint", "bob@example.test"));

        Page page = browser.post(form, Map.of("username", "alice"));

        assertEquals(200, page.status());
        assertTrue(page.body().contains("type=\"password\""), "expected the password step");
    }

    @Test
    void aHintedUserWithARememberedProviderIsSentToIt() {
        Page redirect = browser.get(authUrl("remembered", "login_hint", "bob@example.test"));

        assertEquals(303, redirect.status());
        assertTrue(redirect.location().contains("/realms/idp-it/broker/idp-two/login"), redirect.location());

        // The provider's own sign-in is next: the session the redirect belongs to is intact.
        Page provider = browser.get(redirect.location());
        assertTrue(provider.status() / 100 == 3, "status " + provider.status());
        assertTrue(provider.location().startsWith("http://idp.invalid/authorize"), provider.location());
    }

    @Test
    void aHintedUserWithARememberedProviderGetsThePasswordStep() {
        Page page = browser.get(authUrl("remembered-local", "login_hint", "frank@example.test"));

        assertEquals(200, page.status());
        assertTrue(page.body().contains("type=\"password\""), "expected the password step");
    }

    @Test
    void aHintedUserWithOneLinkedProviderIsSentToIt() {
        Page redirect = browser.get(authUrl("single", "login_hint", "dave@example.test"));

        assertEquals(303, redirect.status());
        assertTrue(redirect.location().contains("/realms/idp-it/broker/idp-one/login"), redirect.location());

        // The provider's own sign-in is next: the session the redirect belongs to is intact.
        Page provider = browser.get(redirect.location());
        assertTrue(provider.status() / 100 == 3, "status " + provider.status());
        assertTrue(provider.location().startsWith("http://idp.invalid/authorize"), provider.location());
    }

    @Test
    void aHintedUserWhoMustPickAProviderGetsTheUsernameFormWithTheHint() {
        Page page = browser.get(authUrl("choose", "login_hint", "carol@example.test"));

        assertEquals(200, page.status());
        assertEquals("carol@example.test", page.usernameValue());
        assertTrue(page.body().contains("idp-one") && page.body().contains("idp-two"),
                "expected both providers on the form");
    }

    @Test
    void aHintedUserWithSeveralProvidersGetsThePasswordStep() {
        Page page = browser.get(authUrl("multiple", "login_hint", "erin@example.test"));

        assertEquals(200, page.status());
        assertTrue(page.body().contains("type=\"password\""), "expected the password step");
    }

    @Test
    void aSubmittedUsernameForAUserWhoMustPickAProviderShowsTheFormAgainWithTheMessage() {
        Page form = browser.get(authUrl("submit"));
        assertEquals(200, form.status());

        Page page = browser.post(form, Map.of("username", "carol@example.test"));

        assertEquals(200, page.status());
        assertEquals("carol@example.test", page.usernameValue());
        assertTrue(page.body().contains(IdpDiscoveryAuthenticator.CHOOSE_PROVIDER_MESSAGE), "expected the message");
    }

    @Test
    void aUserChosenOnTheForgotPasswordScreenIsNotCarriedIntoTheLoginStep() throws Exception {
        // The username step has no forgot-password link, so open the reset screen in the same
        // authentication session by hand. Choosing a user there sets that user on the session; going
        // back to login must then restart the flow instead of reusing them.
        Page username = browser.get(authUrl("forgot"));
        assertEquals(200, username.status());
        Page reset = browser.get(resetCredentialsUrl(username));
        assertEquals(200, reset.status());
        String backToLogin = reset.linkTo("login-actions/authenticate");

        Page sent = browser.post(reset, Map.of("username", "alice"));
        assertEquals(200, sent.status());
        assertTrue(mailArrivedFor("alice@example.test"), "the reset email was not sent");

        Page login = browser.get(backToLogin);

        assertEquals(200, login.status());
        assertEquals("", login.usernameValue());
        assertFalse(login.body().contains("type=\"password\""), "alice must not be carried to the password step");
        Page password = browser.post(login, Map.of("username", "alice"));
        assertEquals(200, password.status());
        assertTrue(password.body().contains("type=\"password\""), "expected the password step");
        Page done = browser.post(password, Map.of("password", "alice-pw"));
        assertEquals(302, done.status());
        assertTrue(done.location().startsWith(CLIENT_REDIRECT + "?"), done.location());
    }

    /** The reset-credentials URL of the authentication session the given login page belongs to. */
    private static String resetCredentialsUrl(Page loginPage) {
        Map<String, String> query = new LinkedHashMap<>();
        for (String pair : URI.create(loginPage.formAction()).getRawQuery().split("&")) {
            int equals = pair.indexOf('=');
            query.put(pair.substring(0, equals), pair.substring(equals + 1));
        }
        return baseUrl + "/realms/idp-it/login-actions/reset-credentials?client_id=it-client&tab_id="
                + query.get("tab_id") + "&client_data=" + query.get("client_data");
    }

    private static boolean mailArrivedFor(String address) throws IOException, InterruptedException {
        HttpResponse<String> messages = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create(mailUrl + "/api/v1/messages")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        return messages.body().contains("\"Address\":\"" + address + "\"");
    }

    private record Page(int status, String location, String body) {

        String formAction() {
            Matcher form = FORM_ACTION.matcher(body);
            assertTrue(form.find(), "no form on the page (status " + status + ")");
            return unescape(form.group(1));
        }

        /** The absolute URL of the first link whose target contains {@code part}. */
        String linkTo(String part) {
            Matcher link = Pattern.compile("href=\"([^\"]*" + Pattern.quote(part) + "[^\"]*)\"").matcher(body);
            assertTrue(link.find(), "no link to " + part + " on the page (status " + status + ")");
            String href = unescape(link.group(1));
            return href.startsWith("/") ? baseUrl + href : href;
        }

        String usernameValue() {
            Matcher input = USERNAME_INPUT.matcher(body);
            assertTrue(input.find(), "no username input on the page (status " + status + ")");
            Matcher value = VALUE.matcher(input.group());
            return value.find() ? unescape(value.group(1)) : "";
        }

        private static String unescape(String html) {
            return html.replace("&amp;", "&").replace("&#39;", "'").replace("&quot;", "\"")
                    .replace("&lt;", "<").replace("&gt;", ">");
        }
    }

    /**
     * A client that keeps cookies and never follows a redirect, so each one can be looked at. Cookies
     * are kept by hand: Keycloak marks its cookies {@code Secure} even over plain http, and the JDK
     * cookie store then refuses to send them back.
     */
    private static final class Browser {

        private final HttpClient client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(10))
                .build();
        private final Map<String, String> cookies = new LinkedHashMap<>();

        Page get(String url) {
            return send(HttpRequest.newBuilder(URI.create(url)).GET());
        }

        /** Submits the form on {@code page} with the given fields. */
        Page post(Page page, Map<String, String> fields) {
            String body = fields.entrySet().stream()
                    .map(field -> encode(field.getKey()) + "=" + encode(field.getValue()))
                    .reduce((a, b) -> a + "&" + b).orElse("");
            return send(HttpRequest.newBuilder(URI.create(page.formAction()))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(body)));
        }

        private Page send(HttpRequest.Builder request) {
            if (!cookies.isEmpty()) {
                request.header("Cookie", cookies.entrySet().stream()
                        .map(cookie -> cookie.getKey() + "=" + cookie.getValue())
                        .reduce((a, b) -> a + "; " + b).orElseThrow());
            }
            try {
                HttpResponse<String> response = client.send(
                        request.timeout(Duration.ofSeconds(30)).build(), HttpResponse.BodyHandlers.ofString());
                response.headers().allValues("Set-Cookie").forEach(this::store);
                return new Page(response.statusCode(), response.headers().firstValue("Location").orElse(null),
                        response.body());
            } catch (IOException e) {
                throw new IllegalStateException(e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(e);
            }
        }

        private void store(String setCookie) {
            String pair = setCookie.substring(0, setCookie.indexOf(';') < 0 ? setCookie.length() : setCookie.indexOf(';'));
            int equals = pair.indexOf('=');
            String name = pair.substring(0, equals);
            String value = pair.substring(equals + 1);
            if (value.isEmpty() || setCookie.toLowerCase().contains("max-age=0")) {
                cookies.remove(name);
            } else {
                cookies.put(name, value);
            }
        }
    }
}
