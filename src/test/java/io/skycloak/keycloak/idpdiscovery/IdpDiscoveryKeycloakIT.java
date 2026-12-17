package io.skycloak.keycloak.idpdiscovery;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

/**
 * Drives the browser flow over HTTP against a real Keycloak with the built jar loaded. The unit
 * tests mock the flow context, so they cannot see how Keycloak itself treats the selected user: a
 * change there once passed them while the flow failed on a real server.
 *
 * <p>Runs in {@code mvn verify} and needs Docker; skip it with {@code -DskipITs}. The realm is
 * {@code it/realm.json}: a split flow (cookie, then this authenticator and a password step), two
 * providers, and four users (alice has a password; bob, carol and dave have only linked providers).
 */
class IdpDiscoveryKeycloakIT {

    private static final String CLIENT_REDIRECT = "http://localhost:9999/cb";
    private static final Pattern FORM_ACTION = Pattern.compile("<form[^>]*\\saction=\"([^\"]*)\"");
    private static final Pattern USERNAME_INPUT = Pattern.compile("<input[^>]*name=\"username\"[^>]*>");
    private static final Pattern VALUE = Pattern.compile("\\svalue=\"([^\"]*)\"");

    private static GenericContainer<?> keycloak;
    private static String baseUrl;

    private Browser browser;

    @BeforeAll
    static void startKeycloak() {
        Path jar = Path.of(System.getProperty("provider.jar", "target/keycloak-idp-discovery.jar"))
                .toAbsolutePath();
        assertTrue(Files.isRegularFile(jar), "provider jar is not built: " + jar);
        String version = System.getProperty("keycloak.version", "26.8.3");

        keycloak = new GenericContainer<>(DockerImageName.parse("quay.io/keycloak/keycloak:" + version))
                .withCopyFileToContainer(MountableFile.forHostPath(jar),
                        "/opt/keycloak/providers/keycloak-idp-discovery.jar")
                .withCopyFileToContainer(MountableFile.forClasspathResource("it/realm.json"),
                        "/opt/keycloak/data/import/realm.json")
                .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
                .withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin")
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
    void aHintedUserWithOneLinkedProviderIsSentToIt() {
        Page redirect = browser.get(authUrl("single", "login_hint", "dave@example.test"));

        assertEquals(303, redirect.status());
        assertTrue(redirect.location().contains("/realms/idp-it/broker/idp-one/login"), redirect.location());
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
    void aSubmittedUsernameForAUserWhoMustPickAProviderShowsTheFormAgainWithTheMessage() {
        Page form = browser.get(authUrl("submit"));
        assertEquals(200, form.status());

        Page page = browser.post(form, Map.of("username", "carol@example.test"));

        assertEquals(200, page.status());
        assertEquals("carol@example.test", page.usernameValue());
        assertTrue(page.body().contains(IdpDiscoveryAuthenticator.CHOOSE_PROVIDER_MESSAGE), "expected the message");
    }

    private record Page(int status, String location, String body) {

        String formAction() {
            Matcher form = FORM_ACTION.matcher(body);
            assertTrue(form.find(), "no form on the page (status " + status + ")");
            return unescape(form.group(1));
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
