package io.skycloak.keycloak.idpdiscovery;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import org.junit.jupiter.api.Test;
import org.keycloak.events.Details;
import org.keycloak.events.Event;
import org.keycloak.events.EventType;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RealmProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.sessions.AuthenticationSessionModel;

class LastProviderEventListenerTest {

    private final KeycloakSession session = mock(KeycloakSession.class);
    private final KeycloakContext keycloakContext = mock(KeycloakContext.class);
    private final RealmProvider realms = mock(RealmProvider.class);
    private final UserProvider users = mock(UserProvider.class);
    private final RealmModel realm = mock(RealmModel.class);
    private final UserModel user = mock(UserModel.class);
    private final UserModel hinted = mock(UserModel.class);
    private final AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);

    private final LastProviderEventListener listener = new LastProviderEventListener(session);

    LastProviderEventListenerTest() {
        when(session.realms()).thenReturn(realms);
        when(session.users()).thenReturn(users);
        when(session.getContext()).thenReturn(keycloakContext);
        when(realms.getRealm("realm-id")).thenReturn(realm);
        when(users.getUserById(realm, "user-id")).thenReturn(user);
        when(user.getId()).thenReturn("user-id");
        when(hinted.getId()).thenReturn("hinted-id");
        when(realm.isLoginWithEmailAllowed()).thenReturn(true);
    }

    private static Event event(EventType type, String identityProvider) {
        Event event = new Event();
        event.setType(type);
        event.setRealmId("realm-id");
        event.setUserId("user-id");
        Map<String, String> details = new HashMap<>();
        if (identityProvider != null) {
            details.put(Details.IDENTITY_PROVIDER, identityProvider);
        }
        event.setDetails(details);
        return event;
    }

    private void hintNames(String hint, UserModel hintedUser) {
        hintNames(hint, hintedUser, "google");
    }

    /** {@code rememberedRedirect}: the provider this auth session was sent to as the remembered one. */
    private void hintNames(String hint, UserModel hintedUser, String rememberedRedirect) {
        when(keycloakContext.getAuthenticationSession()).thenReturn(authSession);
        when(authSession.getClientNote(IdpDiscoveryAuthenticator.REMEMBERED_REDIRECT_NOTE)).thenReturn(rememberedRedirect);
        when(authSession.getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM)).thenReturn(hint);
        when(users.getUserByEmail(realm, hint)).thenReturn(hintedUser);
    }

    @Test
    void aBrokeredLoginRemembersTheProvider() {
        listener.onEvent(event(EventType.LOGIN, "github"));

        verify(user).setSingleAttribute(IdpDiscoveryAuthenticator.LAST_PROVIDER_ATTRIBUTE, "github");
        verify(user, never()).removeAttribute(anyString());
    }

    @Test
    void anUnchangedProviderWithoutAMarkIsNotWrittenAgain() {
        when(user.getFirstAttribute(IdpDiscoveryAuthenticator.LAST_PROVIDER_ATTRIBUTE)).thenReturn("github");

        listener.onEvent(event(EventType.LOGIN, "github"));

        verify(user, never()).setSingleAttribute(anyString(), anyString());
        verify(user, never()).removeAttribute(anyString());
    }

    @Test
    void aBrokeredLoginWithTheSameProviderStillClearsAWrongAccountMark() {
        when(user.getFirstAttribute(IdpDiscoveryAuthenticator.LAST_PROVIDER_ATTRIBUTE)).thenReturn("github");
        when(user.getFirstAttribute(IdpDiscoveryAuthenticator.WRONG_ACCOUNT_PROVIDER_ATTRIBUTE)).thenReturn("github");

        listener.onEvent(event(EventType.LOGIN, "github"));

        verify(user, never()).setSingleAttribute(anyString(), anyString());
        verify(user).removeAttribute(IdpDiscoveryAuthenticator.WRONG_ACCOUNT_PROVIDER_ATTRIBUTE);
    }

    @Test
    void theHintedUserIsNotMarkedWhenThisSessionWasNotSentThereAsTheRememberedProvider() {
        // Someone clicked that provider's button themselves on a page hinted for another user.
        hintNames("person@example.test", hinted, null);
        when(hinted.getFirstAttribute(IdpDiscoveryAuthenticator.LAST_PROVIDER_ATTRIBUTE)).thenReturn("google");

        listener.onEvent(event(EventType.LOGIN, "google"));

        verify(hinted, never()).setSingleAttribute(anyString(), anyString());
    }

    @Test
    void aLoginWithoutAProviderChangesNothing() {
        listener.onEvent(event(EventType.LOGIN, null));

        verify(user, never()).setSingleAttribute(anyString(), anyString());
        verify(user, never()).removeAttribute(anyString());
    }

    @Test
    void otherEventsChangeNothing() {
        listener.onEvent(event(EventType.IDENTITY_PROVIDER_LOGIN, "github"));
        listener.onEvent(event(EventType.LOGIN_ERROR, "github"));

        verify(user, never()).setSingleAttribute(anyString(), anyString());
    }

    @Test
    void aProviderThatSignsInSomeoneElseForAHintIsMarkedOnTheHintedUser() {
        hintNames("person@example.test", hinted);
        when(hinted.getFirstAttribute(IdpDiscoveryAuthenticator.LAST_PROVIDER_ATTRIBUTE)).thenReturn("google");

        listener.onEvent(event(EventType.LOGIN, "google"));

        verify(hinted).setSingleAttribute(IdpDiscoveryAuthenticator.WRONG_ACCOUNT_PROVIDER_ATTRIBUTE, "google");
    }

    @Test
    void theHintedUserIsNotMarkedWhenThatProviderIsNotTheOneRememberedForThem() {
        hintNames("person@example.test", hinted);
        when(hinted.getFirstAttribute(IdpDiscoveryAuthenticator.LAST_PROVIDER_ATTRIBUTE)).thenReturn("github");

        listener.onEvent(event(EventType.LOGIN, "google"));

        verify(hinted, never()).setSingleAttribute(anyString(), anyString());
    }

    @Test
    void theHintedUserIsNotMarkedWhenTheyAreTheOneWhoSignedIn() {
        hintNames("person@example.test", user);
        when(user.getFirstAttribute(IdpDiscoveryAuthenticator.LAST_PROVIDER_ATTRIBUTE)).thenReturn("google");

        listener.onEvent(event(EventType.LOGIN, "google"));

        verify(user, never()).setSingleAttribute(IdpDiscoveryAuthenticator.WRONG_ACCOUNT_PROVIDER_ATTRIBUTE, "google");
    }

    @Test
    void aMarkIsNotWrittenAgain() {
        hintNames("person@example.test", hinted);
        when(hinted.getFirstAttribute(IdpDiscoveryAuthenticator.LAST_PROVIDER_ATTRIBUTE)).thenReturn("google");
        when(hinted.getFirstAttribute(IdpDiscoveryAuthenticator.WRONG_ACCOUNT_PROVIDER_ATTRIBUTE)).thenReturn("google");

        listener.onEvent(event(EventType.LOGIN, "google"));

        verify(hinted, never()).setSingleAttribute(anyString(), anyString());
    }

    @Test
    void theFactoryIsRegisteredUnderTheIdARealmEnables() {
        LastProviderEventListenerFactory factory = new LastProviderEventListenerFactory();

        assertEquals("idp-discovery", factory.getId());
        assertInstanceOf(LastProviderEventListener.class, factory.create(session));
    }
}
