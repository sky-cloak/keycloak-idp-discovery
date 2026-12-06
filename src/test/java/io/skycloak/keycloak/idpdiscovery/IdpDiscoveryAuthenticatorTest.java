package io.skycloak.keycloak.idpdiscovery;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertEquals;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.function.BiConsumer;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.resetcred.ResetCredentialChooseUser;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.sessions.AuthenticationSessionModel;

class IdpDiscoveryAuthenticatorTest {

    @Test
    void continuesWhenUserHasNoLinkedIdentityProviders() {
        IdpDiscoveryAuthenticator.LinkedIdentityProviderSelection selection =
                IdpDiscoveryAuthenticator.selectLinkedIdentityProvider(Stream.empty(), null);

        assertNull(selection.providerAlias());
        assertFalse(selection.ambiguous());
    }

    @Test
    void redirectsWhenUserHasExactlyOneLinkedIdentityProvider() {
        IdpDiscoveryAuthenticator.LinkedIdentityProviderSelection selection =
                IdpDiscoveryAuthenticator.selectLinkedIdentityProvider(
                        Stream.of(new FederatedIdentityModel("google", "external-id", "person@example.test")), null);

        assertEquals("google", selection.providerAlias());
        assertFalse(selection.ambiguous());
    }

    @Test
    void continuesWhenUserHasMoreThanOneLinkedIdentityProvider() {
        IdpDiscoveryAuthenticator.LinkedIdentityProviderSelection selection =
                IdpDiscoveryAuthenticator.selectLinkedIdentityProvider(Stream.of(
                        new FederatedIdentityModel("google", "google-id", "person@example.test"),
                        new FederatedIdentityModel("saml", "saml-id", "person@example.test")), null);

        assertNull(selection.providerAlias());
        assertTrue(selection.ambiguous());
    }

    @Test
    void fallsThroughInsteadOfLoopingWhenOnlyLinkedProviderIsTheOneJustBrokeredIn() {
        IdpDiscoveryAuthenticator.LinkedIdentityProviderSelection selection =
                IdpDiscoveryAuthenticator.selectLinkedIdentityProvider(
                        Stream.of(new FederatedIdentityModel("google", "external-id", "person@example.test")),
                        "google");

        assertNull(selection.providerAlias());
        assertFalse(selection.ambiguous());
    }

    @Test
    void redirectsToTheOtherProviderWhenExcludingTheOneJustBrokeredIn() {
        IdpDiscoveryAuthenticator.LinkedIdentityProviderSelection selection =
                IdpDiscoveryAuthenticator.selectLinkedIdentityProvider(Stream.of(
                        new FederatedIdentityModel("google", "google-id", "person@example.test"),
                        new FederatedIdentityModel("saml", "saml-id", "person@example.test")), "google");

        assertEquals("saml", selection.providerAlias());
        assertFalse(selection.ambiguous());
    }

    @Test
    void treatsAUserChosenOnTheForgotPasswordScreenAsUnresolved() {
        assertTrue(IdpDiscoveryAuthenticator.isResetPasswordUser("true"));
    }

    @Test
    void leavesAnOrdinaryPreSetUserAlone() {
        assertFalse(IdpDiscoveryAuthenticator.isResetPasswordUser(null));
        assertFalse(IdpDiscoveryAuthenticator.isResetPasswordUser("false"));
    }

    @SuppressWarnings("unchecked")
    private final BiConsumer<AuthenticationFlowContext, String> redirect = mock(BiConsumer.class);

    private final AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
    private final AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);
    private final KeycloakSession session = mock(KeycloakSession.class);
    private final UserProvider users = mock(UserProvider.class);
    private final RealmModel realm = mock(RealmModel.class);
    private final UserModel user = mock(UserModel.class);

    private IdpDiscoveryAuthenticator authenticatorWithHint(String hint, boolean userIsUsable,
            FederatedIdentityModel... identities) {
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(context.getSession()).thenReturn(session);
        when(context.getRealm()).thenReturn(realm);
        when(context.getUser()).thenReturn(user);
        when(session.users()).thenReturn(users);
        when(users.getFederatedIdentitiesStream(realm, user)).thenAnswer(call -> Stream.of(identities));
        when(authSession.getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM)).thenReturn(hint);
        IdpDiscoveryAuthenticator authenticator = spy(new IdpDiscoveryAuthenticator(session, redirect));
        doReturn(userIsUsable).when(authenticator).validateUser(any(), any());
        return authenticator;
    }

    @Test
    void aHintForAUserWithNoLinkedProviderGoesOnToTheNextStep() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint(" person@example.test ", true);

        assertTrue(authenticator.tryLoginHint(context));

        verify(authenticator).validateUser(any(), org.mockito.ArgumentMatchers.argThat(
                data -> List.of("person@example.test").equals(data.get("username"))));
        verify(context).success(PasswordCredentialModel.TYPE);
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void aHintForAUserWithOneLinkedProviderRedirectsToIt() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", true,
                new FederatedIdentityModel("google", "external-id", "person@example.test"));

        assertTrue(authenticator.tryLoginHint(context));

        verify(redirect).accept(context, "google");
        verify(context, never()).success(any(String.class));
    }

    @Test
    void aHintForAUserWithSeveralLinkedProvidersGoesOnToTheNextStep() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", true,
                new FederatedIdentityModel("google", "google-id", "person@example.test"),
                new FederatedIdentityModel("saml", "saml-id", "person@example.test"));

        assertTrue(authenticator.tryLoginHint(context));

        verify(context).success(PasswordCredentialModel.TYPE);
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void anUnknownOrDisabledUserLeavesTheUsernameFormToShow() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", false);

        assertFalse(authenticator.tryLoginHint(context));

        verify(context, never()).success(any(String.class));
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void aHintIsOnlyTriedOnce() {
        when(authSession.getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM)).thenReturn("person@example.test");

        assertEquals("person@example.test", IdpDiscoveryAuthenticator.takeLoginHint(authSession));
        verify(authSession).setAuthNote(IdpDiscoveryAuthenticator.LOGIN_HINT_TRIED_NOTE, "true");

        when(authSession.getAuthNote(IdpDiscoveryAuthenticator.LOGIN_HINT_TRIED_NOTE)).thenReturn("true");
        assertNull(IdpDiscoveryAuthenticator.takeLoginHint(authSession));
    }

    @Test
    void anAbsentOrBlankHintIsIgnored() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint(null, true);
        assertFalse(authenticator.tryLoginHint(context));

        when(authSession.getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM)).thenReturn("  ");
        assertFalse(authenticator.tryLoginHint(context));

        verify(authenticator, never()).validateUser(any(), any());
    }

    @Test
    void aUserAlreadySetByTheFlowIsNeverReplacedByTheHint() {
        // The pre-set user branch of authenticate() runs before the hint is looked at, so a
        // re-authentication keeps the loop guard and the hint is not consulted.
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("other@example.test", true,
                new FederatedIdentityModel("google", "external-id", "person@example.test"));
        when(authSession.getAuthNote(ResetCredentialChooseUser.RESET_CREDENTIAL_USER_CHOSEN)).thenReturn(null);

        authenticator.authenticate(context);

        verify(authenticator, never()).validateUser(any(), any());
        verify(authenticator, never()).tryLoginHint(any());
    }

    @Test
    void aUserChosenOnTheForgotPasswordScreenIsClearedBeforeTheHintIsTried() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", true);
        when(authSession.getAuthNote(ResetCredentialChooseUser.RESET_CREDENTIAL_USER_CHOSEN)).thenReturn("true");
        when(context.getUser()).thenReturn(null, user);

        authenticator.authenticate(context);

        verify(context).clearUser();
        verify(authSession).removeAuthNote(ResetCredentialChooseUser.RESET_CREDENTIAL_USER_CHOSEN);
        verify(authenticator).tryLoginHint(context);
        verify(context).success(PasswordCredentialModel.TYPE);
    }
}
