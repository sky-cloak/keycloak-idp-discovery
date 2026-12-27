package io.skycloak.keycloak.idpdiscovery;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertEquals;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.RETURNS_SELF;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.function.BiConsumer;
import java.util.stream.Stream;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.mockito.MockedStatic;
import org.keycloak.authentication.authenticators.broker.AbstractIdpAuthenticator;
import org.keycloak.authentication.authenticators.broker.util.PostBrokerLoginConstants;
import org.keycloak.authentication.authenticators.broker.util.SerializedBrokeredIdentityContext;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.common.Profile;
import org.keycloak.authentication.authenticators.resetcred.ResetCredentialChooseUser;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.models.credential.WebAuthnCredentialModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.services.ErrorPage;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;

class IdpDiscoveryAuthenticatorTest {

    @BeforeAll
    static void configureProfile() {
        if (Profile.getInstance() == null) {
            Profile.configure();
        }
    }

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
    private final KeycloakSession session = mock(KeycloakSession.class, org.mockito.Mockito.RETURNS_DEEP_STUBS);
    private final UserProvider users = mock(UserProvider.class);
    private final RealmModel realm = mock(RealmModel.class);
    private final UserModel user = mock(UserModel.class);
    private final SubjectCredentialManager credentials = mock(SubjectCredentialManager.class);

    private void userHasLocalCredentials(boolean password, boolean passkey) {
        when(user.credentialManager()).thenReturn(credentials);
        when(credentials.isConfiguredFor(PasswordCredentialModel.TYPE)).thenReturn(password);
        when(credentials.isConfiguredFor(WebAuthnCredentialModel.TYPE_PASSWORDLESS)).thenReturn(passkey);
    }

    private IdpDiscoveryAuthenticator authenticatorWithHint(String hint, boolean userIsUsable,
            FederatedIdentityModel... identities) {
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(context.getSession()).thenReturn(session);
        when(context.getRealm()).thenReturn(realm);
        when(context.getUser()).thenReturn(user);
        when(session.users()).thenReturn(users);
        when(realm.isLoginWithEmailAllowed()).thenReturn(true);
        when(user.isEnabled()).thenReturn(true);
        if (hint != null && userIsUsable) {
            when(users.getUserByEmail(realm, hint.trim())).thenReturn(user);
        }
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
    void aHintForAUserWithSeveralLinkedProvidersAndAPasswordGoesOnToTheNextStep() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", true,
                new FederatedIdentityModel("google", "google-id", "person@example.test"),
                new FederatedIdentityModel("saml", "saml-id", "person@example.test"));
        userHasLocalCredentials(true, false);

        assertTrue(authenticator.tryLoginHint(context));

        verify(context).success(PasswordCredentialModel.TYPE);
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void aHintForAUserWithSeveralLinkedProvidersAndAPasskeyGoesOnToTheNextStep() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", true,
                new FederatedIdentityModel("google", "google-id", "person@example.test"),
                new FederatedIdentityModel("saml", "saml-id", "person@example.test"));
        userHasLocalCredentials(false, true);

        assertTrue(authenticator.tryLoginHint(context));

        verify(context).success(PasswordCredentialModel.TYPE);
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void aHintForAUserWithSeveralLinkedProvidersAndNoLocalCredentialLeavesTheUsernameFormToShow() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", true,
                new FederatedIdentityModel("google", "google-id", "person@example.test"),
                new FederatedIdentityModel("saml", "saml-id", "person@example.test"));
        userHasLocalCredentials(false, false);

        assertFalse(authenticator.tryLoginHint(context));

        verifyNoUserWasSelectedOrCleared(authenticator);
        verify(context, never()).success(any(String.class));
        verify(context, never()).success();
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void aUserWithSeveralLinkedProvidersAndNoLocalCredentialGetsTheUsernameFormWithTheHintAndNoError() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", true,
                new FederatedIdentityModel("google", "google-id", "person@example.test"),
                new FederatedIdentityModel("saml", "saml-id", "person@example.test"));
        userHasLocalCredentials(false, false);
        noUserSelectedOnTheFlow();
        LoginFormsProvider form = mock(LoginFormsProvider.class, RETURNS_SELF);
        Response usernameForm = mock(Response.class);
        when(form.createLoginUsername()).thenReturn(usernameForm);
        when(context.form()).thenReturn(form);

        authenticator.authenticate(context);

        verify(context).challenge(usernameForm);
        verify(form).setFormData(argThat(data -> List.of("person@example.test").equals(data.get("username"))));
        verify(form, never()).setError(anyString(), any(Object[].class));
        verify(form, never()).setInfo(anyString(), any(Object[].class));
        verifyNoUserWasSelectedOrCleared(authenticator);
        verify(context, never()).success(any(String.class));
        verify(context, never()).success();
        verify(redirect, never()).accept(any(), anyString());
    }

    /**
     * The flow has no selected user, and the user must stay that way: Keycloak 26.8.3 keeps the
     * selected user for the rest of the authentication session, so a user chosen and then not wanted
     * could only be dropped by restarting the flow. These paths decide before selecting.
     */
    private void noUserSelectedOnTheFlow() {
        when(context.getUser()).thenReturn(null);
    }

    private void verifyNoUserWasSelectedOrCleared(IdpDiscoveryAuthenticator authenticator) {
        verify(authenticator, never()).validateUser(any(), any());
        verify(context, never()).setUser(any());
        verify(context, never()).clearUser();
        verify(context, never()).resetFlow();
    }

    /** Wires what Keycloak's enabled-user check needs to find {@code user} temporarily locked out. */
    private EventBuilder userIsLockedByBruteForce() {
        when(realm.isBruteForceProtected()).thenReturn(true);
        BruteForceProtector protector = mock(BruteForceProtector.class);
        when(protector.isTemporarilyDisabled(session, realm, user)).thenReturn(true);
        when(context.getProtector()).thenReturn(protector);
        return failedChecksAreWired();
    }

    private EventBuilder failedChecksAreWired() {
        AuthenticationExecutionModel execution = mock(AuthenticationExecutionModel.class);
        when(execution.getId()).thenReturn("execution-id");
        when(context.getExecution()).thenReturn(execution);
        EventBuilder event = mock(EventBuilder.class, RETURNS_SELF);
        when(context.getEvent()).thenReturn(event);
        return event;
    }

    private void submitUsername(String username) {
        HttpRequest request = mock(HttpRequest.class);
        MultivaluedMap<String, String> submitted = new MultivaluedHashMap<>();
        submitted.add("username", username);
        when(request.getDecodedFormParameters()).thenReturn(submitted);
        when(context.getHttpRequest()).thenReturn(request);
        when(users.getUserByEmail(realm, username)).thenReturn(user);
    }

    @Test
    void aSubmittedUsernameForAUserWithSeveralLinkedProvidersAndNoLocalCredentialShowsTheUsernameFormAgain() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint(null, true,
                new FederatedIdentityModel("google", "google-id", "person@example.test"),
                new FederatedIdentityModel("saml", "saml-id", "person@example.test"));
        userHasLocalCredentials(false, false);
        submitUsername("person@example.test");
        LoginFormsProvider form = mock(LoginFormsProvider.class, RETURNS_SELF);
        Response usernameForm = mock(Response.class);
        when(form.createLoginUsername()).thenReturn(usernameForm);
        when(context.form()).thenReturn(form);

        authenticator.action(context);

        verifyNoUserWasSelectedOrCleared(authenticator);
        verify(context).challenge(usernameForm);
        verify(form).setFormData(argThat(data -> List.of("person@example.test").equals(data.get("username"))));
        verify(form).setInfo(IdpDiscoveryAuthenticator.CHOOSE_PROVIDER_MESSAGE);
        verify(form, never()).setError(anyString(), any(Object[].class));
        verify(context, never()).success(any(String.class));
        verify(context, never()).success();
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void theChooseAProviderFormForTheSelectedUsersOwnUsernameIsRenderedWithoutThatUser() {
        // The signed-in user who must pick a provider types their own username on the re-authentication
        // form: it is rendered like the hint form, not with the selected user still on it.
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint(null, true,
                new FederatedIdentityModel("google", "google-id", "person@example.test"),
                new FederatedIdentityModel("saml", "saml-id", "person@example.test"));
        userHasLocalCredentials(false, false);
        submitUsername("person@example.test");
        LoginFormsProvider form = usernameFormShown();

        authenticator.action(context);

        verify(form).setUser(null);
        verify(form).setAuthContext(null);
        verify(authSession).removeAuthNote(IdpDiscoveryAuthenticator.USER_SET_BEFORE_USERNAME_PASSWORD_AUTH);
        verify(form).setInfo(IdpDiscoveryAuthenticator.CHOOSE_PROVIDER_MESSAGE);
        verify(context).challenge(any(Response.class));
        verifyNoUserWasSelectedOrCleared(authenticator);
    }

    @Test
    void theChooseAProviderFormWithNoSelectedUserIsLeftAsStockBuildsIt() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint(null, true,
                new FederatedIdentityModel("google", "google-id", "person@example.test"),
                new FederatedIdentityModel("saml", "saml-id", "person@example.test"));
        userHasLocalCredentials(false, false);
        noUserSelectedOnTheFlow();
        submitUsername("person@example.test");
        LoginFormsProvider form = usernameFormShown();

        authenticator.action(context);

        verify(form, never()).setUser(any());
        verify(form, never()).setAuthContext(any());
        verify(form).setInfo(IdpDiscoveryAuthenticator.CHOOSE_PROVIDER_MESSAGE);
    }

    @Test
    void aSubmittedUsernameForALockedUserWhoMustPickAProviderDoesNotShowTheChooseAProviderForm() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint(null, true,
                new FederatedIdentityModel("google", "google-id", "person@example.test"),
                new FederatedIdentityModel("saml", "saml-id", "person@example.test"));
        userHasLocalCredentials(false, false);
        noUserSelectedOnTheFlow();
        submitUsername("person@example.test");
        EventBuilder event = userIsLockedByBruteForce();
        LoginFormsProvider form = usernameFormShown();

        authenticator.action(context);

        verify(event).error(Errors.USER_TEMPORARILY_DISABLED);
        verify(context).forceChallenge(any(Response.class));
        verify(context, never()).challenge(any(Response.class));
        verify(form, never()).setInfo(anyString(), any(Object[].class));
        verifyNoUserWasSelectedOrCleared(authenticator);
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void aSubmittedUsernameForADisabledUserWhoMustPickAProviderDoesNotShowTheChooseAProviderForm() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint(null, true,
                new FederatedIdentityModel("google", "google-id", "person@example.test"),
                new FederatedIdentityModel("saml", "saml-id", "person@example.test"));
        userHasLocalCredentials(false, false);
        noUserSelectedOnTheFlow();
        submitUsername("person@example.test");
        when(user.isEnabled()).thenReturn(false);
        EventBuilder event = failedChecksAreWired();
        LoginFormsProvider form = usernameFormShown();

        authenticator.action(context);

        verify(event).error(Errors.USER_DISABLED);
        verify(context).forceChallenge(any(Response.class));
        verify(context, never()).challenge(any(Response.class));
        verify(form, never()).setInfo(anyString(), any(Object[].class));
        verifyNoUserWasSelectedOrCleared(authenticator);
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void aSubmittedUsernameForAUserWithSeveralLinkedProvidersAndAPasswordGoesOnToTheNextStep() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint(null, true,
                new FederatedIdentityModel("google", "google-id", "person@example.test"),
                new FederatedIdentityModel("saml", "saml-id", "person@example.test"));
        userHasLocalCredentials(true, false);
        submitUsername("person@example.test");

        authenticator.action(context);

        verify(context, never()).clearUser();
        verify(context).success(PasswordCredentialModel.TYPE);
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void aSubmittedUsernameForAUserWithOneLinkedProviderAndNoLocalCredentialRedirectsToIt() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint(null, true,
                new FederatedIdentityModel("google", "external-id", "person@example.test"));
        userHasLocalCredentials(false, false);
        submitUsername("person@example.test");

        authenticator.action(context);

        verify(redirect).accept(context, "google");
        verify(context, never()).clearUser();
    }

    @Test
    void aHintForAUserWithOneLinkedProviderAndNoLocalCredentialStillRedirectsToIt() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", true,
                new FederatedIdentityModel("google", "external-id", "person@example.test"));
        userHasLocalCredentials(false, false);

        assertTrue(authenticator.tryLoginHint(context));

        verify(redirect).accept(context, "google");
    }

    @Test
    void anUnknownOrDisabledUserLeavesTheUsernameFormToShow() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", false);

        assertFalse(authenticator.tryLoginHint(context));

        verify(authenticator, never()).validateUser(any(), any());
        verify(context, never()).success(any(String.class));
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void anUnknownUserGetsTheUsernameFormWithTheHintFilledInAndNoError() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", false);
        when(context.getUser()).thenReturn(null);
        LoginFormsProvider form = mock(LoginFormsProvider.class, RETURNS_SELF);
        Response usernameForm = mock(Response.class);
        when(form.createLoginUsername()).thenReturn(usernameForm);
        when(context.form()).thenReturn(form);

        authenticator.authenticate(context);

        verify(context).challenge(usernameForm);
        verify(form).setFormData(argThat(data -> List.of("person@example.test").equals(data.get("username"))));
        verify(form, never()).setError(anyString(), any(Object[].class));
        verify(context, never()).failureChallenge(any(), any());
        verify(context, never()).failure(any());
        verify(context, never()).success(any(String.class));
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void aDisabledUserGetsTheUsernameFormWithoutValidation() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", true);
        when(user.isEnabled()).thenReturn(false);

        assertFalse(authenticator.tryLoginHint(context));

        verify(authenticator, never()).validateUser(any(), any());
        verify(context, never()).success(any(String.class));
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void aBruteForceLockedUserIsNotLetThroughByTheHint() {
        IdpDiscoveryAuthenticator authenticator = new IdpDiscoveryAuthenticator(session, redirect);
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(context.getSession()).thenReturn(session);
        when(context.getRealm()).thenReturn(realm);
        when(session.users()).thenReturn(users);
        when(realm.isLoginWithEmailAllowed()).thenReturn(true);
        when(realm.isBruteForceProtected()).thenReturn(true);
        when(user.isEnabled()).thenReturn(true);
        when(users.getUserByEmail(realm, "person@example.test")).thenReturn(user);
        when(authSession.getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM)).thenReturn("person@example.test");
        BruteForceProtector protector = mock(BruteForceProtector.class);
        when(protector.isTemporarilyDisabled(session, realm, user)).thenReturn(true);
        when(protector.isPermanentlyLockedOut(session, realm, user)).thenReturn(true);
        when(context.getProtector()).thenReturn(protector);
        AuthenticationExecutionModel execution = mock(AuthenticationExecutionModel.class);
        when(execution.getId()).thenReturn("execution-id");
        when(context.getExecution()).thenReturn(execution);
        when(context.getEvent()).thenReturn(mock(EventBuilder.class, RETURNS_SELF));
        when(context.form()).thenReturn(mock(LoginFormsProvider.class, RETURNS_SELF));

        assertFalse(authenticator.tryLoginHint(context));

        verify(context, never()).setUser(any());
        verify(context, never()).success(any(String.class));
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void aHintIsOnlyTriedOnce() {
        when(authSession.getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM)).thenReturn("person@example.test");

        assertEquals("person@example.test", IdpDiscoveryAuthenticator.takeLoginHint(authSession));
        verify(authSession).setClientNote(IdpDiscoveryAuthenticator.LOGIN_HINT_TRIED_NOTE, "true");

        when(authSession.getClientNote(IdpDiscoveryAuthenticator.LOGIN_HINT_TRIED_NOTE)).thenReturn("true");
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
        when(authSession.getAuthNote(AbstractIdpAuthenticator.BROKERED_CONTEXT_NOTE)).thenReturn("{}");
        // The only linked provider is the one that just brokered this user in.
        SerializedBrokeredIdentityContext brokered = mock(SerializedBrokeredIdentityContext.class);
        BrokeredIdentityContext deserialized = mock(BrokeredIdentityContext.class);
        IdentityProviderModel idpConfig = new IdentityProviderModel();
        idpConfig.setAlias("google");
        when(brokered.deserialize(session, authSession)).thenReturn(deserialized);
        when(deserialized.getIdpConfig()).thenReturn(idpConfig);

        try (MockedStatic<SerializedBrokeredIdentityContext> serialized =
                mockStatic(SerializedBrokeredIdentityContext.class)) {
            serialized.when(() -> SerializedBrokeredIdentityContext.readFromAuthenticationSession(
                    authSession, AbstractIdpAuthenticator.BROKERED_CONTEXT_NOTE)).thenReturn(brokered);

            authenticator.authenticate(context);
        }

        verify(authenticator, never()).validateUser(any(), any());
        verify(authenticator, never()).tryLoginHint(any());
        verify(redirect, never()).accept(any(), anyString());
        verify(context).success();
    }

    private final UserModel ssoUser = mock(UserModel.class);

    /**
     * prompt=login with a live SSO session for another person: the cookie step sets the SSO user on
     * the flow, and the hint names someone else with several providers and no local credential.
     * That user stays selected for the whole authentication session.
     */
    private IdpDiscoveryAuthenticator ssoUserSetAndHintNamesSomeoneElse() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", true,
                new FederatedIdentityModel("google", "google-id", "person@example.test"),
                new FederatedIdentityModel("github", "github-id", "person@example.test"));
        userHasLocalCredentials(false, false);
        when(user.getId()).thenReturn("hinted-user");
        when(ssoUser.getId()).thenReturn("sso-user");
        when(users.getFederatedIdentitiesStream(realm, ssoUser)).thenAnswer(
                call -> Stream.of(new FederatedIdentityModel("google", "sso-google-id", "sso@example.test")));
        when(context.getUser()).thenReturn(ssoUser);
        return authenticator;
    }

    @Test
    void aHintForSomeoneElseIsNotSentToTheSsoUsersProvider() {
        IdpDiscoveryAuthenticator authenticator = ssoUserSetAndHintNamesSomeoneElse();
        LoginFormsProvider form = mock(LoginFormsProvider.class, RETURNS_SELF);
        Response usernameForm = mock(Response.class);
        when(form.createLoginUsername()).thenReturn(usernameForm);
        when(context.form()).thenReturn(form);

        authenticator.authenticate(context);

        verify(redirect, never()).accept(any(), anyString());
        verify(authenticator, never()).tryLoginHint(any());
        verify(context).challenge(usernameForm);
        verify(form).setFormData(argThat(data -> List.of("person@example.test").equals(data.get("username"))));
        verify(context, never()).success(any(String.class));
        verify(context, never()).success();
        verifyNoUserWasSelectedOrCleared(authenticator);
    }

    @Test
    void theFormForAHintAboutSomeoneElseIsRenderedWithoutTheSsoUser() {
        // Left with the selected user, Keycloak lists only that user's providers on the form, names
        // them on the page and limits the passkey prompt to their credentials.
        IdpDiscoveryAuthenticator authenticator = ssoUserSetAndHintNamesSomeoneElse();
        LoginFormsProvider form = usernameFormShown();

        authenticator.authenticate(context);

        verify(form).setUser(null);
        verify(form).setAuthContext(null);
        verify(authSession).removeAuthNote(IdpDiscoveryAuthenticator.USER_SET_BEFORE_USERNAME_PASSWORD_AUTH);
    }

    @Test
    void theFormForAHintAboutSomeoneElseListsTheirProvidersWhenTheRealmTurnedThatOn() {
        IdpDiscoveryAuthenticator authenticator = ssoUserSetAndHintNamesSomeoneElse();
        realmHasTheListener(true);
        when(user.getFirstAttribute(IdpDiscoveryAuthenticator.LAST_PROVIDER_ATTRIBUTE)).thenReturn("github");
        LoginFormsProvider form = usernameFormShown();

        authenticator.authenticate(context);

        verify(form).setAttribute(IdpDiscoveryAuthenticator.LINKED_PROVIDERS_FORM_ATTRIBUTE, List.of("google", "github"));
        // Even the remembered provider: the selected user cannot be replaced, so nobody is sent on.
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void theFormForAHintAboutSomeoneElseRecordsNoErrorAndForcesNoChallengeForALockedUser() {
        // The checks only decide whether to list the hinted user's providers: the error event and the
        // forced error challenge of the enabled-user check belong to a sign-in attempt, not to a form
        // that is shown regardless.
        IdpDiscoveryAuthenticator authenticator = ssoUserSetAndHintNamesSomeoneElse();
        realmHasTheListener(true);
        EventBuilder event = userIsLockedByBruteForce();
        LoginFormsProvider form = usernameFormShown();

        authenticator.authenticate(context);

        verify(context).challenge(any(Response.class));
        verify(context, never()).forceChallenge(any());
        verify(event, never()).error(anyString());
        verify(form, never()).setAttribute(org.mockito.ArgumentMatchers.eq(
                IdpDiscoveryAuthenticator.LINKED_PROVIDERS_FORM_ATTRIBUTE), any());
    }

    @Test
    void theFormForAHintAboutSomeoneElseListsTheirProvidersWithoutSideEffectsWhenBruteForceIsOnAndTheyAreNotLocked() {
        IdpDiscoveryAuthenticator authenticator = ssoUserSetAndHintNamesSomeoneElse();
        realmHasTheListener(true);
        when(realm.isBruteForceProtected()).thenReturn(true);
        BruteForceProtector protector = mock(BruteForceProtector.class);
        when(context.getProtector()).thenReturn(protector);
        EventBuilder event = failedChecksAreWired();
        LoginFormsProvider form = usernameFormShown();

        authenticator.authenticate(context);

        verify(form).setAttribute(IdpDiscoveryAuthenticator.LINKED_PROVIDERS_FORM_ATTRIBUTE, List.of("google", "github"));
        verify(context, never()).forceChallenge(any());
        verify(event, never()).error(anyString());
    }

    @Test
    void aUsernameForSomeoneElseThanTheSelectedUserShowsTheDifferentUserPage() {
        // The form shown for a hint about someone else, submitted: the selected user cannot be
        // replaced, and the answer is the page the theme gives a log-out button.
        IdpDiscoveryAuthenticator authenticator = ssoUserSetAndHintNamesSomeoneElse();
        when(ssoUser.getUsername()).thenReturn("sso-username");
        submitUsername("person@example.test");
        EventBuilder event = mock(EventBuilder.class, RETURNS_SELF);
        when(context.getEvent()).thenReturn(event);
        Response page = mock(Response.class);

        try (MockedStatic<ErrorPage> errorPage = mockStatic(ErrorPage.class)) {
            errorPage.when(() -> ErrorPage.error(session, authSession, Response.Status.BAD_REQUEST,
                    Messages.DIFFERENT_USER_AUTHENTICATED, "sso-username")).thenReturn(page);

            authenticator.action(context);
        }

        verify(event).error(Errors.DIFFERENT_USER_AUTHENTICATED);
        verify(context).forceChallenge(page);
        verifyNoUserWasSelectedOrCleared(authenticator);
        verify(context, never()).success(any(String.class));
        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void aUsernameForTheSelectedUserGoesOnAsBefore() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint(null, true);
        userHasLocalCredentials(true, false);
        submitUsername("person@example.test");

        authenticator.action(context);

        verify(context).success(PasswordCredentialModel.TYPE);
        verify(context, never()).forceChallenge(any());
    }

    @Test
    void aUserBrokeredInByPostBrokerLoginIsNeverReplacedByTheHint() {
        IdpDiscoveryAuthenticator authenticator = ssoUserSetAndHintNamesSomeoneElse();
        when(authSession.getAuthNote(PostBrokerLoginConstants.PBL_BROKERED_IDENTITY_CONTEXT)).thenReturn("{}");

        authenticator.authenticate(context);

        verify(context, never()).clearUser();
        verify(authenticator, never()).tryLoginHint(any());
        verify(redirect).accept(context, "google");
    }

    private LoginFormsProvider usernameFormShown() {
        LoginFormsProvider form = mock(LoginFormsProvider.class, RETURNS_SELF);
        when(form.createLoginUsername()).thenReturn(mock(Response.class));
        when(context.form()).thenReturn(form);
        return form;
    }

    @Test
    void aHintMatchingNoUserIsNotSentToTheSsoUsersProvider() {
        IdpDiscoveryAuthenticator authenticator = ssoUserSetAndHintNamesSomeoneElse();
        when(users.getUserByEmail(realm, "person@example.test")).thenReturn(null);
        LoginFormsProvider form = usernameFormShown();

        authenticator.authenticate(context);

        verifyNoUserWasSelectedOrCleared(authenticator);
        verify(redirect, never()).accept(any(), anyString());
        verify(form).setFormData(argThat(data -> List.of("person@example.test").equals(data.get("username"))));
        verify(context, never()).success();
    }

    @Test
    void aRestartedFlowWithTheHintAlreadyTriedStillShowsTheUsernameForm() {
        IdpDiscoveryAuthenticator authenticator = ssoUserSetAndHintNamesSomeoneElse();
        when(authSession.getClientNote(IdpDiscoveryAuthenticator.LOGIN_HINT_TRIED_NOTE)).thenReturn("true");
        LoginFormsProvider form = usernameFormShown();

        authenticator.authenticate(context);

        verifyNoUserWasSelectedOrCleared(authenticator);
        verify(redirect, never()).accept(any(), anyString());
        verify(form).setFormData(argThat(data -> List.of("person@example.test").equals(data.get("username"))));
        verify(context, never()).success();
    }

    @Test
    void aUserBrokeredInByFirstBrokerLoginIsNeverReplacedByTheHint() {
        IdpDiscoveryAuthenticator authenticator = ssoUserSetAndHintNamesSomeoneElse();
        when(authSession.getAuthNote(AbstractIdpAuthenticator.BROKERED_CONTEXT_NOTE)).thenReturn("{}");

        try (MockedStatic<SerializedBrokeredIdentityContext> serialized =
                mockStatic(SerializedBrokeredIdentityContext.class)) {
            authenticator.authenticate(context);
        }

        verify(context, never()).clearUser();
        verify(authenticator, never()).tryLoginHint(any());
        verify(redirect).accept(context, "google");
    }

    @Test
    void aHintEqualToTheSsoUsersEmailIsTheSameUserEvenWithoutEmailLogin() {
        IdpDiscoveryAuthenticator authenticator = ssoUserSetAndHintNamesSomeoneElse();
        when(realm.isLoginWithEmailAllowed()).thenReturn(false);
        when(ssoUser.getUsername()).thenReturn("sso-username");
        when(ssoUser.getEmail()).thenReturn("Person@Example.test");

        authenticator.authenticate(context);

        verify(context, never()).clearUser();
        verify(authenticator, never()).tryLoginHint(any());
        verify(redirect).accept(context, "google");
    }

    @Test
    void aHintForTheSsoUserKeepsTheRedirectToTheirProvider() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", true,
                new FederatedIdentityModel("google", "external-id", "person@example.test"));
        when(user.getId()).thenReturn("same-user");

        authenticator.authenticate(context);

        verify(redirect).accept(context, "google");
        verify(authenticator, never()).tryLoginHint(any());
        verify(context, never()).clearUser();
    }

    @Test
    void aUserChosenOnTheForgotPasswordScreenRestartsTheFlowBeforeAnythingElse() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", true);
        when(authSession.getAuthNote(ResetCredentialChooseUser.RESET_CREDENTIAL_USER_CHOSEN)).thenReturn("true");

        authenticator.authenticate(context);

        // The note goes first: were it to survive the restart, this step would restart the flow again.
        org.mockito.InOrder order = org.mockito.Mockito.inOrder(authSession, context);
        order.verify(authSession).removeAuthNote(ResetCredentialChooseUser.RESET_CREDENTIAL_USER_CHOSEN);
        order.verify(context).resetFlow();
        verify(context, never()).clearUser();
        verify(authenticator, never()).tryLoginHint(any());
        verify(redirect, never()).accept(any(), anyString());
        verify(context, never()).success();
        verify(context, never()).success(any(String.class));
        verify(context, never()).challenge(any());
    }

    // Remembered provider: a hinted user with several linked providers and no local credential.

    private IdpDiscoveryAuthenticator hintForUserWithGoogleAndGithubAndNoCredential(String lastProvider) {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", true,
                new FederatedIdentityModel("google", "google-id", "person@example.test"),
                new FederatedIdentityModel("github", "github-id", "person@example.test"));
        userHasLocalCredentials(false, false);
        when(user.getFirstAttribute(IdpDiscoveryAuthenticator.LAST_PROVIDER_ATTRIBUTE)).thenReturn(lastProvider);
        realmHasTheListener(true);
        return authenticator;
    }

    private void realmHasTheListener(boolean enabled) {
        when(realm.getEventsListenersStream()).thenAnswer(call -> enabled
                ? Stream.of("jboss-logging", LastProviderEventListenerFactory.PROVIDER_ID)
                : Stream.of("jboss-logging"));
    }

    private void promptLogin() {
        prompt(OIDCLoginProtocol.PROMPT_VALUE_LOGIN);
    }

    /** {@code value}: the request's {@code prompt} parameter, a space-separated list. */
    private void prompt(String value) {
        when(authSession.getClientNote(OIDCLoginProtocol.PROMPT_PARAM)).thenReturn(value);
    }

    /** The remembered provider was tried and the person is back on the username step. */
    private void backFromTheRememberedProvider(String alias) {
        when(authSession.getClientNote(IdpDiscoveryAuthenticator.LOGIN_HINT_TRIED_NOTE)).thenReturn("true");
        when(authSession.getClientNote(IdpDiscoveryAuthenticator.REMEMBERED_REDIRECT_NOTE)).thenReturn(alias);
        when(user.getId()).thenReturn("hinted-user");
    }

    private void wrongAccountCameFrom(String alias) {
        when(user.getFirstAttribute(IdpDiscoveryAuthenticator.WRONG_ACCOUNT_PROVIDER_ATTRIBUTE)).thenReturn(alias);
    }

    @Test
    void aHintedUserIsSentToTheLinkedProviderTheyLastSignedInWith() {
        IdpDiscoveryAuthenticator authenticator = hintForUserWithGoogleAndGithubAndNoCredential("github");

        assertTrue(authenticator.tryLoginHint(context));

        verify(redirect).accept(context, "github");
        verify(authSession).setClientNote(IdpDiscoveryAuthenticator.REMEMBERED_REDIRECT_NOTE, "github");
        // Never selected, so coming back from the provider (an error, a cancel) shows the form
        // instead of continuing this user to a password step they cannot pass.
        verifyNoUserWasSelectedOrCleared(authenticator);
        verify(context, never()).success(any(String.class));
    }

    @Test
    void aLockedHintedUserIsNotSentToTheRememberedProvider() {
        IdpDiscoveryAuthenticator authenticator = hintForUserWithGoogleAndGithubAndNoCredential("github");
        userIsLockedByBruteForce();
        usernameFormShown();

        assertFalse(authenticator.tryLoginHint(context));

        verify(redirect, never()).accept(any(), anyString());
        verify(authSession, never()).setClientNote(
                org.mockito.ArgumentMatchers.eq(IdpDiscoveryAuthenticator.REMEMBERED_REDIRECT_NOTE), anyString());
        verifyNoUserWasSelectedOrCleared(authenticator);
        verify(context, never()).success(any(String.class));
    }

    @Test
    void aRememberedProviderThatIsNoLongerLinkedIsIgnored() {
        IdpDiscoveryAuthenticator authenticator = hintForUserWithGoogleAndGithubAndNoCredential("microsoft");

        assertFalse(authenticator.tryLoginHint(context));

        verify(redirect, never()).accept(any(), anyString());
        verifyNoUserWasSelectedOrCleared(authenticator);
    }

    @Test
    void withoutARememberedProviderTheFormListsTheUsersLinkedProviders() {
        IdpDiscoveryAuthenticator authenticator = hintForUserWithGoogleAndGithubAndNoCredential(null);
        noUserSelectedOnTheFlow();
        LoginFormsProvider form = usernameFormShown();

        authenticator.authenticate(context);

        verify(redirect, never()).accept(any(), anyString());
        verify(form).setAttribute(IdpDiscoveryAuthenticator.LINKED_PROVIDERS_FORM_ATTRIBUTE, List.of("google", "github"));
        verify(form).setFormData(argThat(data -> List.of("person@example.test").equals(data.get("username"))));
    }

    @Test
    void anUnknownUserGetsNoLinkedProviderList() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint("person@example.test", false);
        when(context.getUser()).thenReturn(null);
        LoginFormsProvider form = usernameFormShown();

        authenticator.authenticate(context);

        verify(form, never()).setAttribute(org.mockito.ArgumentMatchers.eq(
                IdpDiscoveryAuthenticator.LINKED_PROVIDERS_FORM_ATTRIBUTE), any());
    }

    @Test
    void promptLoginDoesNotResendToTheProviderThatReturnedTheWrongAccount() {
        IdpDiscoveryAuthenticator authenticator = hintForUserWithGoogleAndGithubAndNoCredential("google");
        promptLogin();
        wrongAccountCameFrom("google");
        noUserSelectedOnTheFlow();
        LoginFormsProvider form = usernameFormShown();

        authenticator.authenticate(context);

        verify(redirect, never()).accept(any(), anyString());
        verify(form).setAttribute(IdpDiscoveryAuthenticator.LINKED_PROVIDERS_FORM_ATTRIBUTE, List.of("google", "github"));
    }

    @Test
    void promptLoginStillUsesARememberedProviderThatDidNotReturnTheWrongAccount() {
        IdpDiscoveryAuthenticator authenticator = hintForUserWithGoogleAndGithubAndNoCredential("google");
        promptLogin();
        wrongAccountCameFrom("github");

        assertTrue(authenticator.tryLoginHint(context));

        verify(redirect).accept(context, "google");
    }

    @Test
    void aPromptListThatIncludesLoginDoesNotResendToTheProviderThatReturnedTheWrongAccount() {
        IdpDiscoveryAuthenticator authenticator = hintForUserWithGoogleAndGithubAndNoCredential("google");
        prompt("consent login");
        wrongAccountCameFrom("google");
        noUserSelectedOnTheFlow();
        usernameFormShown();

        authenticator.authenticate(context);

        verify(redirect, never()).accept(any(), anyString());
    }

    @Test
    void aPromptWithoutLoginDoesNotBlockTheRememberedProvider() {
        IdpDiscoveryAuthenticator authenticator = hintForUserWithGoogleAndGithubAndNoCredential("google");
        prompt("consent");
        wrongAccountCameFrom("google");

        assertTrue(authenticator.tryLoginHint(context));

        verify(redirect).accept(context, "google");
    }

    @Test
    void withoutPromptLoginAWrongAccountMarkDoesNotBlockTheRememberedProvider() {
        IdpDiscoveryAuthenticator authenticator = hintForUserWithGoogleAndGithubAndNoCredential("google");
        wrongAccountCameFrom("google");

        assertTrue(authenticator.tryLoginHint(context));

        verify(redirect).accept(context, "google");
    }

    @Test
    void theRememberedProviderIsTriedOncePerAuthenticationSession() {
        // Back on this step after the remembered provider (cancelled, failed, wrong account):
        // the hint was already tried, so the person gets the username form to pick another.
        IdpDiscoveryAuthenticator authenticator = hintForUserWithGoogleAndGithubAndNoCredential("google");
        when(authSession.getClientNote(IdpDiscoveryAuthenticator.LOGIN_HINT_TRIED_NOTE)).thenReturn("true");
        when(context.getUser()).thenReturn(null);
        LoginFormsProvider form = usernameFormShown();

        authenticator.authenticate(context);

        verify(redirect, never()).accept(any(), anyString());
        verify(form).setFormData(argThat(data -> List.of("person@example.test").equals(data.get("username"))));
    }

    @Test
    void aUsernameForSomeoneElseTypedAfterTheRememberedProviderEndsThatRedirect() {
        // Back from the remembered provider, the person types another account that has that same
        // provider as its only one: signing in there is their choice, not a wrong account.
        IdpDiscoveryAuthenticator authenticator = hintForUserWithGoogleAndGithubAndNoCredential("github");
        backFromTheRememberedProvider("github");
        UserModel other = mock(UserModel.class);
        when(other.getId()).thenReturn("other-user");
        when(users.getFederatedIdentitiesStream(realm, other)).thenAnswer(
                call -> Stream.of(new FederatedIdentityModel("github", "other-github-id", "other@example.test")));
        submitUsername("other@example.test");
        when(users.getUserByEmail(realm, "other@example.test")).thenReturn(other);
        // Nobody is selected until the typed username is validated.
        when(context.getUser()).thenReturn(null, other);

        authenticator.action(context);

        InOrder order = inOrder(authSession, redirect);
        order.verify(authSession).removeClientNote(IdpDiscoveryAuthenticator.REMEMBERED_REDIRECT_NOTE);
        order.verify(redirect).accept(context, "github");
    }

    @Test
    void aUsernameForTheHintedUserTypedAfterTheRememberedProviderKeepsThatRedirect() {
        IdpDiscoveryAuthenticator authenticator = hintForUserWithGoogleAndGithubAndNoCredential("github");
        backFromTheRememberedProvider("github");
        noUserSelectedOnTheFlow();
        submitUsername("person@example.test");
        LoginFormsProvider form = usernameFormShown();

        authenticator.action(context);

        verify(form).setInfo(IdpDiscoveryAuthenticator.CHOOSE_PROVIDER_MESSAGE);
        verify(authSession, never()).removeClientNote(IdpDiscoveryAuthenticator.REMEMBERED_REDIRECT_NOTE);
    }

    @Test
    void aTypedUsernameLeavesASessionThatWasNeverSentToARememberedProviderAlone() {
        IdpDiscoveryAuthenticator authenticator = authenticatorWithHint(null, true,
                new FederatedIdentityModel("google", "external-id", "person@example.test"));
        userHasLocalCredentials(false, false);
        submitUsername("person@example.test");

        authenticator.action(context);

        verify(redirect).accept(context, "google");
        verify(authSession, never()).removeClientNote(anyString());
    }

    @Test
    void aRememberedProviderIsNotUsedForAUserWithAPassword() {
        IdpDiscoveryAuthenticator authenticator = hintForUserWithGoogleAndGithubAndNoCredential("github");
        userHasLocalCredentials(true, false);

        assertTrue(authenticator.tryLoginHint(context));

        verify(redirect, never()).accept(any(), anyString());
        verify(context).success(PasswordCredentialModel.TYPE);
    }

    @Test
    void withoutTheListenerOnTheRealmNothingRememberedIsUsedAndNoListIsShown() {
        IdpDiscoveryAuthenticator authenticator = hintForUserWithGoogleAndGithubAndNoCredential("github");
        realmHasTheListener(false);
        noUserSelectedOnTheFlow();
        LoginFormsProvider form = usernameFormShown();

        authenticator.authenticate(context);

        verify(redirect, never()).accept(any(), anyString());
        verify(form, never()).setAttribute(org.mockito.ArgumentMatchers.eq(
                IdpDiscoveryAuthenticator.LINKED_PROVIDERS_FORM_ATTRIBUTE), any());
        verify(form).setFormData(argThat(data -> List.of("person@example.test").equals(data.get("username"))));
    }
}
