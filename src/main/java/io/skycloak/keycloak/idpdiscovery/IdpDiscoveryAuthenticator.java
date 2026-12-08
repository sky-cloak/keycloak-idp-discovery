package io.skycloak.keycloak.idpdiscovery;

import java.util.List;
import java.util.function.BiConsumer;
import java.util.stream.Stream;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

import org.jboss.logging.Logger;
import org.keycloak.WebAuthnConstants;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.broker.AbstractIdpAuthenticator;
import org.keycloak.authentication.authenticators.broker.util.PostBrokerLoginConstants;
import org.keycloak.authentication.authenticators.broker.util.SerializedBrokeredIdentityContext;
import org.keycloak.authentication.authenticators.browser.IdentityProviderAuthenticator;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordForm;
import org.keycloak.authentication.authenticators.resetcred.ResetCredentialChooseUser;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.models.credential.WebAuthnCredentialModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * The username-only half of a split browser flow, with a redirect for users
 * linked to exactly one external identity provider. A {@code login_hint} on the
 * first request is treated as the submitted username.
 */
public final class IdpDiscoveryAuthenticator extends UsernamePasswordForm {

    private static final Logger LOG = Logger.getLogger(IdpDiscoveryAuthenticator.class);

    private static final IdpRedirector IDP_REDIRECTOR = new IdpRedirector();

    /**
     * Client note set once the login hint of this authentication session has been tried. It is a
     * client note, not an auth note, because Keycloak clears auth notes when the flow is restarted
     * and the hint would then be replayed.
     */
    static final String LOGIN_HINT_TRIED_NOTE = "idp-discovery.login-hint-tried";

    /**
     * Shown when a submitted username belongs to a user who must pick a provider. Keycloak shows a
     * message whose key is missing from the theme as the text itself, so this reads the same in any
     * theme; a theme can localize it by defining this exact key.
     */
    static final String CHOOSE_PROVIDER_MESSAGE =
            "This account signs in with a linked provider. Choose one of the options below.";

    /** User attribute holding the alias of the linked provider the user last signed in with. */
    static final String LAST_PROVIDER_ATTRIBUTE = "idp-discovery.last-provider";

    /**
     * User attribute holding the alias of a provider that, sent this user's way by a login hint,
     * signed someone else in. A {@code prompt=login} retry is not sent back to it.
     */
    static final String WRONG_ACCOUNT_PROVIDER_ATTRIBUTE = "idp-discovery.wrong-account-provider";

    /**
     * Client note naming the provider this authentication session was sent to as the remembered
     * one. Only such a session can mark a wrong account (see {@link LastProviderEventListener}).
     */
    static final String REMEMBERED_REDIRECT_NOTE = "idp-discovery.remembered-redirect";

    /** Form attribute listing the aliases of the hinted user's linked providers, for the theme. */
    static final String LINKED_PROVIDERS_FORM_ATTRIBUTE = "linkedIdentityProviders";

    private final BiConsumer<AuthenticationFlowContext, String> idpRedirect;

    /** Set when the hinted user must pick a provider, and listed on the form shown in this request. */
    private List<String> hintedUserProviders;

    public IdpDiscoveryAuthenticator(KeycloakSession session) {
        this(session, IDP_REDIRECTOR::redirectTo);
    }

    IdpDiscoveryAuthenticator(KeycloakSession session, BiConsumer<AuthenticationFlowContext, String> idpRedirect) {
        super(session);
        this.idpRedirect = idpRedirect;
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        clearUserIfComingFromResetPassword(context);

        if (context.getUser() != null) {
            if (!isBrokeredIn(context) && hintNamesAnotherUser(context)) {
                // The cookie step set the signed-in user (prompt=login or max_age), but the
                // hint names someone else: that user's provider is the wrong place to send
                // this person. Drop it and treat the hint as typed. Checked on every pass, so
                // a restarted flow (hint already tried) gets the username form, not a redirect.
                context.clearUser();
            } else {
                // A pre-set context user here almost always means we're continuing right
                // after that same user brokered in via an IdP (post-broker-login, or a
                // step-up re-auth in the same session). Redirecting straight back to it
                // would loop. Stock UsernameForm.authenticate() guards this exact case by
                // filtering the just-used IdP (BROKERED_CONTEXT_NOTE) out of the user's
                // linked-broker set before deciding whether to short-circuit; mirror that
                // here before picking a redirect target.
                redirectOrContinue(context, false, brokeredIdpAlias(context));
                return;
            }
        }

        if (tryLoginHint(context)) {
            return;
        }

        // UsernamePasswordForm supplies the stock login-hint, remember-me, and
        // conditional-passkey setup. challenge(...) below changes only its
        // rendered template to the stock username-only template.
        super.authenticate(context);
    }

    /**
     * Treats a {@code login_hint} on the first request as the submitted username. It goes
     * through the same {@code validateUser} as the form, so brute-force and enabled-user
     * checks apply. An unknown or disabled user is detected before the validation runs, so no
     * error is prepared for the form: the flow shows the username form with the hint filled in.
     * The same goes for a user who would be left at a password step with nothing to check (see
     * {@link #mustChooseAProvider}).
     *
     * @return {@code true} when the hint resolved a user and the flow has been advanced
     */
    boolean tryLoginHint(AuthenticationFlowContext context) {
        String loginHint = takeLoginHint(context.getAuthenticationSession());
        if (loginHint == null) {
            return false;
        }

        UserModel hinted = findHintedUser(context, loginHint);
        if (hinted == null || !hinted.isEnabled()) {
            return false;
        }

        MultivaluedMap<String, String> formData = new MultivaluedHashMap<>();
        formData.add(AuthenticationManager.FORM_USERNAME, loginHint);
        if (!validateUser(context, formData)) {
            return false;
        }

        List<String> linked = linkedAliases(context.getSession(), context.getRealm(), context.getUser());
        LinkedIdentityProviderSelection selection = selectLinkedIdentityProvider(linked, null);
        if (mustChooseAProvider(context.getUser(), selection)) {
            // Both the remembered provider and the provider list are opt-in: a realm turns them on
            // by adding the event listener.
            if (!listenerEnabled(context.getRealm())) {
                context.clearUser();
                return false;
            }
            String remembered = rememberedProvider(context, linked);
            if (remembered != null) {
                // Tried at most once per authentication session, like the hint itself. The user is
                // cleared first: back on this step (the provider failed or was cancelled) the hint
                // is spent and the person gets the form to pick another, rather than going on as
                // this user to a password step they cannot pass.
                context.clearUser();
                context.getAuthenticationSession().setClientNote(REMEMBERED_REDIRECT_NOTE, remembered);
                idpRedirect.accept(context, remembered);
                return true;
            }
            hintedUserProviders = linked;
            context.clearUser();
            return false;
        }

        advance(context, true, selection);
        return true;
    }

    /**
     * The linked provider the flow user last signed in with, if it is still linked. Not offered on a
     * {@code prompt=login} request when that provider is the one that last signed someone else in
     * for this user's hint: a client that got the wrong account retries with {@code prompt=login},
     * and sending it back would return the same wrong account.
     */
    private static String rememberedProvider(AuthenticationFlowContext context, List<String> linked) {
        UserModel user = context.getUser();
        String last = user.getFirstAttribute(LAST_PROVIDER_ATTRIBUTE);
        if (last == null || !linked.contains(last)) {
            return null;
        }
        String prompt = context.getAuthenticationSession().getClientNote(OIDCLoginProtocol.PROMPT_PARAM);
        boolean promptLogin = prompt != null
                && List.of(prompt.trim().split("\\s+")).contains(OIDCLoginProtocol.PROMPT_VALUE_LOGIN);
        if (promptLogin && last.equals(user.getFirstAttribute(WRONG_ACCOUNT_PROVIDER_ATTRIBUTE))) {
            return null;
        }
        return last;
    }

    private static boolean listenerEnabled(RealmModel realm) {
        try (Stream<String> listeners = realm.getEventsListenersStream()) {
            return listeners.anyMatch(LastProviderEventListenerFactory.PROVIDER_ID::equals);
        }
    }

    private static List<String> linkedAliases(KeycloakSession session, RealmModel realm, UserModel user) {
        try (Stream<FederatedIdentityModel> identities = session.users().getFederatedIdentitiesStream(realm, user)) {
            return identities.map(FederatedIdentityModel::getIdentityProvider).toList();
        }
    }

    /**
     * A user with several linked providers and no local password or passkey would reach a password
     * step with nothing to check. They are kept on the username form instead, which lists the
     * realm's providers, so the person picks their provider.
     */
    private static boolean mustChooseAProvider(UserModel user, LinkedIdentityProviderSelection selection) {
        if (!selection.ambiguous()) {
            return false;
        }
        SubjectCredentialManager credentials = user.credentialManager();
        return !credentials.isConfiguredFor(PasswordCredentialModel.TYPE)
                && !credentials.isConfiguredFor(WebAuthnCredentialModel.TYPE_PASSWORDLESS);
    }

    /** Whether the flow user came from first broker login or post broker login, not the cookie step. */
    private static boolean isBrokeredIn(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        return authSession.getAuthNote(AbstractIdpAuthenticator.BROKERED_CONTEXT_NOTE) != null
                || authSession.getAuthNote(PostBrokerLoginConstants.PBL_BROKERED_IDENTITY_CONTEXT) != null;
    }

    /**
     * Whether the {@code login_hint} names a user other than the one already set on the flow. A hint
     * equal to that user's username or email is the same user, whatever the realm's email-login
     * setting; any other hint, including one that matches no user, names someone else. Does not
     * mark the hint as tried.
     */
    private static boolean hintNamesAnotherUser(AuthenticationFlowContext context) {
        String loginHint = context.getAuthenticationSession().getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM);
        if (loginHint == null || loginHint.isBlank()) {
            return false;
        }
        String hint = loginHint.trim();
        UserModel current = context.getUser();
        if (hint.equalsIgnoreCase(current.getUsername()) || hint.equalsIgnoreCase(current.getEmail())) {
            return false;
        }
        UserModel hinted = findHintedUser(context, hint);
        return hinted == null || !hinted.getId().equals(current.getId());
    }

    private static UserModel findHintedUser(AuthenticationFlowContext context, String loginHint) {
        return findHintedUser(context.getSession(), context.getRealm(), loginHint);
    }

    /** Looks the hint up as an email address (when the realm allows it) and then as a username. */
    static UserModel findHintedUser(KeycloakSession session, RealmModel realm, String loginHint) {
        UserProvider users = session.users();
        UserModel user = null;
        if (realm.isLoginWithEmailAllowed() && loginHint.indexOf('@') >= 0) {
            user = users.getUserByEmail(realm, loginHint);
        }
        return user != null ? user : users.getUserByUsername(realm, loginHint);
    }

    /**
     * Returns the trimmed login hint the first time it is asked for in an authentication
     * session, and null afterwards, so that going back to this step never replays it.
     */
    static String takeLoginHint(AuthenticationSessionModel authSession) {
        String loginHint = authSession.getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM);
        if (loginHint == null || loginHint.isBlank() || authSession.getClientNote(LOGIN_HINT_TRIED_NOTE) != null) {
            return null;
        }
        authSession.setClientNote(LOGIN_HINT_TRIED_NOTE, "true");
        authSession.removeAuthNote(USER_SET_BEFORE_USERNAME_PASSWORD_AUTH);
        return loginHint.trim();
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
        if (formData.containsKey("cancel")) {
            context.cancelLogin();
            return;
        }

        // This is the same passkey submission branch used by UsernamePasswordForm
        // (and therefore UsernameForm) in Keycloak 26.8.2.
        if (webauthnAuth != null && webauthnAuth.isPasskeysEnabled()
                && (formData.containsKey(WebAuthnConstants.AUTHENTICATOR_DATA)
                || formData.containsKey(WebAuthnConstants.ERROR))) {
            webauthnAuth.action(context);
            return;
        }

        // validateUser is inherited from AbstractUsernameFormAuthenticator. It
        // preserves stock username/email lookup, brute-force, enabled-user, and
        // remember-me handling before it sets the resolved context user.
        if (!validateUser(context, formData)) {
            return;
        }

        LinkedIdentityProviderSelection selection =
                linkedIdentityProviderSelection(context.getSession(), context.getRealm(), context.getUser(), null);
        if (mustChooseAProvider(context.getUser(), selection)) {
            context.clearUser();
            context.challenge(usernameForm(context, formData, CHOOSE_PROVIDER_MESSAGE));
            return;
        }

        advance(context, true, selection);
    }

    @Override
    protected Response challenge(AuthenticationFlowContext context, MultivaluedMap<String, String> formData) {
        if (hintedUserProviders != null) {
            context.form().setAttribute(LINKED_PROVIDERS_FORM_ATTRIBUTE, hintedUserProviders);
        }
        return usernameForm(context, formData, null);
    }

    private static Response usernameForm(AuthenticationFlowContext context, MultivaluedMap<String, String> formData,
            String info) {
        LoginFormsProvider forms = context.form();
        if (!formData.isEmpty()) {
            forms.setFormData(formData);
        }
        if (info != null) {
            forms.setInfo(info);
        }
        return forms.createLoginUsername();
    }

    @Override
    protected Response createLoginForm(LoginFormsProvider form) {
        return form.createLoginUsername();
    }

    @Override
    protected String getDefaultChallengeMessage(AuthenticationFlowContext context) {
        return context.getRealm().isLoginWithEmailAllowed()
                ? Messages.INVALID_USERNAME_OR_EMAIL
                : Messages.INVALID_USERNAME;
    }

    /**
     * A user picked on the unauthenticated "forgot password" screen must not be
     * inherited by the login step as an already-resolved identity. Keycloak 26.7.x
     * added this same clear at the top of {@code UsernamePasswordForm.authenticate},
     * where it is private; because this class short-circuits on a pre-set user
     * before delegating to {@code super}, that guard would otherwise never run on
     * the branch that skips the username form.
     */
    private static void clearUserIfComingFromResetPassword(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        if (!isResetPasswordUser(authSession.getAuthNote(ResetCredentialChooseUser.RESET_CREDENTIAL_USER_CHOSEN))) {
            return;
        }
        context.clearUser();
        authSession.removeAuthNote(ResetCredentialChooseUser.RESET_CREDENTIAL_USER_CHOSEN);
    }

    /** Split out from {@link #clearUserIfComingFromResetPassword} so it is unit-testable. */
    static boolean isResetPasswordUser(String authNoteValue) {
        return "true".equals(authNoteValue);
    }

    private void redirectOrContinue(AuthenticationFlowContext context, boolean resolvedFromForm, String excludedIdpAlias) {
        advance(context, resolvedFromForm, linkedIdentityProviderSelection(
                context.getSession(), context.getRealm(), context.getUser(), excludedIdpAlias));
    }

    private void advance(AuthenticationFlowContext context, boolean resolvedFromForm,
            LinkedIdentityProviderSelection selection) {
        if (selection.providerAlias() != null) {
            idpRedirect.accept(context, selection.providerAlias());
            return;
        }
        if (selection.ambiguous()) {
            LOG.debugf("User %s has more than one linked identity provider; continuing the browser flow",
                    context.getUser().getId());
        }

        // UsernameForm inherits UsernamePasswordForm.action(), whose successful
        // form path calls success with the password credential category.
        if (resolvedFromForm) {
            context.success(PasswordCredentialModel.TYPE);
        } else {
            context.success();
        }
    }

    /**
     * Selects a redirect target from a user's linked identity providers, excluding
     * {@code excludedIdpAlias} (the IdP that just brokered this user in, if any) so
     * the re-authentication path can't loop back to where it came from. Mirrors
     * {@code UsernameForm.hasLinkedBrokers()}'s filtering, adapted to also pick the
     * one remaining candidate when exactly one survives the filter.
     */
    static LinkedIdentityProviderSelection selectLinkedIdentityProvider(
            Stream<FederatedIdentityModel> identities, String excludedIdpAlias) {
        List<FederatedIdentityModel> candidates = identities
                .filter(identity -> excludedIdpAlias == null || !excludedIdpAlias.equals(identity.getIdentityProvider()))
                .limit(2)
                .toList();
        if (candidates.size() == 1) {
            return new LinkedIdentityProviderSelection(candidates.get(0).getIdentityProvider(), false);
        }
        return new LinkedIdentityProviderSelection(null, candidates.size() > 1);
    }

    private static LinkedIdentityProviderSelection selectLinkedIdentityProvider(List<String> aliases,
            String excludedIdpAlias) {
        return selectLinkedIdentityProvider(
                aliases.stream().map(alias -> new FederatedIdentityModel(alias, null, null)), excludedIdpAlias);
    }

    private static LinkedIdentityProviderSelection linkedIdentityProviderSelection(
            KeycloakSession session, RealmModel realm, UserModel user, String excludedIdpAlias) {
        try (Stream<FederatedIdentityModel> identities = session.users()
                .getFederatedIdentitiesStream(realm, user)) {
            return selectLinkedIdentityProvider(identities, excludedIdpAlias);
        }
    }

    /**
     * The alias of the identity provider that brokered the current auth session's
     * user in, if any. Read from the same {@code BROKERED_CONTEXT_NOTE} that stock
     * {@code UsernameForm} checks, via the same {@link SerializedBrokeredIdentityContext}
     * deserialization path.
     */
    private static String brokeredIdpAlias(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        SerializedBrokeredIdentityContext serializedCtx = SerializedBrokeredIdentityContext
                .readFromAuthenticationSession(authSession, AbstractIdpAuthenticator.BROKERED_CONTEXT_NOTE);
        if (serializedCtx == null) {
            return null;
        }
        IdentityProviderModel idpConfig = serializedCtx.deserialize(context.getSession(), authSession).getIdpConfig();
        return idpConfig == null ? null : idpConfig.getAlias();
    }

    record LinkedIdentityProviderSelection(String providerAlias, boolean ambiguous) {
    }

    /** Exposes the stock redirector's protected redirect implementation. */
    private static final class IdpRedirector extends IdentityProviderAuthenticator {
        void redirectTo(AuthenticationFlowContext context, String providerAlias) {
            redirect(context, providerAlias);
        }
    }
}
