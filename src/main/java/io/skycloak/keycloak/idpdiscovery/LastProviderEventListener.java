package io.skycloak.keycloak.idpdiscovery;

import org.keycloak.events.Details;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Remembers, on the user, the identity provider of each successful brokered login, which
 * {@link IdpDiscoveryAuthenticator} uses to pick a provider for a hinted user with several.
 * Runs in the login's own transaction, so a failed login writes nothing.
 */
final class LastProviderEventListener implements EventListenerProvider {

    private final KeycloakSession session;

    LastProviderEventListener(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public void onEvent(Event event) {
        if (event.getType() != EventType.LOGIN || event.getDetails() == null || event.getUserId() == null) {
            return;
        }
        String provider = event.getDetails().get(Details.IDENTITY_PROVIDER);
        if (provider == null) {
            return;
        }
        RealmModel realm = session.realms().getRealm(event.getRealmId());
        if (realm == null) {
            return;
        }
        UserModel user = session.users().getUserById(realm, event.getUserId());
        if (user == null) {
            return;
        }
        if (!provider.equals(user.getFirstAttribute(IdpDiscoveryAuthenticator.LAST_PROVIDER_ATTRIBUTE))) {
            user.setSingleAttribute(IdpDiscoveryAuthenticator.LAST_PROVIDER_ATTRIBUTE, provider);
            user.removeAttribute(IdpDiscoveryAuthenticator.WRONG_ACCOUNT_PROVIDER_ATTRIBUTE);
        }
        markWrongAccountForHintedUser(realm, user, provider);
    }

    /**
     * When a login hint named someone else and this provider is the one remembered for them, the
     * provider signed in the wrong account for that hint. Mark it on the hinted user so a
     * {@code prompt=login} retry is not sent back to it.
     */
    private void markWrongAccountForHintedUser(RealmModel realm, UserModel signedIn, String provider) {
        AuthenticationSessionModel authSession = session.getContext().getAuthenticationSession();
        if (authSession == null) {
            return;
        }
        String hint = authSession.getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM);
        if (hint == null || hint.isBlank()) {
            return;
        }
        UserModel hinted = IdpDiscoveryAuthenticator.findHintedUser(session, realm, hint.trim());
        if (hinted == null || hinted.getId().equals(signedIn.getId())
                || !provider.equals(hinted.getFirstAttribute(IdpDiscoveryAuthenticator.LAST_PROVIDER_ATTRIBUTE))
                || provider.equals(hinted.getFirstAttribute(IdpDiscoveryAuthenticator.WRONG_ACCOUNT_PROVIDER_ATTRIBUTE))) {
            return;
        }
        hinted.setSingleAttribute(IdpDiscoveryAuthenticator.WRONG_ACCOUNT_PROVIDER_ATTRIBUTE, provider);
    }

    @Override
    public void onEvent(AdminEvent event, boolean includeRepresentation) {
    }

    @Override
    public void close() {
    }
}
