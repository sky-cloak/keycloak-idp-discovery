package io.skycloak.keycloak.idpdiscovery;

import org.keycloak.Config;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Event listener that remembers each user's last identity provider. Add {@value #PROVIDER_ID} to a
 * realm's event listeners to turn it on; without it the authenticator never auto-redirects to a
 * remembered provider.
 */
public final class LastProviderEventListenerFactory implements EventListenerProviderFactory {

    public static final String PROVIDER_ID = "idp-discovery";

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        return new LastProviderEventListener(session);
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }
}
