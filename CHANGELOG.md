# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to the versioning
policy in [VERSIONING.md](./VERSIONING.md).

## [0.7.1] - 2026-12-27

- **Wrong account:** a person who comes back from the remembered provider (cancelled, failed) and
  submits a username for someone other than the hinted user no longer leaves a wrong-account mark
  (`idp-discovery.wrong-account-provider`) on the hinted user when they then sign in through that
  same provider. They chose the account, so the provider did not return a wrong one for the hint;
  before, a later `prompt=login` request for the hinted user was kept away from their remembered
  provider until their next brokered login. A username for the hinted user, or the provider picked
  on the form without one, is handled as before. Found in review of 0.6.0.

## [0.7.0] - 2026-12-16

Rebuilt against Keycloak 26.8.3, with code changes: 26.8.3 keeps the first selected user for the
whole authentication session, and `AuthenticationFlowContext.clearUser()` now discards the
authentication progress and restarts the flow. 0.6.0 called `clearUser()` and carried on, which on
26.8.3 recursed until `StackOverflowError` (a re-authentication with a hint for someone else) or
turned the remembered-provider redirect into the username form. 0.7.0 decides on the hinted or
typed user before selecting one, so no user is selected and then dropped. Do not run 0.6.0 or
earlier on 26.8.3.

- **Compatibility:** now built and pinned against Keycloak 26.8.3. Keycloak 26.8.2 is no longer
  supported by this artifact.
- **Forgot-password user:** a user picked on the "forgot password" screen restarts the flow, as
  stock `UsernamePasswordForm` does in 26.8.3, instead of being cleared in place.
- **Hint or submitted username that must pick a provider:** the user is never selected. The form
  (with the hint filled in, or the choose-a-provider message) is shown from the same request, and
  the brute-force and enabled-user checks still run first. The remembered-provider redirect is
  unchanged.
- **Re-authentication with a hint for someone else (`prompt=login`, `max_age`):** the signed-in user
  stays selected, so the hinted user can no longer be selected in their place. The username form is
  shown with the hint filled in, rendered as for a flow with no user (every provider button, or the
  hinted user's linked ones first when the event listener is on; no passkey prompt; the signed-in
  user's name is not shown). Nobody is redirected from this form, which differs from 0.5.2 to 0.6.0
  for a hinted user with one provider or a remembered one: the flow could not finish as that user.
  A username for someone else submitted on it ends on Keycloak's "already authenticated as
  different user" page (event `DIFFERENT_USER_AUTHENTICATED`) instead of stock's "Invalid email or
  password". A username for the signed-in user goes on as before.

## [0.6.0] - 2026-12-08

- **Remembered provider:** a new event listener, `idp-discovery`, stores the identity provider of
  each successful brokered login on the user (`idp-discovery.last-provider`). Add it to the realm's
  event listeners to turn it on. A hinted user with several linked providers and no local password
  or passkey is then sent to that provider, if it is still linked, instead of getting the username
  form. It is tried once per authentication session: back on the username step (cancelled, failed),
  the person gets the form and can pick another provider.
- **Wrong account:** when the remembered provider, sent a hinted user's way by this extension, signs
  in someone else, it is marked on the hinted user (`idp-discovery.wrong-account-provider`), and a
  `prompt=login` request for that user is not sent back to it. The mark clears on the user's next
  brokered login.
- **Linked providers on the form:** when the username form is shown for a hinted user who must pick
  a provider, the aliases of their linked providers are passed to the theme as the
  `linkedIdentityProviders` form attribute, so it can list those first.
- Both are off unless the realm has the `idp-discovery` event listener. With it on, a `login_hint`
  reveals which providers a user is linked to and last used, the same kind of disclosure as the
  existing redirect for a user with one linked provider.

## [0.5.2] - 2026-12-08

- **Login hint over a re-authentication:** with a live session for one user, a request with
  `prompt=login` and a `login_hint` naming a different user no longer sends the person to the
  signed-in user's one linked provider. The hint is handled as on a first sign-in, so a hinted
  user with several providers and no local credential gets the username form. A hint naming the
  signed-in user (by username or email), and a user brokered in by first or post broker login,
  behave as before. Keycloak still refuses to finish a sign-in as a different user inside the
  existing session ("already authenticated as different user"); the client must sign the first
  user out for the second to complete.

## [0.5.1] - 2026-12-07

- **Username step:** a user with more than one linked identity provider and no local password or
  passkey is kept on the username form, which lists the realm's providers, instead of being sent
  to a password step with nothing to check. This covers a `login_hint` (the hint stays filled in,
  no message, so the page looks like the one an unknown user gets) and a submitted username (the
  form comes back with a message asking them to choose a provider). A user with a password or a passkey is unaffected, and so is a
  user with exactly one linked provider (still redirected to it).

## [0.5.0] - 2026-12-06

- **Login hint:** a `login_hint` on the first request is now treated as the submitted username.
  It goes through the stock user validation, so brute-force and disabled-user checks apply. A
  known user is redirected to their one linked identity provider, or goes on to the next step
  (password or passkey) when they have none or several. An unknown or disabled user gets the
  username form with the hint filled in, not an error page. The hint is tried once per
  authentication session, and a user already set by the flow (re-authentication, post-broker
  login) is handled as before.

## [0.4.0] - 2026-11-23

Rebuilt against Keycloak 26.8.2. No code changes; the Keycloak classes this extension builds on
are unchanged between 26.8.1 and 26.8.2.

- **Compatibility:** now built and pinned against Keycloak 26.8.2. Keycloak 26.8.1 is no longer
  supported by this artifact.

## [0.3.0] - 2026-11-06

Rebuilt against Keycloak 26.8.1. No code changes here, but login behavior inherited from
Keycloak changes.

- **Compatibility:** now built and pinned against Keycloak 26.8.1. Keycloak 26.7.3 is no
  longer supported by this artifact.
- **Inherited from Keycloak 26.8.1:** the identity provider redirect falls back to the attempted
  username for `login_hint`, over-long usernames are rejected as an invalid user, and unknown users
  get a dummy password hash.

## [0.2.0] - 2026-09-03

Rebuilt against Keycloak 26.7.3, so the fleet image can move off 26.6.3 and pick
up the reset-credentials account-takeover fix (CVE-2026-18963, fixed upstream in
26.7.2). Keycloak 26.6.3 is no longer supported by this artifact.

- **Security:** a user picked on the unauthenticated "forgot password" screen is
  no longer inherited as an already-resolved identity by the username step.
  Keycloak 26.7.x added the same clear at the top of
  `UsernamePasswordForm.authenticate`, but this class short-circuits on a pre-set
  user before delegating to `super`, so the upstream guard would not have run on
  that branch. Stock `UsernameForm` has the same short-circuit and the same gap.
- **Compatibility:** now built and pinned against Keycloak 26.7.3. No other
  source change was needed: every internal class this extension touches
  (`UsernamePasswordForm`, `AbstractUsernameFormAuthenticator.validateUser`,
  `IdentityProviderAuthenticator`, `WebAuthnConditionalUIAuthenticator`,
  `WebAuthnConstants`, `PasswordCredentialModel`, `FederatedIdentityModel`)
  compiles unchanged, and `UsernameForm`, `UsernameFormFactory` and
  `IdentityProviderAuthenticator` are byte-for-byte identical between the two
  versions.
- CI and release now build against 26.7.3.

## [0.1.1] - 2026-08-28

Fixes found by adversarial review before going public.

- **Fix:** the re-authentication path (a user already resolved in the auth
  session, e.g. right after brokering in) no longer redirects unconditionally to
  the user's sole linked identity provider. It now excludes the IdP that just
  brokered them in first, mirroring stock `UsernameForm`'s `BROKERED_CONTEXT_NOTE`
  filtering, so a user with exactly one linked IdP can't be redirect-looped back
  to it.
- **Fix:** `getOptionalReferenceCategories()` now reports the passwordless
  category when passkeys are enabled, matching stock `UsernameFormFactory` (used
  by LoA-aware flows).
- CI: `release.yml` no longer moves the `:latest` GHCR tag on a prerelease tag,
  and now publishes `linux/amd64,linux/arm64` (was amd64-only, which broke local
  builds on Apple Silicon).
- CI: `ci.yml` declares an explicit read-only `permissions:` block.
- Docs: `CONTRIBUTING.md`'s build example no longer references the unsupported
  `26.2.0` override; `SECURITY.md` and the README now consistently say
  26.6.3-only; the README also documents the "more than one linked IdP" case,
  not just the zero case.

## [0.1.0] - 2026-08-28

MVP.

- `IdpDiscoveryAuthenticator`: drop-in replacement for `auth-username-form` in a split
  (identity-first) browser flow. Redirects to a resolved user's linked identity provider when
  exactly one exists; falls through to the next flow execution unchanged otherwise.
- No configuration surface in this version.
- Pinned to Keycloak 26.6.3 only (see [VERSIONING.md](./VERSIONING.md)); no older-version
  compile check in CI, since this extends internal Keycloak classes that do not compile
  against 26.2.0 unchanged.
