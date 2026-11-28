"""Which mailboxes must sign in through single sign-on, and how a session was made.

When OIDC is enabled, ``OIDC_REQUIRED_DOMAINS`` lists the domains whose
mailboxes must sign in to the web interface through the identity provider
(``*`` for every domain). A mailbox password is then refused everywhere:
on the web sign-in form, for WebDAV, and for IMAP, POP3, SMTP and Sieve.
Mail apps use OAuth2 or authentication tokens created after an SSO sign-in:
tokens and OAuth grants record how their creator signed in, and are refused
when that would not be allowed for the mailbox (see credential_allowed).

``OIDC_BREAK_GLASS`` lists global administrators that keep password sign-in,
for use when the identity provider is unavailable. Other listed addresses
are ignored, with a warning at startup. Every password sign-in by a
break-glass account is logged at WARNING so that it can be monitored.

A passkey sign-in with user verification also satisfies the policy when
``OIDC_ALLOW_PASSKEYS`` is on (the default), since it is phishing-resistant
and counts as multi-factor authentication.
"""

import flask

SESSION_AUTH_METHOD_KEY = '_auth_method'

# How a session was authenticated; stored in the session by utils.login_user.
METHOD_PASSWORD = 'password'
METHOD_PASSKEY = 'passkey'                  # user verification performed
METHOD_PASSKEY_UNVERIFIED = 'passkey-unverified'
METHOD_OIDC = 'oidc'
METHOD_PROXY = 'proxy'                      # PROXY_AUTH_* header authentication
METHOD_API = 'api'                          # created through the REST API (API_TOKEN)


def _setting_set(name):
    """Return a configured comma-separated setting as a lowercase set."""
    value = flask.current_app.config.get(name) or ''
    if isinstance(value, str):
        value = value.split(',')
    return {item.strip().lower() for item in value if item and item.strip()}


def is_break_glass(email):
    """Whether this address is a break-glass account that keeps its password.

    Only an enabled global administrator listed in OIDC_BREAK_GLASS counts:
    break-glass exists to recover the service when the identity provider
    fails, not to exempt ordinary mailboxes from multi-factor authentication.
    """
    if not email or email.strip().lower() not in _setting_set('OIDC_BREAK_GLASS'):
        return False
    from mailu import models
    user = models.User.get(email.strip().lower())
    return user is not None and user.enabled and user.global_admin


def break_glass_problems():
    """Describe OIDC_BREAK_GLASS entries that do not count as break-glass."""
    from mailu import models
    problems = []
    for email in sorted(_setting_set('OIDC_BREAK_GLASS')):
        user = models.User.get(email)
        if user is None:
            problems.append(f'{email} does not exist')
        elif not user.global_admin:
            problems.append(f'{email} is not a global administrator')
        elif not user.enabled:
            problems.append(f'{email} is disabled')
    return problems


def domain_requires_sso(domain_name):
    """Whether mailboxes in this domain must sign in through SSO (ignoring break-glass)."""
    config = flask.current_app.config
    if not config.get('OIDC_ENABLED') or not domain_name:
        return False
    domains = _setting_set('OIDC_REQUIRED_DOMAINS')
    return '*' in domains or domain_name.strip().lower() in domains


def sso_required_for_address(email):
    """Whether a mailbox address must sign in through SSO.

    This depends only on the address's domain and the break-glass list, not
    on whether the mailbox exists, so the answer reveals no mailboxes.
    """
    if not email or '@' not in email:
        return False
    if not domain_requires_sso(email.rsplit('@', 1)[1]):
        return False
    return not is_break_glass(email)


def sso_required(user):
    return user is not None and sso_required_for_address(user.email)


def allowed_methods():
    methods = {METHOD_OIDC, METHOD_PROXY}
    if flask.current_app.config.get('OIDC_ALLOW_PASSKEYS', True):
        methods.add(METHOD_PASSKEY)
    return methods


def method_allowed(user, method):
    """Whether a session made with ``method`` may act for ``user``."""
    return not sso_required(user) or method in allowed_methods()


def credential_allowed(user, method):
    """Whether a credential (app token or OAuth grant) made by a session signed
    in with ``method`` may still be used for ``user``.

    Credentials record the sign-in method of the session that created them.
    Ones created before this was recorded have none and count as password, so
    when a domain starts requiring single sign-on, its older credentials stop
    working and must be created again after an SSO sign-in.
    """
    return method_allowed(user, method or METHOD_PASSWORD)


def session_method(session):
    """The session's sign-in method. Sessions from before this existed count as password."""
    return session.get(SESSION_AUTH_METHOD_KEY) or METHOD_PASSWORD


SETUP_LINK_REFUSED = (
    'This account signs in with single sign-on, so account setup and recovery '
    'links are not available for it. Sign in through the identity provider instead.'
)


def setup_links_allowed(user):
    """Setup links let the holder register a passkey or set a password without
    SSO, so they are refused for mailboxes that must use SSO."""
    return not sso_required(user)
