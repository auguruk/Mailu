"""Which mailboxes must sign in through single sign-on, and how a session was made.

When OIDC is enabled, ``OIDC_REQUIRED_DOMAINS`` lists the domains whose
mailboxes must sign in to the web interface through the identity provider
(``*`` for every domain). A mailbox password is then refused everywhere:
on the web sign-in form, for WebDAV, and for IMAP, POP3, SMTP and Sieve.
Mail apps use OAuth2 or authentication tokens created after an SSO sign-in.

``OIDC_BREAK_GLASS`` lists mailboxes that keep password sign-in, for use
when the identity provider is unavailable. Every password sign-in by one of
them is logged at WARNING so that it can be monitored.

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


def _setting_set(name):
    """Return a configured comma-separated setting as a lowercase set."""
    value = flask.current_app.config.get(name) or ''
    if isinstance(value, str):
        value = value.split(',')
    return {item.strip().lower() for item in value if item and item.strip()}


def is_break_glass(email):
    return bool(email) and email.strip().lower() in _setting_set('OIDC_BREAK_GLASS')


def sso_required_for_address(email):
    """Whether a mailbox address must sign in through SSO.

    This depends only on the address's domain and the break-glass list, not
    on whether the mailbox exists, so the answer reveals no mailboxes.
    """
    config = flask.current_app.config
    if not config.get('OIDC_ENABLED') or not email or '@' not in email:
        return False
    domains = _setting_set('OIDC_REQUIRED_DOMAINS')
    domain = email.rsplit('@', 1)[1].strip().lower()
    if '*' not in domains and domain not in domains:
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


def session_method(session):
    """The session's sign-in method. Sessions from before this existed count as password."""
    return session.get(SESSION_AUTH_METHOD_KEY) or METHOD_PASSWORD
