"""Which mailboxes and aliases the SCIM provisioning API may see and change.

The SCIM client, usually an identity provider, authenticates with the
global API_TOKEN. Limiting it to some domains keeps a misconfigured or
compromised provider away from everything else, such as an administrator's
mailbox in an unrelated domain.

``SCIM_DOMAINS`` lists the domains (comma-separated, ``*`` for all). When it
is unset and OIDC is enabled, the domains in ``OIDC_REQUIRED_DOMAINS`` are
used. With neither, SCIM can see and change nothing.

Break-glass accounts (``OIDC_BREAK_GLASS``) are never in scope: they exist
to recover access when the identity provider fails, so the provider must not
be able to disable or delete them.

Out-of-scope resources are treated as if they did not exist: they are left
out of lists and filters, and reading, changing or deleting them returns 404.
"""

import flask
import sqlalchemy


def _setting_set(name):
    value = flask.current_app.config.get(name) or ''
    if isinstance(value, str):
        value = value.split(',')
    return {item.strip().lower() for item in value if item and item.strip()}


def domains():
    """The domains SCIM may manage; '*' means every domain."""
    configured = _setting_set('SCIM_DOMAINS')
    if configured:
        return configured
    if flask.current_app.config.get('OIDC_ENABLED'):
        return _setting_set('OIDC_REQUIRED_DOMAINS')
    return set()


def break_glass():
    return _setting_set('OIDC_BREAK_GLASS')


def domain_in_scope(domain_name):
    allowed = domains()
    return bool(domain_name) and ('*' in allowed or domain_name.strip().lower() in allowed)


def address_in_scope(email):
    if not email or '@' not in email:
        return False
    email = email.strip().lower()
    return domain_in_scope(email.rsplit('@', 1)[1]) and email not in break_glass()


def query_filter(model):
    """SQL condition restricting a User or Alias query to the SCIM scope."""
    allowed = domains()
    if not allowed:
        return sqlalchemy.false()
    conditions = []
    if '*' not in allowed:
        conditions.append(sqlalchemy.func.lower(model.domain_name).in_(sorted(allowed)))
    if excluded := break_glass():
        conditions.append(sqlalchemy.func.lower(model._email).not_in(sorted(excluded)))
    return sqlalchemy.and_(sqlalchemy.true(), *conditions)
