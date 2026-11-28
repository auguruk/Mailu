"""App tokens and OAuth grants record how their creator signed in, and stop
working when the mailbox must use single sign-on and that sign-in does not
meet the policy. App tokens can expire."""

import base64
import datetime
import hashlib
from urllib.parse import parse_qs, urlsplit

import pytest

from mailu import models, sso_policy
from mailu.internal import nginx

from sso_policy_test import idp, required, oidc_sign_in, password_sign_in  # noqa: F401 (fixtures)

TOKEN = 'b' * 32
IP = '203.0.113.5'


def add_token(user, **values):
    token = models.Token(user_email=user.email, **values)
    token.set_password(TOKEN)
    models.db.session.add(token)
    models.db.session.commit()
    return token


def imap_login(app, user):
    with app.test_request_context():
        return nginx.check_credentials(user, TOKEN, IP, 'imap')


# Gap 4: app tokens.

@pytest.mark.parametrize('method,works', [
    (None, False),                                  # created before the policy
    (sso_policy.METHOD_PASSWORD, False),
    (sso_policy.METHOD_API, False),
    (sso_policy.METHOD_PASSKEY_UNVERIFIED, False),
    (sso_policy.METHOD_OIDC, True),
    (sso_policy.METHOD_PASSKEY, True),
])
def test_tokens_follow_the_sign_in_that_created_them(app, required, method, works):
    add_token(required, auth_method=method)
    assert imap_login(app, required) is works


def test_tokens_of_other_mailboxes_are_unaffected(app, required):
    domain = models.Domain(name='other.example')
    models.db.session.add(domain)
    user = models.User(localpart='bob', domain=domain)
    user.set_password('password')
    models.db.session.add(user)
    models.db.session.commit()
    add_token(user)   # no method recorded
    assert imap_login(app, user)


def test_expired_tokens_are_refused(app, required):
    token = add_token(required, auth_method=sso_policy.METHOD_OIDC,
                      expires_at=datetime.date.today())
    assert imap_login(app, required)            # works through its last day
    token.expires_at = datetime.date.today() - datetime.timedelta(days=1)
    models.db.session.commit()
    assert not imap_login(app, required)


def test_web_ui_records_the_sign_in_and_requires_an_expiry(app, client, required):
    assert oidc_sign_in(client).status_code == 302
    page = client.get('/admin/token/create').get_data(as_text=True)
    assert 'value="never"' not in page             # SSO mailboxes: tokens expire
    rv = client.post('/admin/token/create', data={
        'raw_password': TOKEN, 'comment': 'phone', 'lifetime': '90'})
    assert rv.status_code == 302
    token = models.Token.query.filter_by(user_email=required.email).one()
    assert token.auth_method == sso_policy.METHOD_OIDC
    assert token.expires_at == datetime.date.today() + datetime.timedelta(days=90)
    assert imap_login(app, required)
    # "Never" is refused even if posted.
    rv = client.post('/admin/token/create', data={
        'raw_password': 'c' * 32, 'comment': 'x', 'lifetime': 'never'})
    assert rv.status_code == 200
    assert models.Token.query.filter_by(user_email=required.email).count() == 1


def test_a_password_session_cannot_create_tokens_for_sso_mailboxes(app, client, required):
    domain = models.Domain(name='admin.internal')
    models.db.session.add(domain)
    admin = models.User(localpart='rescue', domain=domain, global_admin=True)
    admin.set_password('password')
    models.db.session.add(admin)
    models.db.session.commit()
    assert password_sign_in(client, admin.email).status_code == 302

    rv = client.post(f'/admin/token/create/{required.email}', data={
        'raw_password': TOKEN, 'comment': 'x', 'lifetime': '30'})
    assert rv.status_code == 302
    assert models.Token.query.filter_by(user_email=required.email).count() == 0
    # The administrator's own mailbox is outside the policy.
    rv = client.post('/admin/token/create', data={
        'raw_password': TOKEN, 'comment': 'x', 'lifetime': 'never'})
    assert rv.status_code == 302
    token = models.Token.query.filter_by(user_email=admin.email).one()
    assert token.auth_method == sso_policy.METHOD_PASSWORD
    assert token.expires_at is None


def test_api_cannot_create_tokens_for_sso_mailboxes(app, client, required):
    headers = {'Authorization': f'Bearer {app.config["API_TOKEN"]}'}
    rv = client.post('/api/v1/token', json={'email': required.email}, headers=headers)
    assert rv.status_code == 409
    rv = client.post(f'/api/v1/tokenuser/{required.email}', json={}, headers=headers)
    assert rv.status_code == 409
    assert models.Token.query.filter_by(user_email=required.email).count() == 0

    app.config['OIDC_REQUIRED_DOMAINS'] = set()
    rv = client.post('/api/v1/token', json={'email': required.email}, headers=headers)
    assert rv.status_code == 200
    assert models.Token.query.filter_by(user_email=required.email).one().auth_method == sso_policy.METHOD_API


# Gap 5: OAuth grants.

REDIRECT = 'http://127.0.0.1:49152/'


def authorize_mail_app(client):
    verifier = 'k' * 43
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    request = {
        'client_id': 'mailu', 'response_type': 'code', 'redirect_uri': REDIRECT,
        'scope': 'imap smtp offline_access', 'state': 's',
        'code_challenge': challenge, 'code_challenge_method': 'S256',
    }
    assert client.get('/admin/oauth2/authorize', query_string=request).status_code == 200
    rv = client.post('/admin/oauth2/authorize', data={
        **request, 'selected_scopes': ['imap', 'smtp', 'offline_access'], 'approve': 'Allow access'})
    code = parse_qs(urlsplit(rv.headers['Location']).query)['code'][0]
    rv = client.post('/admin/oauth2/token', data={
        'grant_type': 'authorization_code', 'client_id': 'mailu', 'code': code,
        'redirect_uri': REDIRECT, 'code_verifier': verifier})
    assert rv.status_code == 200, rv.get_data(as_text=True)
    return rv.get_json()


def introspect(client, access_token):
    return client.post('/internal/oauth2/introspect', data={'token': access_token},
                       headers={'X-Dovecot-Auth-Protocol': 'imap'}).get_json()['active']


def refresh(client, refresh_token):
    return client.post('/admin/oauth2/token', data={
        'grant_type': 'refresh_token', 'client_id': 'mailu', 'refresh_token': refresh_token})


def test_grants_record_the_sso_sign_in_and_keep_working(app, client, required):
    assert oidc_sign_in(client).status_code == 302
    tokens = authorize_mail_app(client)
    grant = models.OAuth2Grant.query.filter_by(user_email=required.email).one()
    assert grant.auth_method == sso_policy.METHOD_OIDC
    assert introspect(client, tokens['access_token'])
    assert refresh(client, tokens['refresh_token']).status_code == 200


def test_grants_from_before_the_policy_stop_working(app, client, idp):
    # Approved from a password session while the domain allowed passwords.
    app.config['WTF_CSRF_ENABLED'] = False
    user = idp['user']
    assert password_sign_in(client, user.email).status_code == 302
    tokens = authorize_mail_app(client)
    grant = models.OAuth2Grant.query.filter_by(user_email=user.email).one()
    assert grant.auth_method == sso_policy.METHOD_PASSWORD
    assert introspect(client, tokens['access_token'])

    app.config['OIDC_REQUIRED_DOMAINS'] = {'example.com'}
    assert not introspect(client, tokens['access_token'])
    rv = refresh(client, tokens['refresh_token'])
    assert rv.status_code == 400 and rv.get_json()['error'] == 'invalid_grant'
    assert models.OAuth2Grant.query.filter_by(user_email=user.email).count() == 0
