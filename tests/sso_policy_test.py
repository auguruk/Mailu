"""SSO enforcement: the SameSite=Strict callback bounce, MFA proof, and the
OIDC_REQUIRED_DOMAINS policy that closes password sign-in paths."""

import base64
import html
import re
from urllib.parse import parse_qs, urlparse

import flask
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from mailu import models, sso_policy, utils
from mailu.internal import nginx
from mailu.sso import oidc

from oidc_test import (
    FakeResponse, configure_oidc, create_domain_and_user, id_token_claims,
    jwk_from_private_key, signed_id_token,
)


SESSION_COOKIE = 'session'


@pytest.fixture
def idp(app, client, monkeypatch):
    """A fake provider; tests change ``idp['claims']`` to alter the ID token."""
    configure_oidc(app)
    app.config['OIDC_REQUIRED_AMR'] = {'mfa'}
    app.config['OIDC_REQUIRED_ACR'] = set()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    state = {'claims': {}, 'userinfo': {}, 'user': create_domain_and_user()}

    def fake_post(url, data=None, headers=None, auth=None, timeout=None):
        claims = id_token_claims(app, client, state['user'].email)
        claims.update(state['claims'])
        for name, value in list(claims.items()):
            if value is None:
                del claims[name]
        return FakeResponse({'access_token': 'at', 'id_token': signed_id_token(key, claims)})

    def fake_get(url, headers=None, timeout=None):
        if url == app.config['OIDC_JWKS_URI']:
            return FakeResponse({'keys': [jwk_from_private_key(key)]})
        email = state['user'].email
        return FakeResponse({'sub': email, 'email': email, 'email_verified': True, **state['userinfo']})

    monkeypatch.setattr(oidc.requests, 'post', fake_post)
    monkeypatch.setattr(oidc.requests, 'get', fake_get)
    return state


def oidc_sign_in(client):
    login = client.get('/sso/oidc/login')
    state = parse_qs(urlparse(login.headers['Location']).query)['state'][0]
    return client.get(f'/sso/oidc/finish?code=abc&state={state}')


def session_user(client):
    with client.session_transaction() as session:
        return session.get('_user_id'), session.get(sso_policy.SESSION_AUTH_METHOD_KEY)


# Gap 1: the provider's cross-site redirect does not carry the Strict cookie.

def test_callback_bounce_sets_no_cookie_and_forwards_the_query(app, idp):
    stranger = app.test_client()  # the cross-site request arrives without the cookie
    rv = stranger.get('/sso/oidc/callback?code=abc&state=x%22y')

    assert rv.status_code == 200
    assert 'Set-Cookie' not in rv.headers
    assert rv.headers['Cache-Control'] == 'no-store'
    assert rv.headers['Referrer-Policy'] == 'no-referrer'
    target = html.unescape(re.search(r'url=([^"]+)"', rv.get_data(as_text=True)).group(1))
    assert urlparse(target).path == '/sso/oidc/finish'
    assert parse_qs(urlparse(target).query) == {'code': ['abc'], 'state': ['x"y']}


def test_sign_in_completes_through_the_bounce(app, client, idp):
    login = client.get('/sso/oidc/login')
    state = parse_qs(urlparse(login.headers['Location']).query)['state'][0]

    # The provider's redirect: no session cookie, so only the bounce page.
    bounce = app.test_client().get(f'/sso/oidc/callback?code=abc&state={state}')
    target = html.unescape(re.search(r'url=([^"]+)"', bounce.get_data(as_text=True)).group(1))

    # The page's same-site navigation carries the session and finishes.
    rv = client.get(target)
    assert rv.status_code == 302
    assert session_user(client) == (idp['user'].email, sso_policy.METHOD_OIDC)


def test_bounce_does_not_replace_an_existing_session_cookie(app, client, idp):
    client.get('/sso/oidc/login')
    before = client.get_cookie(SESSION_COOKIE)
    assert before is not None
    rv = client.get('/sso/oidc/callback?code=abc&state=s')
    assert 'Set-Cookie' not in rv.headers
    assert client.get_cookie(SESSION_COOKIE).value == before.value


# Gap 3: the ID token must prove multi-factor authentication.

@pytest.mark.parametrize('amr', [None, [], ['pwd'], 'mfa', [['mfa']]])
def test_sign_in_without_mfa_in_the_id_token_is_refused(client, idp, amr):
    idp['claims']['amr'] = amr
    rv = oidc_sign_in(client)
    assert rv.headers['Location'].endswith('/sso/login')
    assert session_user(client)[0] is None


def test_userinfo_cannot_supply_the_mfa_proof(client, idp):
    idp['claims']['amr'] = ['pwd']
    idp['userinfo']['amr'] = ['mfa']
    oidc_sign_in(client)
    assert session_user(client)[0] is None


def test_passwordless_webauthn_can_be_accepted(app, client, idp):
    app.config['OIDC_REQUIRED_AMR'] = {'mfa', 'user'}
    idp['claims']['amr'] = ['user']
    oidc_sign_in(client)
    assert session_user(client)[0] == idp['user'].email


def test_required_acr_must_match(app, client, idp):
    app.config['OIDC_REQUIRED_ACR'] = {'gold'}
    idp['claims']['acr'] = 'goauthentik.io/providers/oauth2/default'
    oidc_sign_in(client)
    assert session_user(client)[0] is None
    idp['claims']['acr'] = 'gold'
    oidc_sign_in(client)
    assert session_user(client)[0] == idp['user'].email


def test_empty_requirements_accept_any_sign_in(app, client, idp):
    app.config['OIDC_REQUIRED_AMR'] = set()
    idp['claims']['amr'] = None
    oidc_sign_in(client)
    assert session_user(client)[0] == idp['user'].email


# Gap 2: OIDC_REQUIRED_DOMAINS closes the password paths.

@pytest.fixture
def required(app, idp):
    app.config['WTF_CSRF_ENABLED'] = False
    app.config['OIDC_REQUIRED_DOMAINS'] = {'example.com'}
    app.config['OIDC_BREAK_GLASS'] = set()
    app.config['AUTH_REQUIRE_TOKENS'] = False   # the policy must not rely on it
    return idp['user']


def password_sign_in(client, email, password='password'):
    return client.post('/sso/login', data={'email': email, 'pw': password, 'submitAdmin': 'y'})


def test_web_password_sign_in_is_refused_without_revealing_mailboxes(client, required):
    # A password for an SSO address continues at the identity provider, the
    # same way whether or not the mailbox exists.
    for email in (required.email, 'nobody@example.com'):
        rv = password_sign_in(client, email)
        assert rv.status_code == 302
        location = urlparse(rv.headers['Location'])
        assert location.path == '/sso/oidc/login'
        assert parse_qs(location.query)['login_hint'] == [email]
        assert session_user(client)[0] is None


def test_other_domains_and_break_glass_keep_password_sign_in(app, client, required, caplog):
    required.global_admin = True
    models.db.session.commit()
    app.config['OIDC_BREAK_GLASS'] = {required.email}
    rv = password_sign_in(client, required.email)
    assert rv.status_code == 302
    assert session_user(client) == (required.email, sso_policy.METHOD_PASSWORD)
    assert 'Break-glass password sign-in' in caplog.text


def test_oidc_sign_in_still_works_for_required_domains(client, required):
    oidc_sign_in(client)
    assert session_user(client) == (required.email, sso_policy.METHOD_OIDC)


@pytest.mark.parametrize('method,allowed', [
    (sso_policy.METHOD_PASSWORD, False),
    (sso_policy.METHOD_PASSKEY_UNVERIFIED, False),
    (sso_policy.METHOD_PASSKEY, True),
    (sso_policy.METHOD_OIDC, True),
    (sso_policy.METHOD_PROXY, True),
    (None, False),  # sessions from before the policy existed
])
def test_existing_sessions_follow_the_policy(app, required, method, allowed):
    with app.test_request_context():
        flask.session['_user_id'] = required.email
        flask.session[utils.SESSION_AUTH_GENERATION_KEY] = required.auth_generation
        if method:
            flask.session[sso_policy.SESSION_AUTH_METHOD_KEY] = method
        assert (utils.load_session_user(required.email) is not None) is allowed


def test_passkeys_can_be_excluded(app, required):
    app.config['OIDC_ALLOW_PASSKEYS'] = False
    with app.test_request_context():
        assert not sso_policy.method_allowed(required, sso_policy.METHOD_PASSKEY)


@pytest.mark.parametrize('protocol', ['imap', 'pop3', 'smtp', 'sieve', 'web'])
def test_mailbox_password_is_refused_on_every_protocol(app, required, protocol):
    with app.test_request_context():
        assert not nginx.check_credentials(required, 'password', '203.0.113.5', protocol)


def test_app_tokens_from_sso_sign_ins_still_work_for_mail_apps(app, required):
    token = models.Token(user_email=required.email, auth_method=sso_policy.METHOD_OIDC)
    token.set_password('a' * 32)
    models.db.session.add(token)
    models.db.session.commit()
    with app.test_request_context():
        assert nginx.check_credentials(required, 'a' * 32, '203.0.113.5', 'imap')


def test_webmail_token_from_a_password_session_stops_working(app, client, idp):
    app.config['WTF_CSRF_ENABLED'] = False
    user = idp['user']
    assert password_sign_in(client, user.email).status_code == 302
    token = client.get('/internal/auth/user').headers['X-User-Token']
    with app.test_request_context():
        assert utils.verify_temp_token(user, token)
        app.config['OIDC_REQUIRED_DOMAINS'] = {'example.com'}
        assert not utils.verify_temp_token(user, token)


def test_policy_is_inactive_without_oidc(app, required):
    app.config['OIDC_ENABLED'] = False
    with app.test_request_context():
        assert not sso_policy.sso_required(required)


def test_unreachable_provider_shows_an_error_instead_of_a_500(app, client, monkeypatch):
    configure_oidc(app)
    app.config['OIDC_DISCOVERY_URL'] = 'https://idp.example.test/.well-known/openid-configuration'
    app.config['OIDC_AUTHORIZATION_ENDPOINT'] = ''

    def not_found(*args, **kwargs):
        raise oidc.requests.HTTPError('404 Client Error: Not Found')

    monkeypatch.setattr(oidc.requests, 'get', not_found)
    rv = client.get('/sso/oidc/login')
    assert rv.status_code == 302
    assert rv.headers['Location'].endswith('/sso/login')


@pytest.mark.parametrize('enabled,domains,expected', [
    (True, {'dronesclub.com', 'b.example'}, '["b.example", "dronesclub.com"]'),
    (False, {'dronesclub.com'}, '[]'),
])
def test_login_page_tells_passkey_messages_which_domains_have_no_password(app, client, enabled, domains, expected):
    configure_oidc(app)
    app.config['OIDC_ENABLED'] = enabled
    app.config['OIDC_REQUIRED_DOMAINS'] = domains
    page = client.get('/sso/login', query_string={'method': 'password'}).get_data(as_text=True)
    assert f'const ssoDomains = {expected};' in page


def test_token_errors_are_logged_without_the_secret(app, client, idp, monkeypatch, caplog):
    class Rejected(FakeResponse):
        ok = False
        status_code = 400

        def raise_for_status(self):
            raise oidc.requests.HTTPError('400 Client Error')

    monkeypatch.setattr(oidc.requests, 'post', lambda *a, **k: Rejected({
        'error': 'invalid_client', 'error_description': 'Client authentication failed',
    }))
    oidc_sign_in(client)
    assert "error='invalid_client'" in caplog.text
    assert 'client authentication=basic' in caplog.text
    assert app.config['OIDC_CLIENT_SECRET'] not in caplog.text


# Account setup links and self-signup must not bypass single sign-on.

from mailu import auth_flow, setup_tokens  # noqa: E402


def issue_link(user):
    raw, _ = setup_tokens.issue(user, 3600)
    models.db.session.commit()
    return raw


def test_existing_setup_links_cannot_add_a_passkey_or_password(app, client, required, caplog):
    raw = issue_link(required)  # issued before the policy, for example
    assert client.get(f'/sso/account/setup/{raw}').status_code == 403
    app.config['WTF_CSRF_ENABLED'] = False
    for path in (f'/sso/account/setup/{raw}/options', f'/sso/passkey/enroll/{raw}/options'):
        assert client.post(path, json={}).status_code == 403, path
    # Registration refuses even with a challenge in the session.
    with client.session_transaction() as session:
        session['account_setup_hash'] = models.AccountSetupToken.query.one().token_hash
        session['account_setup_challenge'] = 'Y2hhbGxlbmdl'
    assert client.post(f'/sso/account/setup/{raw}/register', json={'id': 'x'}).status_code == 403
    assert not required.passkeys
    assert client.post(f'/sso/account/setup/{raw}/password', data={'pw': 'x', 'pw2': 'x'}).status_code == 403
    assert 'Account setup link refused' in caplog.text


def test_setup_links_still_work_for_break_glass_and_other_domains(app, client, required):
    required.global_admin = True
    models.db.session.commit()
    app.config['OIDC_BREAK_GLASS'] = {required.email}
    assert client.get(f'/sso/account/setup/{issue_link(required)}').status_code == 200


def test_setup_links_are_not_issued_for_sso_mailboxes(app, client, required):
    # REST API
    from mailu.api import v1
    rv = client.post(f'/api/v1/user/{required.email}/setup-link',
                     headers={'Authorization': f'Bearer {v1.api_token}'})
    assert rv.status_code == 409
    # CLI
    runner = app.test_cli_runner()
    result = runner.invoke(args=['mailu', 'user', 'reset', required.email])
    assert result.exit_code != 0 and 'single sign-on' in result.output
    result = runner.invoke(args=['mailu', 'user', 'add', 'new@example.com'])
    assert result.exit_code == 0 and 'no setup link was issued' in result.output
    assert models.AccountSetupToken.query.count() == 0


def test_sso_domains_are_not_offered_for_self_signup(app, client, required):
    domain = models.db.session.get(models.Domain, 'example.com')
    domain.signup_enabled = True
    models.db.session.commit()
    assert client.get('/admin/user/signup/example.com').status_code == 404
    app.config['OIDC_REQUIRED_DOMAINS'] = set()
    assert client.get('/admin/user/signup/example.com').status_code == 200


# A mailbox that must use SSO is never sent to change its unusable password.

def test_sso_sign_in_skips_the_password_change_action(app, client, required):
    required.change_pw_next_login = True
    models.db.session.commit()
    assert auth_flow.user_required_actions(required) == []
    rv = oidc_sign_in(client)
    assert urlparse(rv.headers['Location']).path != '/sso/pw_change'
    app.config['OIDC_REQUIRED_DOMAINS'] = set()
    assert auth_flow.user_required_actions(required) == ['password_change']


def test_a_queued_password_change_is_dropped_for_sso_mailboxes(app, client, required):
    required.change_pw_next_login = True
    models.db.session.commit()
    oidc_sign_in(client)
    with client.session_transaction() as session:
        session[auth_flow.SESSION_ACTIONS] = ['password_change']
        session[auth_flow.SESSION_DESTINATION] = 'http://localhost/admin/user/settings'
    rv = client.get('/sso/pw_change')
    assert rv.status_code == 302
    assert urlparse(rv.headers['Location']).path == '/admin/user/settings'
    with client.session_transaction() as session:
        assert auth_flow.SESSION_ACTIONS not in session


def test_admin_ui_creates_sso_mailboxes_without_a_setup_link(app, client, required):
    other = models.Domain(name='admins.example')
    admin = models.User(localpart='root', domain=other, global_admin=True)
    admin.set_password('password')
    models.db.session.add_all([other, admin])
    models.db.session.commit()
    assert password_sign_in(client, admin.email).status_code == 302
    rv = client.post('/admin/user/create/example.com', data={
        'localpart': 'fresh', 'quota_bytes': 10**9, 'enable_imap': 'y',
        'displayed_name': 'Fresh', 'comment': '',
    })
    assert rv.status_code == 302, rv.get_data(as_text=True)[:500]
    assert models.User.get('fresh@example.com') is not None
    assert models.AccountSetupToken.query.count() == 0
    with client.session_transaction() as session:
        assert 'new_account_setup_url' not in session


# Break-glass only applies to enabled global administrators.

def test_listing_an_ordinary_mailbox_does_not_exempt_it(app, client, required):
    app.config['OIDC_BREAK_GLASS'] = {required.email}
    rv = password_sign_in(client, required.email)
    assert urlparse(rv.headers['Location']).path == '/sso/oidc/login'
    with app.test_request_context():
        assert sso_policy.sso_required(required)
        assert not nginx.check_credentials(required, 'password', '203.0.113.5', 'web')


def test_break_glass_problems_are_reported(app, required):
    admin = models.User(localpart='root', domain=models.db.session.get(models.Domain, 'example.com'),
                        global_admin=True, enabled=False)
    admin.set_password('x')
    models.db.session.add(admin)
    models.db.session.commit()
    app.config['OIDC_BREAK_GLASS'] = {required.email, admin.email, 'ghost@example.com'}
    with app.test_request_context():
        assert sso_policy.break_glass_problems() == [
            'ghost@example.com does not exist',
            'root@example.com is disabled',
            'user@example.com is not a global administrator',
        ]


def test_scim_never_manages_listed_addresses(app, required):
    from mailu import scim_scope
    app.config['SCIM_DOMAINS'] = {'example.com'}
    app.config['OIDC_BREAK_GLASS'] = {required.email}   # even though not an admin
    with app.test_request_context():
        assert not scim_scope.address_in_scope(required.email)
        assert scim_scope.address_in_scope('other@example.com')


# A domain's passkey enrollment requirement does not apply to SSO mailboxes.

def test_sso_mailboxes_are_not_asked_to_enroll_a_passkey(app, client, required):
    domain = models.db.session.get(models.Domain, 'example.com')
    domain.passkey_require_enrollment = True
    required.passkey_enroll_next_login = True
    models.db.session.commit()
    assert auth_flow.user_required_actions(required) == []
    rv = oidc_sign_in(client)
    assert urlparse(rv.headers['Location']).path not in ('/admin/user/passkey-required', '/sso/pw_change')
    # Outside the SSO domains, the domain requirement still applies.
    app.config['OIDC_REQUIRED_DOMAINS'] = set()
    assert auth_flow.user_required_actions(required) == ['passkey_enrollment']


def test_a_queued_passkey_enrollment_is_dropped_for_sso_mailboxes(app, client, required):
    domain = models.db.session.get(models.Domain, 'example.com')
    domain.passkey_require_enrollment = True
    models.db.session.commit()
    oidc_sign_in(client)
    with client.session_transaction() as session:
        session[auth_flow.SESSION_ACTIONS] = ['passkey_enrollment']
        session[auth_flow.SESSION_DESTINATION] = 'http://localhost/admin/user/settings'
    rv = client.get('/admin/user/passkey-required')
    assert rv.status_code == 302
    assert urlparse(rv.headers['Location']).path == '/admin/user/settings'
    with client.session_transaction() as session:
        assert auth_flow.SESSION_ACTIONS not in session


def test_break_glass_admins_still_enroll_when_the_domain_requires_it(app, required):
    domain = models.db.session.get(models.Domain, 'example.com')
    domain.passkey_require_enrollment = True
    required.global_admin = True
    models.db.session.commit()
    app.config['OIDC_BREAK_GLASS'] = {required.email}
    with app.test_request_context():
        assert auth_flow.user_required_actions(required) == ['passkey_enrollment']


# Email-first sign-in.

def continue_with(client, email, **extra):
    return client.post('/sso/login', data={'email': email, 'submitContinue': 'y', **extra})


def test_sign_in_starts_with_the_address_only(app, client, required):
    page = client.get('/sso/login').get_data(as_text=True)
    assert 'name="submitContinue"' in page
    assert 'name="pw"' not in page
    assert 'Sign in with a password or passkey' in page
    assert 'Sign in with OpenID Connect' not in page


def test_sso_addresses_continue_at_the_identity_provider(app, client, required):
    rv = continue_with(client, required.email.upper())
    location = urlparse(rv.headers['Location'])
    assert location.path == '/sso/oidc/login'
    assert parse_qs(location.query)['login_hint'] == [required.email]
    authorize = urlparse(client.get(rv.headers['Location']).headers['Location'])
    assert parse_qs(authorize.query)['login_hint'] == [required.email]


def test_switching_mail_app_accounts_asks_the_provider_to_sign_in_again(app, client, required):
    with client.session_transaction() as session:
        session['oidc_prompt_login'] = True
    authorize = urlparse(client.get('/sso/oidc/login').headers['Location'])
    assert parse_qs(authorize.query)['prompt'] == ['login']
    authorize = urlparse(client.get('/sso/oidc/login').headers['Location'])
    assert 'prompt' not in parse_qs(authorize.query)


def test_other_addresses_continue_with_a_password(app, client, required):
    other = models.Domain(name='other.example')
    user = models.User(localpart='bob', domain=other)
    user.set_password('password')
    models.db.session.add_all([other, user])
    models.db.session.commit()
    rv = continue_with(client, user.email)
    page = rv.get_data(as_text=True)
    assert rv.status_code == 200
    assert 'name="pw"' in page and 'readonly' in page
    assert 'Use a different e-mail address' in page
    assert 'value="password"' in page          # the step travels with the form
    assert 'Sign in with single sign-on' in page
    rv = client.post('/sso/login', data={'email': user.email, 'pw': 'password',
                                          'step': 'password', 'submit': 'y'})
    assert rv.status_code == 302
    assert session_user(client) == (user.email, sso_policy.METHOD_PASSWORD)


def test_the_chosen_destination_is_kept_through_the_identity_provider(app, client, required):
    continue_with(client, required.email, destination='admin', destination_explicit='1')
    with client.session_transaction() as session:
        assert session['signin_destination']['path'] == '/admin'


def test_every_domain_sso_skips_the_form(app, client, required):
    app.config['OIDC_REQUIRED_DOMAINS'] = {'*'}
    rv = client.get('/sso/login')
    assert urlparse(rv.headers['Location']).path == '/sso/oidc/login'
    page = client.get('/sso/login', query_string={'method': 'password'}).get_data(as_text=True)
    assert 'name="pw"' in page          # break-glass route


def test_without_oidc_the_combined_form_is_unchanged(app, client, required):
    app.config['OIDC_ENABLED'] = False
    page = client.get('/sso/login').get_data(as_text=True)
    assert 'name="pw"' in page
    assert 'name="submitContinue"' not in page
    assert 'single sign-on' not in page and 'password or passkey' not in page


def test_an_invalid_address_stays_on_the_email_step(app, client, required):
    rv = continue_with(client, 'not-an-address')
    page = rv.get_data(as_text=True)
    assert rv.status_code == 200
    assert 'name="submitContinue"' in page and 'name="pw"' not in page
