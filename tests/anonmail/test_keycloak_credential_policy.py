"""Credentials set up before 2FA was required stop working once it is.

Every app token, OAuth grant and passkey records how the session that created
it was authenticated; webmail tokens use the session that minted them. When
the mailbox, its domain or the server default starts requiring 2FA, only
credentials created with 2FA keep working, and relaxing the policy restores
the others.
"""

import base64
import hashlib
import secrets
from types import SimpleNamespace

import flask
import pytest
from webauthn.helpers import bytes_to_base64url

from mailu import keycloak, models, oauth2, utils
from mailu.internal import nginx

from .test_keycloak_sso import realm  # noqa: F401  (fixture)


IP = '203.0.113.5'


def _token(user, method):
    raw = secrets.token_hex(16)
    token = models.Token(user_email=user.email, auth_method=method, comment=str(method))
    token.set_password(raw)
    models.db.session.add(token)
    models.db.session.commit()
    return raw


@pytest.fixture
def mailbox(app, realm):
    """A mailbox in a domain that does not require 2FA yet."""
    app.config.update(KEYCLOAK_MFA_DEFAULT=False, AUTH_REQUIRE_TOKENS=False, WTF_CSRF_ENABLED=False)
    domain = models.Domain(name='example.org')
    user = models.User(localpart='alice', domain=domain)
    user.set_password('password')
    models.db.session.add_all([domain, user])
    models.db.session.commit()
    return user


def _require(app, user, how):
    if how == 'mailbox':
        user.mfa_required = True
    elif how == 'domain':
        user.domain.mfa_required = True
    else:
        app.config['KEYCLOAK_MFA_DEFAULT'] = True
    models.db.session.commit()


def _relax(app, user, how):
    if how == 'mailbox':
        user.mfa_required = None
    elif how == 'domain':
        user.domain.mfa_required = None
    else:
        app.config['KEYCLOAK_MFA_DEFAULT'] = False
    models.db.session.commit()


def _imap(user, secret):
    return nginx.check_credentials(user, secret, IP, 'imap', '993')


@pytest.mark.parametrize('how', ['mailbox', 'domain', 'default'])
def test_app_tokens_created_without_2fa_stop_working_when_it_becomes_required(app, mailbox, how):
    without = {method: _token(mailbox, method)
               for method in (None, keycloak.AUTH_PASSWORD, keycloak.AUTH_API,
                              keycloak.AUTH_SETUP, keycloak.AUTH_PASSKEY_BASIC)}
    with_2fa = {method: _token(mailbox, method)
                for method in (keycloak.AUTH_KEYCLOAK, keycloak.AUTH_PROXY, keycloak.AUTH_PASSKEY)}
    with app.test_request_context():
        assert all(_imap(mailbox, raw) for raw in (*without.values(), *with_2fa.values()))
        _require(app, mailbox, how)
        for method, raw in without.items():
            assert not _imap(mailbox, raw), method
            assert not nginx.check_credentials(mailbox, raw, IP, 'smtp', '465'), method
        for method, raw in with_2fa.items():
            assert _imap(mailbox, raw), method
        # Passkey-created tokens count only while passkeys are allowed as 2FA.
        app.config['KEYCLOAK_ALLOW_PASSKEYS'] = False
        assert not _imap(mailbox, with_2fa[keycloak.AUTH_PASSKEY])
        app.config['KEYCLOAK_ALLOW_PASSKEYS'] = True
        _relax(app, mailbox, how)
        assert all(_imap(mailbox, raw) for raw in without.values())
    assert {token.blocked_by_mfa for token in mailbox.tokens} == {False}


def test_token_list_marks_tokens_that_need_2fa(app, client, mailbox):
    _token(mailbox, keycloak.AUTH_PASSWORD)
    mailbox.mfa_required = True
    models.db.session.commit()
    assert mailbox.tokens[0].blocked_by_mfa
    with client.session_transaction() as session:
        session['_user_id'] = mailbox.email
        session['_fresh'] = True
        session[keycloak.SESSION_AUTH_METHOD] = keycloak.AUTH_KEYCLOAK
    page = client.get('/admin/token/list')
    assert page.status_code == 200
    assert b'Disabled: needs 2FA' in page.data


@pytest.mark.parametrize('method', [keycloak.AUTH_PASSWORD, keycloak.AUTH_KEYCLOAK, None])
def test_ui_records_how_the_token_creator_signed_in(app, client, mailbox, method):
    with client.session_transaction() as session:
        session['_user_id'] = mailbox.email
        session['_fresh'] = True
        if method:
            session[keycloak.SESSION_AUTH_METHOD] = method
    response = client.post('/admin/token/create', data={
        'raw_password': '0123456789abcdef' * 2, 'comment': 'phone', 'ip': '', 'submit': 'Save',
    })
    assert response.status_code == 302
    assert mailbox.tokens[0].auth_method == (method or keycloak.AUTH_PASSWORD)


def test_api_tokens_are_recorded_as_api(app, client, mailbox):
    response = client.post('/api/v1/token', json={'email': mailbox.email, 'comment': 'robot'},
                           headers={'Authorization': f'Bearer {app.config["API_TOKEN"]}'})
    assert response.status_code == 200, response.data
    assert mailbox.tokens[0].auth_method == keycloak.AUTH_API


def _grant(app, user, method):
    with app.test_request_context(headers={'User-Agent': 'Thunderbird/161.0'}):
        return oauth2._issue_tokens(user.email, 'mailu', 'imap smtp offline_access', auth_method=method)


def _active(client, tokens):
    return client.post('/internal/oauth2/introspect', data={'token': tokens['access_token']},
                       headers={'X-Dovecot-Auth-Protocol': 'imap'}).get_json()['active']


def _refresh(client, tokens):
    return client.post('/admin/oauth2/token', data={
        'grant_type': 'refresh_token', 'client_id': 'mailu', 'refresh_token': tokens['refresh_token'],
    })


@pytest.mark.parametrize('how', ['mailbox', 'domain', 'default'])
def test_oauth_grants_authorised_without_2fa_stop_working(app, client, mailbox, how):
    old = _grant(app, mailbox, keycloak.AUTH_PASSWORD)
    legacy = _grant(app, mailbox, None)
    new = _grant(app, mailbox, keycloak.AUTH_KEYCLOAK)
    assert _active(client, old) and _active(client, legacy) and _active(client, new)
    _require(app, mailbox, how)
    assert not _active(client, old)
    assert not _active(client, legacy)
    assert _active(client, new)
    response = _refresh(client, old)
    assert response.status_code == 400 and response.get_json()['error'] == 'invalid_grant'
    assert _refresh(client, new).status_code == 200
    # The refused grant is kept, so relaxing the policy restores it.
    assert models.OAuth2Grant.query.count() == 3
    _relax(app, mailbox, how)
    assert _active(client, old)
    assert _refresh(client, old).status_code == 200


def test_oauth_consent_given_without_2fa_cannot_be_exchanged_after_enforcement(app, client, mailbox):
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    codes = {}
    for method in (keycloak.AUTH_PASSWORD, keycloak.AUTH_KEYCLOAK):
        raw = secrets.token_urlsafe(32)
        models.db.session.add(models.OAuth2AuthorizationCode(
            code_hash=oauth2._authorization_code_hash(raw), user=mailbox, client_id='mailu',
            redirect_uri='http://127.0.0.1:49152/', scope='imap', code_challenge=challenge,
            expires_at=2**31 - 1, auth_method=method,
        ))
        codes[method] = raw
    models.db.session.commit()
    mailbox.mfa_required = True
    models.db.session.commit()

    def exchange(code):
        return client.post('/admin/oauth2/token', data={
            'grant_type': 'authorization_code', 'client_id': 'mailu', 'code': code,
            'redirect_uri': 'http://127.0.0.1:49152/', 'code_verifier': verifier,
        })

    assert exchange(codes[keycloak.AUTH_PASSWORD]).get_json()['error'] == 'invalid_grant'
    response = exchange(codes[keycloak.AUTH_KEYCLOAK])
    assert response.status_code == 200
    grant = models.OAuth2Grant.query.one()
    assert grant.auth_method == keycloak.AUTH_KEYCLOAK


def test_oauth_consent_records_the_session_method(client, mailbox):
    with client.session_transaction() as session:
        session['_user_id'] = mailbox.email
        session['_fresh'] = True
        session[keycloak.SESSION_AUTH_METHOD] = keycloak.AUTH_KEYCLOAK
    query = {'client_id': 'mailu', 'response_type': 'code', 'redirect_uri': 'http://127.0.0.1:49152/',
             'scope': 'imap', 'code_challenge': 'A' * 43, 'code_challenge_method': 'S256', 'state': 's'}
    consent = client.get('/admin/oauth2/authorize', query_string=query)
    assert consent.status_code == 200
    request_id = consent.data.split(b'name="request_id"', 1)[1].split(b'value="', 1)[1].split(b'"', 1)[0]
    response = client.post('/admin/oauth2/authorize', data={
        'request_id': request_id.decode(), 'selected_scopes': ['imap'], 'approve': 'Allow access',
    })
    assert response.status_code == 302 and 'code=' in response.headers['Location']
    assert models.OAuth2AuthorizationCode.query.one().auth_method == keycloak.AUTH_KEYCLOAK


def _webmail_token(client, user, method):
    flask.g.pop('_login_user', None)
    with client.session_transaction() as session:
        session.clear()
        session['_user_id'] = user.email
        session['_fresh'] = True
        session[keycloak.SESSION_AUTH_METHOD] = method
    response = client.get('/internal/auth/user')
    assert response.status_code == 200
    return response.headers['X-User-Token']


@pytest.mark.parametrize('how', ['mailbox', 'domain', 'default'])
def test_webmail_tokens_from_sessions_without_2fa_stop_working(app, client, mailbox, how):
    old = _webmail_token(client, mailbox, keycloak.AUTH_PASSWORD)
    new = _webmail_token(app.test_client(), mailbox, keycloak.AUTH_KEYCLOAK)
    assert old != new
    with app.test_request_context():
        assert utils.verify_temp_token(mailbox.email, old)
        _require(app, mailbox, how)
        assert not utils.verify_temp_token(mailbox.email, old)
        assert not nginx.check_credentials(mailbox, old, IP, 'imap', '10143')
        assert utils.verify_temp_token(mailbox.email, new)
        assert nginx.check_credentials(mailbox, new, IP, 'imap', '10143')
        _relax(app, mailbox, how)
        assert utils.verify_temp_token(mailbox.email, old)


def _passkey(user, credential_id, method):
    models.db.session.add(models.Passkey(
        user=user, credential_id=credential_id, public_key=b'public-key', sign_count=1,
        aaguid='adce0002-35bc-c60a-648b-0b25f1f05503', name=str(method), auth_method=method,
    ))
    models.db.session.commit()


def _passkey_sign_in(client, monkeypatch, user, credential_id, user_verified=True):
    from mailu.sso.views import passkeys as sso_passkeys
    seen = {}

    def verify(**kwargs):
        seen.update(kwargs)
        if kwargs['require_user_verification'] and not user_verified:
            raise ValueError('User verification is required but user was not verified')
        return SimpleNamespace(new_sign_count=2, user_verified=user_verified,
                               credential_device_type='single_device', credential_backed_up=False)

    monkeypatch.setattr(sso_passkeys, 'verify_authentication_response', verify)
    monkeypatch.setattr(sso_passkeys.webauthn_config, 'authenticator_flags',
                        lambda *args, **kwargs: SimpleNamespace(up=True, uv=user_verified, be=False, bs=False))
    flask.g.pop('_login_user', None)
    with client.session_transaction() as session:
        session.clear()
        session['passkey_login_challenge'] = bytes_to_base64url(b'test-challenge')
        session['passkey_login_email'] = user.email
        session['passkey_login_destination'] = '/admin/'
    response = client.post('/sso/passkey/verify', json={'id': bytes_to_base64url(credential_id)})
    return response, seen


def test_passkey_registered_with_2fa_signs_in_a_2fa_mailbox(app, client, monkeypatch, mailbox):
    app.config['WTF_CSRF_ENABLED'] = False
    _passkey(mailbox, b'with-2fa', keycloak.AUTH_KEYCLOAK)
    mailbox.mfa_required = True
    models.db.session.commit()
    response, seen = _passkey_sign_in(client, monkeypatch, mailbox, b'with-2fa')
    assert response.status_code == 200, response.get_json()
    assert seen['require_user_verification'] is True  # enforced for 2FA mailboxes
    with client.session_transaction() as session:
        assert session[keycloak.SESSION_AUTH_METHOD] == keycloak.AUTH_PASSKEY
    flask.g.pop('_login_user', None)
    assert client.get('/internal/auth/user').status_code == 200


def test_passkey_without_user_verification_is_refused_for_a_2fa_mailbox(app, client, monkeypatch, mailbox):
    app.config['WTF_CSRF_ENABLED'] = False
    _passkey(mailbox, b'no-uv', keycloak.AUTH_KEYCLOAK)
    mailbox.mfa_required = True
    models.db.session.commit()
    response, _ = _passkey_sign_in(client, monkeypatch, mailbox, b'no-uv', user_verified=False)
    assert response.status_code == 401
    assert 'user verification' in response.get_json()['error']
    flask.g.pop('_login_user', None)
    assert client.get('/internal/auth/user').status_code == 403


@pytest.mark.parametrize('method', [None, keycloak.AUTH_PASSWORD, keycloak.AUTH_SETUP, keycloak.AUTH_API])
def test_passkey_registered_without_2fa_is_refused_once_2fa_is_required(app, client, monkeypatch, mailbox, method):
    app.config['WTF_CSRF_ENABLED'] = False
    _passkey(mailbox, b'old', method)
    response, _ = _passkey_sign_in(client, monkeypatch, mailbox, b'old')
    assert response.status_code == 200  # fine while 2FA is not required
    with client.session_transaction() as session:
        assert session[keycloak.SESSION_AUTH_METHOD] == keycloak.AUTH_PASSKEY_BASIC
    mailbox.domain.mfa_required = True
    models.db.session.commit()
    response, _ = _passkey_sign_in(client, monkeypatch, mailbox, b'old')
    assert response.status_code == 403
    assert 'two-factor' in response.get_json()['error']


def test_passkeys_do_not_count_as_2fa_when_disabled(app, client, monkeypatch, mailbox):
    app.config.update(WTF_CSRF_ENABLED=False, KEYCLOAK_ALLOW_PASSKEYS=False)
    _passkey(mailbox, b'with-2fa', keycloak.AUTH_KEYCLOAK)
    mailbox.mfa_required = True
    models.db.session.commit()
    response, _ = _passkey_sign_in(client, monkeypatch, mailbox, b'with-2fa')
    assert response.status_code == 403


@pytest.mark.parametrize('method', [keycloak.AUTH_KEYCLOAK, keycloak.AUTH_PASSWORD])
def test_passkey_registration_records_the_session_method(app, client, monkeypatch, mailbox, method):
    from mailu.ui.views import passkeys as ui_passkeys
    app.config['WTF_CSRF_ENABLED'] = False
    seen = {}

    def register(user, payload, challenge, auth_method=None):
        seen['auth_method'] = auth_method
        credential = models.Passkey(
            user=user, credential_id=b'new', public_key=b'k', aaguid='adce0002-35bc-c60a-648b-0b25f1f05503',
            auth_method=auth_method,
        )
        models.db.session.add(credential)
        return SimpleNamespace(
            credential=credential, attestation_format='none',
            flags=SimpleNamespace(up=True, uv=True, be=False, bs=False),
            verification=SimpleNamespace(aaguid=credential.aaguid, user_verified=True, sign_count=0,
                                         credential_device_type='single_device', credential_backed_up=False),
        )

    monkeypatch.setattr(ui_passkeys.webauthn_config, 'register_credential', register)
    with client.session_transaction() as session:
        session['_user_id'] = mailbox.email
        session['_fresh'] = True
        session[keycloak.SESSION_AUTH_METHOD] = method
        session['passkey_registration_challenge'] = bytes_to_base64url(b'challenge')
        session['passkey_registration_user'] = mailbox.email
    response = client.post('/admin/user/passkeys', json={'id': 'x', 'name': 'laptop'})
    assert response.status_code < 400, response.get_data(as_text=True)[:300]
    assert seen['auth_method'] == method
    assert models.db.session.get(models.Passkey, b'new').auth_method == method
