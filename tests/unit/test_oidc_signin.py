"""Sign-in through an OpenID Connect provider (#2575)."""

import time
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from mailu import models, passwordless
from mailu.sso.views import oidc

ISSUER = 'https://idp.example/application/o/mailu/'
KEY = ec.generate_private_key(ec.SECP256R1())


class Provider:
    """ Answers Mailu's requests the way authentik does. """

    def __init__(self):
        self.claims = {'email': 'alice@sso.example', 'email_verified': True, 'amr': ['pwd', 'mfa']}
        self.userinfo = {}
        self.algorithm, self.key = 'ES256', KEY
        self.nonce = None

    def id_token(self):
        now = int(time.time())
        claims = {'iss': ISSUER, 'aud': 'mailu', 'sub': 'alice-sub', 'iat': now, 'exp': now + 300,
                  'nonce': self.nonce, **self.claims}
        return jwt.encode(claims, self.key, algorithm=self.algorithm, headers={'kid': 'k1'})

    def get(self, url, **kwargs):
        if url.endswith('/openid-configuration'):
            body = {
                'issuer': ISSUER, 'authorization_endpoint': 'https://idp.example/authorize',
                'token_endpoint': 'https://idp.example/token', 'jwks_uri': 'https://idp.example/jwks',
                'userinfo_endpoint': 'https://idp.example/userinfo',
                'end_session_endpoint': 'https://idp.example/end-session',
            }
        else:
            body = self.userinfo
        return Response(body)

    def post(self, url, data, **kwargs):
        assert data['code'] == 'the-code' and data['code_verifier']
        return Response({'id_token': self.id_token(), 'access_token': 'access'})


class Response:
    def __init__(self, body):
        self.body = body

    def raise_for_status(self):
        pass

    def json(self):
        return self.body


@pytest.fixture
def provider(app, monkeypatch):
    app.config.update(
        OIDC_DISCOVERY_URL='https://idp.example/.well-known/openid-configuration',
        OIDC_CLIENT_ID='mailu', OIDC_CLIENT_SECRET='secret', PASSWORDLESS_DOMAINS='sso.example',
        HOSTNAME='mail.example.org', TLS_FLAVOR='cert', WTF_CSRF_ENABLED=False,
    )
    fake = Provider()
    monkeypatch.setattr(oidc.requests, 'get', fake.get)
    monkeypatch.setattr(oidc.requests, 'post', fake.post)
    jwk = {**jwt.algorithms.ECAlgorithm.to_jwk(KEY.public_key(), as_dict=True), 'kid': 'k1', 'use': 'sig'}
    monkeypatch.setattr(jwt.PyJWKClient, 'fetch_data', lambda self: {'keys': [jwk]})
    monkeypatch.setattr(oidc, '_provider_cache', {})
    monkeypatch.setattr(oidc, '_jwks_clients', {})
    models.db.session.add_all([models.Domain(name='sso.example'), models.Domain(name='other.example')])
    for email in ('alice@sso.example', 'bob@other.example'):
        user = models.User(email=email)
        user.set_password('password')
        models.db.session.add(user)
    models.db.session.commit()
    return fake


def request(client, path, **kwargs):
    # a fresh app context per request, so Flask-Login does not reuse the last user
    with client.application.app_context():
        return client.open(path, **kwargs)


def sign_in(client, provider, state=None):
    start = urlsplit(request(client, '/sso/oidc/login?login_hint=alice@sso.example').location)
    params = {key: values[0] for key, values in parse_qs(start.query).items()}
    provider.nonce = params['nonce']
    callback = request(client, f'/sso/oidc/callback?code=the-code&state={state or params["state"]}')
    assert 'Set-Cookie' not in callback.headers
    finish = callback.data.decode().split('url=', 1)[1].split('"', 1)[0].replace('&amp;', '&')
    return params, request(client, finish)


def signed_in(client):
    return request(client, '/admin/token/list').status_code == 200


def test_sign_in(client, provider):
    params, response = sign_in(client, provider)
    assert (params['code_challenge_method'], params['login_hint']) == ('S256', 'alice@sso.example')
    assert params['redirect_uri'] == 'https://mail.example.org/sso/oidc/callback'
    assert response.status_code == 302 and signed_in(client)
    with client.session_transaction() as session:
        assert session[passwordless.SESSION_KEY] == passwordless.OIDC

    logout = urlsplit(request(client, '/sso/logout').location)
    assert logout.netloc == 'idp.example' and parse_qs(logout.query)['id_token_hint']
    assert not signed_in(client)


@pytest.mark.parametrize('change', [
    {'amr': ['pwd']},
    {'email_verified': False},
    {'email': 'bob@other.example'},
    {'email': 'nobody@sso.example'},
])
def test_refused_claims(client, provider, change):
    provider.claims.update(change)
    assert sign_in(client, provider)[1].location.startswith('/sso/login') and not signed_in(client)


def test_refused_tokens(app, client, provider):
    provider.algorithm, provider.key = 'HS256', 'shared-secret-that-is-long-enough-for-hs256'
    sign_in(client, provider)
    assert not signed_in(client)
    provider.algorithm, provider.key = 'ES256', ec.generate_private_key(ec.SECP256R1())
    sign_in(client, provider)
    assert not signed_in(client)
    provider.key = KEY
    sign_in(client, provider, state='forged')
    assert not signed_in(client)
    app.config['OIDC_JWT_ALGORITHMS'] = 'ES256,HS256'
    sign_in(client, provider)
    assert not signed_in(client)


def test_userinfo_must_be_about_the_same_subject(client, provider):
    provider.claims = {'amr': ['mfa']}
    provider.userinfo = {'sub': 'someone-else', 'email': 'alice@sso.example', 'email_verified': True}
    sign_in(client, provider)
    assert not signed_in(client)
    provider.userinfo['sub'] = 'alice-sub'
    sign_in(client, provider)
    assert signed_in(client)


def test_password_form_sends_sso_domains_to_the_provider(client, provider):
    response = request(client, '/sso/login', method='POST', data={'email': 'alice@sso.example', 'pw': 'x'})
    assert response.location == '/sso/oidc/login?login_hint=alice@sso.example'
    assert b'Sign in with single sign-on' in request(client, '/sso/login').data


def test_off_without_discovery_url(app, client, provider):
    app.config['OIDC_DISCOVERY_URL'] = ''
    assert request(client, '/sso/oidc/login').status_code == 404
    assert b'Sign in with single sign-on' not in request(client, '/sso/login').data
