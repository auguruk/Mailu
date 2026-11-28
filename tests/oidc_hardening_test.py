"""OIDC hardening: a required issuer, UserInfo that cannot override the ID
token, signing key rotation, and logout at the identity provider."""

from urllib.parse import parse_qs, urlparse

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from mailu import models, sso_policy
from mailu.sso import oidc

from oidc_test import FakeResponse, jwk_from_private_key
from sso_policy_test import idp, oidc_sign_in, session_user  # noqa: F401 (fixtures)


def signed_in(client):
    return session_user(client)[0]


# Gap 7: the issuer must be known and consistent.

def test_an_unknown_issuer_is_a_configuration_error(app, client, idp):
    app.config['OIDC_ISSUER'] = ''
    with app.test_request_context(), pytest.raises(RuntimeError, match='issuer is unknown'):
        oidc.provider_config()
    rv = client.get('/sso/oidc/login')
    assert 'idp.example.test' not in rv.headers.get('Location', '')
    assert signed_in(client) is None


def test_discovery_must_describe_the_configured_issuer(app, idp, monkeypatch):
    app.config['OIDC_DISCOVERY_URL'] = 'https://idp.example.test/.well-known/openid-configuration'
    monkeypatch.setattr(oidc.requests, 'get', lambda url, **kw: FakeResponse({'issuer': 'https://evil.example/'}))
    with app.test_request_context(), pytest.raises(RuntimeError, match='does not match'):
        oidc.provider_config()


def test_tokens_from_another_issuer_are_refused(client, idp):
    idp['claims'] = {'iss': 'https://evil.example/'}
    oidc_sign_in(client)
    assert signed_in(client) is None


# Gap 8: UserInfo must name the same subject and cannot replace ID token claims.

@pytest.mark.parametrize('userinfo', [{'sub': None}, {'sub': 'someone-else'}])
def test_userinfo_must_name_the_same_subject(client, idp, userinfo):
    idp['userinfo'] = userinfo
    oidc_sign_in(client)
    assert signed_in(client) is None


def test_userinfo_cannot_change_the_address_or_its_verification(app, client, idp):
    other = models.User(localpart='other', domain_name='example.com')
    other.set_password('x')
    models.db.session.add(other)
    models.db.session.commit()
    idp['userinfo'] = {'email': other.email}
    oidc_sign_in(client)
    assert signed_in(client) == idp['user'].email

    client.get('/sso/logout')
    idp['claims'] = {'email_verified': False}
    idp['userinfo'] = {'email_verified': True}
    oidc_sign_in(client)
    assert signed_in(client) is None


def test_userinfo_can_add_claims_the_id_token_lacks(client, idp):
    idp['claims'] = {'email': None, 'email_verified': None}
    oidc_sign_in(client)
    assert signed_in(client) == idp['user'].email


# Gap 9: new signing keys are picked up without waiting for the cache.

def test_rotated_signing_keys_are_fetched_again(app, client, idp, monkeypatch):
    assert oidc_sign_in(client).status_code == 302           # caches the first key
    client.get('/sso/logout')
    app.config['_OIDC_JWKS_CACHE']['fetched_at'] -= oidc.JWKS_REFRESH_INTERVAL

    new_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = jwk_from_private_key(new_key, kid='rotated')
    fetches = []
    original_post, original_get = oidc.requests.post, oidc.requests.get

    def post(*args, **kwargs):
        response = original_post(*args, **kwargs)
        claims = oidc._load_jwt_part(response.json()['id_token'].split('.')[1])
        from oidc_test import signed_id_token
        token = signed_id_token(new_key, claims, kid='rotated')
        return FakeResponse({'access_token': 'at', 'id_token': token})

    def get(url, headers=None, timeout=None):
        if url == app.config['OIDC_JWKS_URI']:
            fetches.append(url)
            return FakeResponse({'keys': [jwk]})
        return original_get(url, headers=headers, timeout=timeout)

    monkeypatch.setattr(oidc.requests, 'post', post)
    monkeypatch.setattr(oidc.requests, 'get', get)
    assert oidc_sign_in(client).status_code == 302
    assert signed_in(client) == idp['user'].email
    assert len(fetches) == 1


def test_unknown_keys_cannot_force_repeated_fetches(app, idp, monkeypatch):
    fetches = []
    monkeypatch.setattr(oidc.requests, 'get', lambda url, **kw: fetches.append(url) or FakeResponse({'keys': []}))
    with app.test_request_context():
        oidc.fetch_jwks(app.config['OIDC_JWKS_URI'])
        for _ in range(5):
            oidc.fetch_jwks(app.config['OIDC_JWKS_URI'], force=True)
    assert len(fetches) == 1


# Gap 10: logging out of Mailu ends the provider session.

def test_logout_ends_the_provider_session(app, client, idp):
    app.config['OIDC_END_SESSION_ENDPOINT'] = 'https://idp.example.test/end-session/'
    oidc_sign_in(client)
    rv = client.get('/sso/logout')
    target = urlparse(rv.headers['Location'])
    assert f'{target.scheme}://{target.netloc}{target.path}' == 'https://idp.example.test/end-session/'
    query = parse_qs(target.query)
    assert query['client_id'] == ['mailu']
    assert query['id_token_hint'][0].count('.') == 2
    assert urlparse(query['post_logout_redirect_uri'][0]).path == '/sso/login'
    assert signed_in(client) is None


def test_logout_stays_local_without_an_end_session_endpoint_or_oidc_session(app, client, idp):
    oidc_sign_in(client)
    assert urlparse(client.get('/sso/logout').headers['Location']).path == '/sso/login'

    app.config['OIDC_END_SESSION_ENDPOINT'] = 'https://idp.example.test/end-session/'
    with client.session_transaction() as session:
        session['_user_id'] = idp['user'].email
        session[sso_policy.SESSION_AUTH_METHOD_KEY] = sso_policy.METHOD_PASSWORD
    assert urlparse(client.get('/sso/logout').headers['Location']).path == '/sso/login'
