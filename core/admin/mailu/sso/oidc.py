import base64
import html
import hashlib
import json
import secrets
import time
from urllib.parse import urlencode, urljoin, urlparse, unquote

import flask
import flask_login
import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils
from cryptography.hazmat.primitives.hashes import SHA256, SHA384, SHA512
from flask import current_app as app
from flask_babel import lazy_gettext as _

from mailu import auth_flow, models, signin, sso_policy, utils as mailu_utils


JWT_ALGORITHMS = {
    'EdDSA': ('eddsa', None),
    'ES256': ('ecdsa', SHA256()),
    'ES384': ('ecdsa', SHA384()),
    'ES512': ('ecdsa', SHA512()),
    'RS256': ('rsa', SHA256()),
    'RS384': ('rsa', SHA384()),
    'RS512': ('rsa', SHA512()),
}

JWK_KEY_TYPES = {
    'EdDSA': 'OKP',
    'ES256': 'EC',
    'ES384': 'EC',
    'ES512': 'EC',
    'RS256': 'RSA',
    'RS384': 'RSA',
    'RS512': 'RSA',
}

EC_CURVES = {
    'P-256': ec.SECP256R1(),
    'P-384': ec.SECP384R1(),
    'P-521': ec.SECP521R1(),
}


def enabled():
    return bool(app.config.get('OIDC_ENABLED'))


def redirect_uri():
    configured = app.config.get('OIDC_REDIRECT_URI')
    if configured:
        return configured
    return flask.url_for('sso.oidc_callback', _external=True)


def provider_config():
    discovery_url = app.config.get('OIDC_DISCOVERY_URL')
    if discovery_url:
        response = requests.get(discovery_url, timeout=10)
        response.raise_for_status()
        data = response.json()
    else:
        data = {}

    authorization_endpoint = app.config.get('OIDC_AUTHORIZATION_ENDPOINT') or data.get('authorization_endpoint')
    token_endpoint = app.config.get('OIDC_TOKEN_ENDPOINT') or data.get('token_endpoint')
    userinfo_endpoint = app.config.get('OIDC_USERINFO_ENDPOINT') or data.get('userinfo_endpoint')
    jwks_uri = app.config.get('OIDC_JWKS_URI') or data.get('jwks_uri')
    end_session_endpoint = app.config.get('OIDC_END_SESSION_ENDPOINT') or data.get('end_session_endpoint')
    configured_issuer = app.config.get('OIDC_ISSUER')
    issuer = configured_issuer or data.get('issuer')

    if not authorization_endpoint or not token_endpoint or not userinfo_endpoint or not jwks_uri:
        raise RuntimeError('OIDC is enabled but provider endpoints are incomplete')
    # Every ID token's "iss" is checked against this, so it must be known.
    if not issuer:
        raise RuntimeError('OIDC is enabled but the issuer is unknown: set OIDC_ISSUER or OIDC_DISCOVERY_URL')
    # OpenID Connect Discovery 1.0, section 4.3: the document must describe the expected issuer.
    if configured_issuer and data.get('issuer') and data['issuer'] != configured_issuer:
        raise RuntimeError(f'OIDC discovery issuer {data["issuer"]!r} does not match OIDC_ISSUER')

    return {
        'authorization_endpoint': authorization_endpoint,
        'token_endpoint': token_endpoint,
        'userinfo_endpoint': userinfo_endpoint,
        'jwks_uri': jwks_uri,
        'issuer': issuer,
        'end_session_endpoint': end_session_endpoint,
    }


def _base64url_decode(value):
    padding_len = (-len(value)) % 4
    return base64.urlsafe_b64decode(value + ('=' * padding_len))


def _base64url_uint(value):
    return int.from_bytes(_base64url_decode(value), 'big')


def _load_jwt_part(value):
    return json.loads(_base64url_decode(value))


def _code_challenge(verifier):
    digest = hashlib.sha256(verifier.encode('ascii')).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')


def _has_usable_redirect():
    if 'homepage' in flask.request.url:
        return None
    if url := flask.request.args.get('url'):
        target = urlparse(urljoin(flask.request.url, unquote(url)))
        if target.netloc == urlparse(flask.request.url).netloc:
            return target.geturl()
    return None


def _destination():
    # An explicit ?url= wins; otherwise resume a pending sign-in destination,
    # such as an OAuth2 authorization request from a mail client.
    return _has_usable_redirect() or signin.pending() or app.config['WEB_ADMIN']


def authorize_url(login_hint=None):
    config = provider_config()
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    code_verifier = secrets.token_urlsafe(64)
    flask.session['oidc_state'] = state
    flask.session['oidc_nonce'] = nonce
    flask.session['oidc_code_verifier'] = code_verifier
    flask.session['oidc_destination'] = _destination()

    query = {
        'response_type': 'code',
        'client_id': app.config['OIDC_CLIENT_ID'],
        'redirect_uri': redirect_uri(),
        'scope': app.config['OIDC_SCOPES'],
        'state': state,
        'nonce': nonce,
        'code_challenge': _code_challenge(code_verifier),
        'code_challenge_method': 'S256',
    }
    if login_hint:
        # Lets the provider prefill or skip its username step.
        query['login_hint'] = login_hint
    if flask.session.pop('oidc_prompt_login', False):
        query['prompt'] = 'login'
    return f'{config["authorization_endpoint"]}?{urlencode(query)}'


def exchange_code(code):
    config = provider_config()
    data = {
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': redirect_uri(),
        'client_id': app.config['OIDC_CLIENT_ID'],
        'code_verifier': flask.session.pop('oidc_code_verifier', ''),
    }
    auth = None
    headers = {'Accept': 'application/json'}
    method = app.config.get('OIDC_CLIENT_AUTH_METHOD')
    secret = app.config.get('OIDC_CLIENT_SECRET')
    if method == 'client_secret_basic' and secret:
        auth = (app.config['OIDC_CLIENT_ID'], secret)
    elif method == 'client_secret_post' and secret:
        data['client_secret'] = secret
    elif method == 'none':
        pass
    elif secret:
        auth = (app.config['OIDC_CLIENT_ID'], secret)
    response = requests.post(config['token_endpoint'], data=data, headers=headers, auth=auth, timeout=10)
    if not response.ok:
        # RFC 6749 §5.2 error codes are safe to log and explain most failures,
        # such as invalid_client for a wrong or missing client secret.
        try:
            error = response.json()
        except ValueError:
            error = {}
        flask.current_app.logger.warning(
            'OIDC token request failed: HTTP %s, error=%r, description=%r, client authentication=%s',
            response.status_code, error.get('error'), error.get('error_description'),
            'basic' if auth else ('post' if 'client_secret' in data else 'none'),
        )
    response.raise_for_status()
    return response.json()


# A token signed with an unknown key makes Mailu fetch the keys again, at
# most this often, so that forged key IDs cannot be used to flood the provider.
JWKS_REFRESH_INTERVAL = 60


def fetch_jwks(jwks_uri, force=False):
    cached = app.config.get('_OIDC_JWKS_CACHE')
    now = time.time()
    if cached and cached['uri'] == jwks_uri:
        if not force and cached['expires_at'] > now:
            return cached['jwks']
        if force and cached.get('fetched_at', 0) + JWKS_REFRESH_INTERVAL > now:
            return cached['jwks']

    response = requests.get(jwks_uri, headers={'Accept': 'application/json'}, timeout=10)
    response.raise_for_status()
    jwks = response.json()
    app.config['_OIDC_JWKS_CACHE'] = {
        'uri': jwks_uri,
        'jwks': jwks,
        'fetched_at': now,
        'expires_at': now + int(app.config.get('OIDC_JWKS_CACHE_SECONDS') or 3600),
    }
    return jwks


def _jwk_matches(header, jwk):
    alg = header.get('alg')
    if jwk.get('kty') != JWK_KEY_TYPES.get(alg):
        return False
    if jwk.get('use') not in (None, 'sig'):
        return False
    if header.get('kid') and jwk.get('kid') != header.get('kid'):
        return False
    if jwk.get('alg') and jwk.get('alg') != header.get('alg'):
        return False
    return True


def _public_key_from_jwk(jwk):
    if jwk.get('kty') == 'RSA':
        numbers = rsa.RSAPublicNumbers(
            e=_base64url_uint(jwk['e']),
            n=_base64url_uint(jwk['n']),
        )
        return numbers.public_key()
    if jwk.get('kty') == 'EC':
        curve = EC_CURVES.get(jwk.get('crv'))
        if not curve:
            raise ValueError('unsupported EC JWK curve')
        numbers = ec.EllipticCurvePublicNumbers(
            x=_base64url_uint(jwk['x']),
            y=_base64url_uint(jwk['y']),
            curve=curve,
        )
        return numbers.public_key()
    if jwk.get('kty') == 'OKP' and jwk.get('crv') == 'Ed25519':
        return ed25519.Ed25519PublicKey.from_public_bytes(_base64url_decode(jwk['x']))
    raise ValueError('unsupported JWK key type')


def _ecdsa_signature_from_jose(signature):
    size = len(signature) // 2
    if not size or len(signature) % 2:
        raise ValueError('invalid ECDSA signature')
    r = int.from_bytes(signature[:size], 'big')
    s = int.from_bytes(signature[size:], 'big')
    return utils.encode_dss_signature(r, s)


def _verify_signature(header, signing_input, signature, jwks):
    alg = header.get('alg')
    allowed = app.config.get('OIDC_JWT_ALGORITHMS') or {'EdDSA', 'ES256', 'RS256'}
    if alg not in allowed or alg not in JWT_ALGORITHMS:
        raise ValueError('unsupported or disallowed JWT algorithm')

    candidates = [jwk for jwk in jwks.get('keys', []) if _jwk_matches(header, jwk)]
    if not candidates:
        raise ValueError('no matching JWK')

    family, hash_algorithm = JWT_ALGORITHMS[alg]
    for jwk in candidates:
        public_key = _public_key_from_jwk(jwk)
        try:
            if family == 'rsa':
                public_key.verify(signature, signing_input, padding.PKCS1v15(), hash_algorithm)
            elif family == 'ecdsa':
                public_key.verify(_ecdsa_signature_from_jose(signature), signing_input, ec.ECDSA(hash_algorithm))
            elif family == 'eddsa':
                public_key.verify(signature, signing_input)
            else:
                raise ValueError('unsupported JWT algorithm family')
            return
        except InvalidSignature:
            continue
    raise ValueError('invalid JWT signature')


def _validate_jwt_claims(claims):
    config = provider_config()
    now = int(time.time())
    leeway = int(app.config.get('OIDC_CLOCK_SKEW_SECONDS') or 60)
    client_id = app.config['OIDC_CLIENT_ID']

    if not config.get('issuer') or claims.get('iss') != config['issuer']:
        raise ValueError('invalid JWT issuer')

    aud = claims.get('aud')
    if isinstance(aud, str):
        audiences = [aud]
    elif isinstance(aud, list):
        audiences = aud
    else:
        raise ValueError('missing JWT audience')
    if client_id not in audiences:
        raise ValueError('invalid JWT audience')
    if len(audiences) > 1 and claims.get('azp') not in (None, client_id):
        raise ValueError('invalid JWT authorized party')

    if not isinstance(claims.get('exp'), int) or now > claims['exp'] + leeway:
        raise ValueError('expired JWT')
    if 'nbf' in claims and isinstance(claims['nbf'], int) and now + leeway < claims['nbf']:
        raise ValueError('JWT not yet valid')
    if not isinstance(claims.get('iat'), int) or now + leeway < claims['iat']:
        raise ValueError('invalid JWT issued-at')

    expected_nonce = flask.session.pop('oidc_nonce', None)
    if not expected_nonce or not claims.get('nonce') or not secrets.compare_digest(expected_nonce, claims['nonce']):
        raise ValueError('invalid JWT nonce')


def validate_id_token(id_token):
    parts = id_token.split('.')
    if len(parts) != 3:
        raise ValueError('invalid JWT structure')
    header = _load_jwt_part(parts[0])
    claims = _load_jwt_part(parts[1])
    signing_input = f'{parts[0]}.{parts[1]}'.encode('ascii')
    signature = _base64url_decode(parts[2])

    config = provider_config()
    jwks = fetch_jwks(config['jwks_uri'])
    if not any(_jwk_matches(header, jwk) for jwk in jwks.get('keys', [])):
        # The provider may have rotated its signing keys since they were cached.
        jwks = fetch_jwks(config['jwks_uri'], force=True)
    _verify_signature(header, signing_input, signature, jwks)
    _validate_jwt_claims(claims)
    return claims


def fetch_userinfo(access_token):
    config = provider_config()
    response = requests.get(
        config['userinfo_endpoint'],
        headers={'Authorization': f'Bearer {access_token}', 'Accept': 'application/json'},
        timeout=10,
    )
    response.raise_for_status()
    return response.json()


def _allowed_domain(email):
    allowed = app.config.get('OIDC_ALLOWED_DOMAINS')
    if not allowed:
        return True
    domain = email.rsplit('@', 1)[1]
    return domain in allowed


def _user_from_email(email):
    user = models.User.get(email)
    if user:
        return user if user.enabled else None

    if not app.config.get('OIDC_CREATE_USER'):
        return None

    localpart, domain_name = email.rsplit('@', 1)
    domain = models.db.session.get(models.Domain, domain_name)
    if not domain:
        return None
    if domain.max_users != -1 and len(domain.users) >= domain.max_users:
        return None

    user = models.User(localpart=localpart, domain=domain)
    user.set_password(secrets.token_urlsafe(), keep_sessions=set(flask.session))
    models.db.session.add(user)
    models.db.session.commit()
    user.send_welcome()
    return user


def merge_userinfo_claims(id_token_claims, userinfo_claims):
    """Combine the claims, as OpenID Connect Core 1.0 section 5.3.2 requires.

    The UserInfo response must name the same subject as the ID token. It can
    only add claims: the signed ID token's own claims, such as ``email`` and
    ``email_verified``, are never replaced by the unsigned response.
    """
    if not isinstance(userinfo_claims, dict):
        raise ValueError('UserInfo response is not a JSON object')
    if not userinfo_claims.get('sub') or userinfo_claims['sub'] != id_token_claims.get('sub'):
        raise ValueError('UserInfo subject is missing or does not match the ID token subject')
    claims = dict(userinfo_claims)
    claims.update(id_token_claims)
    return claims


def login_user_from_claims(claims):
    email_claim = app.config.get('OIDC_EMAIL_CLAIM') or 'email'
    email = (claims.get(email_claim) or '').strip().lower()
    if not email or '@' not in email:
        flask.current_app.logger.warning('OIDC login failed: missing email claim')
        return None

    if app.config.get('OIDC_REQUIRE_EMAIL_VERIFIED') and claims.get('email_verified') is not True:
        flask.current_app.logger.warning('OIDC login failed for %s: email is not verified', email)
        return None

    if not _allowed_domain(email):
        flask.current_app.logger.warning('OIDC login failed for %s: domain is not allowed', email)
        return None

    user = _user_from_email(email)
    if not user:
        flask.current_app.logger.warning('OIDC login failed for %s: user does not exist or cannot be created', email)
        return None

    flask.session.regenerate()
    if not mailu_utils.login_user(user, method=sso_policy.METHOD_OIDC):
        flask.current_app.logger.warning('OIDC login failed for %s: user is disabled', email)
        return None
    flask.current_app.logger.info('OIDC login succeeded for %s', email)
    return user


SESSION_ID_TOKEN_KEY = 'oidc_id_token'


def logout_url(session, after_logout):
    """The provider's end-session URL for a session signed in through OIDC.

    Logging out of Mailu then also ends the provider session, so the next
    sign-in asks for credentials and MFA again. Returns None when the session
    was not made through OIDC or the provider has no end-session endpoint.
    """
    id_token = session.get(SESSION_ID_TOKEN_KEY)
    if not id_token or sso_policy.session_method(session) != sso_policy.METHOD_OIDC:
        return None
    try:
        endpoint = provider_config().get('end_session_endpoint')
    except Exception:
        flask.current_app.logger.exception('OIDC logout: provider configuration unavailable')
        return None
    if not endpoint:
        return None
    params = {
        'id_token_hint': id_token,
        'client_id': app.config['OIDC_CLIENT_ID'],
        'post_logout_redirect_uri': after_logout,
    }
    separator = '&' if '?' in endpoint else '?'
    return f'{endpoint}{separator}{urlencode(params)}'


def validate_callback_state():
    expected = flask.session.pop('oidc_state', None)
    received = flask.request.args.get('state')
    return expected and received and secrets.compare_digest(expected, received)


def _setting_set(name):
    value = app.config.get(name) or ''
    if isinstance(value, str):
        value = value.split(',')
    return {item.strip() for item in value if item and item.strip()}


def authentication_strength_problem(claims):
    """Return why the ID token does not prove strong enough authentication, or None.

    ``OIDC_REQUIRED_ACR`` lists acceptable ``acr`` values; ``OIDC_REQUIRED_AMR``
    lists ``amr`` methods of which at least one must be present. Both apply
    when both are set. authentik sends ``amr: ["mfa"]`` after an authenticator
    validation stage; its ``acr`` is a fixed default and proves nothing.
    """
    required_acr = _setting_set('OIDC_REQUIRED_ACR')
    required_amr = _setting_set('OIDC_REQUIRED_AMR')
    if required_acr and claims.get('acr') not in required_acr:
        return f'acr {claims.get("acr")!r} is not one of {sorted(required_acr)}'
    if required_amr:
        amr = claims.get('amr')
        if not isinstance(amr, list) or not required_amr.intersection(
                value for value in amr if isinstance(value, str)):
            return f'amr {amr!r} contains none of {sorted(required_amr)}'
    return None


def login_failed(message):
    flask.flash(message, 'error')
    return flask.redirect(flask.url_for('sso.login'))


def callback_bounce():
    """Answer the cross-site redirect from the provider without the session.

    Mailu's session cookie is SameSite=Strict, so the browser does not send it
    on the provider's redirect back to /sso/oidc/callback, and the OIDC state
    would look missing. This page never reads or writes the session (so it
    sets no cookie that could replace the real one) and sends the browser on
    to /sso/oidc/finish. That second request starts on Mailu's own site, so the
    browser sends the session cookie with it.
    """
    flask.request.environ['mailu.session_readonly'] = True
    target = flask.url_for('sso.oidc_finish')
    if query := flask.request.query_string.decode('ascii', 'replace'):
        target = f'{target}?{query}'
    target = html.escape(target, quote=True)
    body = (
        '<!doctype html><html><head><meta charset="utf-8">'
        f'<meta http-equiv="refresh" content="0;url={target}">'
        '<title>Signing in</title></head><body>'
        f'<p><a href="{target}">Continue signing in</a></p>'
        '</body></html>'
    )
    response = flask.Response(body, mimetype='text/html')
    response.headers['Cache-Control'] = 'no-store'
    # Keep the authorization code out of Referer headers.
    response.headers['Referrer-Policy'] = 'no-referrer'
    return response


def handle_callback():
    if error := flask.request.args.get('error'):
        description = flask.request.args.get('error_description') or error
        flask.current_app.logger.warning('OIDC provider returned an error: %s', description)
        return login_failed(_('OpenID Connect login failed'))

    if not validate_callback_state():
        flask.current_app.logger.warning('OIDC login failed: invalid state')
        return login_failed(_('OpenID Connect login failed'))

    code = flask.request.args.get('code')
    if not code:
        flask.current_app.logger.warning('OIDC login failed: missing authorization code')
        return login_failed(_('OpenID Connect login failed'))

    try:
        token = exchange_code(code)
        access_token = token.get('access_token')
        id_token = token.get('id_token')
        if not access_token or not id_token:
            flask.current_app.logger.warning('OIDC login failed: token response omitted access_token or id_token')
            return login_failed(_('OpenID Connect login failed'))
        claims = validate_id_token(id_token)
        # Only the signed ID token can prove how the user authenticated;
        # check it before UserInfo claims are merged in.
        if problem := authentication_strength_problem(claims):
            flask.current_app.logger.warning('OIDC login failed: %s', problem)
            return login_failed(_('Your sign-in did not use multi-factor authentication. Sign in again with your second factor.'))
        userinfo = fetch_userinfo(access_token)
        user = login_user_from_claims(merge_userinfo_claims(claims, userinfo))
    except Exception:
        flask.current_app.logger.exception('OIDC login failed')
        return login_failed(_('OpenID Connect login failed'))

    if not user:
        return login_failed(_('OpenID Connect login failed'))
    # Sent back to the provider on logout as id_token_hint.
    flask.session[SESSION_ID_TOKEN_KEY] = id_token

    destination = flask.session.pop('oidc_destination', None) or app.config['WEB_ADMIN']
    signin.clear()
    if actions := auth_flow.user_required_actions(user):
        auth_flow.require_actions(flask.session, actions, destination)
        destination = flask.url_for(auth_flow.ACTION_ENDPOINTS[actions[0]])
    return flask.redirect(destination)
