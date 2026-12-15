""" Sign-in through an OpenID Connect provider: authorization code flow with PKCE.

The ID token must be signed with one of OIDC_JWT_ALGORITHMS by a key from the
provider's JWKS, and must report the second factor that OIDC_REQUIRED_AMR or
OIDC_REQUIRED_ACR ask for. The provider can only sign in existing mailboxes in
PASSWORDLESS_DOMAINS, by their verified email address.
"""

import base64
import hashlib
import hmac
import html
import secrets
import time
from urllib.parse import urlencode

import flask
import jwt
import requests
from flask import current_app as app
from flask_babel import lazy_gettext as _

from mailu import auth_flow, models, oauth2, signin, passwordless
from mailu.sso import sso
from mailu.sso.views.base import _clear_webmail_cookies

SESSION_KEY = 'oidc_request'
ID_TOKEN_KEY = 'oidc_id_token'
TIMEOUT = 10
_provider_cache = {}
_jwks_clients = {}


class SignInError(Exception):
    """ The provider's answer cannot sign anyone in; the message is for the log. """


def enabled():
    return bool(app.config['OIDC_DISCOVERY_URL'])


def _setting(name):
    return {item.strip() for item in app.config[name].split(',') if item.strip()}


def _algorithms():
    algorithms = _setting('OIDC_JWT_ALGORITHMS')
    if not algorithms or any(algorithm.startswith('HS') or algorithm.lower() == 'none' for algorithm in algorithms):
        raise SignInError('OIDC_JWT_ALGORITHMS must list asymmetric algorithms only')
    return sorted(algorithms)


def _provider():
    """ The provider's discovery document, refreshed hourly. """
    url = app.config['OIDC_DISCOVERY_URL']
    expires, document = _provider_cache.get(url, (0, None))
    if expires < time.time():
        response = requests.get(url, timeout=TIMEOUT)
        response.raise_for_status()
        document = response.json()
        _provider_cache[url] = (time.time() + 3600, document)
    return document


def _redirect_uri():
    return oauth2.issuer() + flask.url_for('sso.oidc_callback')


def _fail(reason):
    app.logger.warning(f'Single sign-on failed: {reason}')
    flask.flash(_('Single sign-on failed. Try again, or contact your administrator.'), 'error')
    return flask.redirect(flask.url_for('sso.login', noproxyauth=1))


@sso.route('/oidc/login', methods=['GET'])
def oidc_login():
    if not enabled():
        flask.abort(404)
    verifier = secrets.token_urlsafe(48)
    request = {'state': secrets.token_urlsafe(24), 'nonce': secrets.token_urlsafe(24), 'verifier': verifier}
    try:
        endpoint = _provider()['authorization_endpoint']
    except (requests.RequestException, ValueError, KeyError) as error:
        return _fail(f'cannot read the provider configuration: {error}')
    flask.session[SESSION_KEY] = request
    params = {
        'response_type': 'code',
        'client_id': app.config['OIDC_CLIENT_ID'],
        'redirect_uri': _redirect_uri(),
        'scope': app.config['OIDC_SCOPES'],
        'state': request['state'],
        'nonce': request['nonce'],
        'code_challenge': base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode(),
        'code_challenge_method': 'S256',
    }
    if login_hint := flask.request.args.get('login_hint'):
        params['login_hint'] = login_hint
    return flask.redirect(f'{endpoint}?{urlencode(params)}')


@sso.route('/oidc/callback', methods=['GET'])
def oidc_callback():
    """ The session cookie is SameSite=Strict, so the browser leaves it out of the
    provider's cross-site redirect. Continue from Mailu's own site to get it. """
    if not enabled():
        flask.abort(404)
    target = html.escape(flask.url_for('sso.oidc_finish') + '?' + flask.request.query_string.decode(), quote=True)
    response = flask.Response(
        f'<!doctype html><meta http-equiv="refresh" content="0;url={target}">'
        f'<a href="{target}">{html.escape(str(_("Continue")))}</a>', mimetype='text/html')
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Referrer-Policy'] = 'no-referrer'
    return response


@sso.route('/oidc/finish', methods=['GET'])
def oidc_finish():
    if not enabled():
        flask.abort(404)
    request = flask.session.pop(SESSION_KEY, None)
    args = flask.request.args
    if not request or not hmac.compare_digest(args.get('state', ''), request['state']):
        return _fail('the state does not match a sign-in started here')
    if 'error' in args:
        return _fail(f'the provider answered {args["error"]}: {args.get("error_description", "")}')
    try:
        id_token, claims = _claims(args.get('code', ''), request)
    except (SignInError, jwt.PyJWTError, requests.RequestException, ValueError, KeyError) as error:
        return _fail(str(error))

    email = str(claims.get('email', '')).lower()
    user = models.User.get(email) if '@' in email else None
    if not user or not user.enabled or not passwordless.required(user):
        return _fail(f'{email or claims["sub"]} is not an enabled mailbox in PASSWORDLESS_DOMAINS')
    destination = signin.resolve()
    signin.clear()
    passwordless.login(user, passwordless.OIDC)
    flask.session[ID_TOKEN_KEY] = id_token
    app.logger.info(f'Login attempt for: {user}/sso/oidc from: {flask.request.headers.get("X-Real-IP", flask.request.remote_addr)}: success: oidc')
    url = destination
    if actions := auth_flow.user_required_actions(user):
        auth_flow.require_actions(flask.session, actions, destination)
        url = flask.url_for(auth_flow.ACTION_ENDPOINTS[actions[0]])
    return signin.remember_preference(_clear_webmail_cookies(flask.redirect(url)), destination)


def _claims(code, request):
    """ Exchange the code, and return the checked ID token and its claims, with UserInfo. """
    provider = _provider()
    tokens = requests.post(provider['token_endpoint'], timeout=TIMEOUT, data={
        'grant_type': 'authorization_code', 'code': code, 'redirect_uri': _redirect_uri(),
        'code_verifier': request['verifier'],
    }, auth=(app.config['OIDC_CLIENT_ID'], app.config['OIDC_CLIENT_SECRET']))
    tokens.raise_for_status()
    tokens = tokens.json()
    id_token = tokens['id_token']
    jwks = _jwks_clients.setdefault(provider['jwks_uri'], jwt.PyJWKClient(provider['jwks_uri'], lifespan=3600))
    claims = jwt.decode(
        id_token, jwks.get_signing_key_from_jwt(id_token), algorithms=_algorithms(),
        audience=app.config['OIDC_CLIENT_ID'], issuer=provider['issuer'], leeway=60,
        options={'require': ['exp', 'iat', 'iss', 'aud', 'sub']},
    )
    if not hmac.compare_digest(str(claims.get('nonce', '')), request['nonce']):
        raise SignInError('the ID token nonce does not match')
    _check_strength(claims)
    if 'email' not in claims and provider.get('userinfo_endpoint'):
        userinfo = requests.get(provider['userinfo_endpoint'], timeout=TIMEOUT,
                                headers={'Authorization': f'Bearer {tokens["access_token"]}'})
        userinfo.raise_for_status()
        userinfo = userinfo.json()
        if userinfo.get('sub') != claims['sub']:
            raise SignInError('UserInfo is about another subject')
        claims = {**claims, **{key: userinfo[key] for key in ('email', 'email_verified') if key in userinfo}}
    if claims.get('email_verified') is not True:
        raise SignInError(f'the email address of {claims["sub"]} is not verified')
    return id_token, claims


def _check_strength(claims):
    """ The provider must report the second factor that OIDC_REQUIRED_AMR or OIDC_REQUIRED_ACR ask for. """
    amr = claims.get('amr') if isinstance(claims.get('amr'), list) else []
    if (required := _setting('OIDC_REQUIRED_AMR')) and not required & set(map(str, amr)):
        raise SignInError(f'the ID token amr {amr} has none of {sorted(required)}')
    if (required := _setting('OIDC_REQUIRED_ACR')) and claims.get('acr') not in required:
        raise SignInError(f'the ID token acr {claims.get("acr")!r} is not one of {sorted(required)}')


def logout_url(id_token):
    """ Where to send the browser to end the provider's session too, if it says. """
    try:
        endpoint = _provider().get('end_session_endpoint') if id_token and enabled() else None
    except (requests.RequestException, ValueError) as error:
        app.logger.warning(f'Cannot sign out at the provider: {error}')
        return None
    if endpoint:
        return f'{endpoint}?' + urlencode({
            'id_token_hint': id_token, 'client_id': app.config['OIDC_CLIENT_ID'],
            'post_logout_redirect_uri': oauth2.issuer() + flask.url_for('sso.login'),
        })
