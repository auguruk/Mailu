"""SCIM_TOKEN opens only the SCIM API, and replaces API_TOKEN there."""

import pytest

SCIM_TOKEN = 'scim-only-token-value'


def bearer(token):
    return {'Authorization': f'Bearer {token}'}


@pytest.fixture
def scim_token(app):
    app.config['SCIM_TOKEN'] = SCIM_TOKEN
    yield SCIM_TOKEN
    app.config['SCIM_TOKEN'] = ''


def test_scim_accepts_only_its_own_token(app, client, scim_token):
    assert client.get('/api/scim/v2/Users', headers=bearer(scim_token)).status_code == 200
    assert client.get('/api/scim/v2/Users', headers=bearer(app.config['API_TOKEN'])).status_code == 403


def test_the_scim_token_does_not_open_the_rest_api(app, client, scim_token):
    assert client.get('/api/v1/domain', headers=bearer(scim_token)).status_code == 403
    assert client.get('/api/v1/domain', headers=bearer(app.config['API_TOKEN'])).status_code == 200


def test_without_a_scim_token_scim_falls_back_to_the_api_token(app, client):
    app.config['SCIM_TOKEN'] = ''
    assert client.get('/api/scim/v2/Users', headers=bearer(app.config['API_TOKEN'])).status_code == 200
    assert client.get('/api/scim/v2/Users', headers=bearer('wrong-token')).status_code == 403


def test_the_admin_process_receives_the_scim_token():
    import ast
    import pathlib
    source = pathlib.Path(__file__).parents[1].joinpath('core/admin/start.py').read_text()
    assert '"SCIM_TOKEN", "SCIM_TOKEN_FILE"' in source
    ast.parse(source)
