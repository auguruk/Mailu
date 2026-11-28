"""The SCIM API only sees and changes mailboxes and aliases in its scope."""

import pytest

from mailu import models

from scim_test import (
    GROUP_SCHEMA, GROUP_EXTENSION, PATCH_SCHEMA, USER_SCHEMA,
    auth_headers, create_group, group_payload, scim_id,
)


def _user(email):
    localpart, domain_name = email.split('@')
    domain = models.db.session.get(models.Domain, domain_name)
    if domain is None:
        domain = models.Domain(name=domain_name)
        models.db.session.add(domain)
    user = models.User(localpart=localpart, domain=domain)
    user.set_password('secret')
    models.db.session.add(user)
    models.db.session.commit()
    return user


@pytest.fixture
def scoped(app):
    """managed.example is in scope; admin.example and the break-glass admin are not."""
    app.config['SCIM_DOMAINS'] = {'managed.example'}
    app.config['OIDC_BREAK_GLASS'] = {'rescue@managed.example'}
    users = {
        'member': _user('alice@managed.example'),
        'outside': _user('mike@admin.example'),
        'breakglass': _user('rescue@managed.example'),
    }
    return {name: (user.email, scim_id(user)) for name, user in users.items()}


def _list(client, app, collection, query=None):
    rv = client.get(f'/api/scim/v2/{collection}', query_string=query or {}, headers=auth_headers(app))
    assert rv.status_code == 200
    return rv.get_json()


def test_lists_and_filters_only_show_in_scope_users(app, client, scoped):
    listed = {r['userName'] for r in _list(client, app, 'Users')['Resources']}
    assert listed == {'alice@managed.example'}
    for email in ('mike@admin.example', 'rescue@managed.example'):
        found = _list(client, app, 'Users', {'filter': f'userName eq "{email}"'})
        assert found['totalResults'] == 0


@pytest.mark.parametrize('who', ['outside', 'breakglass'])
def test_out_of_scope_users_cannot_be_read_changed_or_deleted(app, client, scoped, who):
    email, user_id = scoped[who]
    url = f'/api/scim/v2/Users/{user_id}'
    assert client.get(url, headers=auth_headers(app)).status_code == 404
    assert client.put(url, json={'schemas': [USER_SCHEMA], 'userName': email, 'active': False},
                      headers=auth_headers(app)).status_code == 404
    assert client.patch(url, json={'schemas': [PATCH_SCHEMA], 'Operations': [
        {'op': 'replace', 'path': 'active', 'value': False}]}, headers=auth_headers(app)).status_code == 404
    assert client.delete(url, headers=auth_headers(app)).status_code == 404
    models.db.session.expire_all()
    user = models.User.get(email)
    assert user.enabled
    assert models.ScimResource.get_exact(user_id) is not None


def test_users_cannot_be_created_outside_the_scope(app, client, scoped):
    for email in ('new@admin.example', 'rescue@managed.example'):
        rv = client.post('/api/scim/v2/Users', json={'schemas': [USER_SCHEMA], 'userName': email},
                         headers=auth_headers(app))
        assert rv.status_code == 403, email
    rv = client.post('/api/scim/v2/Users', json={'schemas': [USER_SCHEMA], 'userName': 'bob@managed.example'},
                     headers=auth_headers(app))
    assert rv.status_code == 201


def test_groups_follow_the_scope(app, client, scoped):
    _, alice_id = scoped['member']
    # A group in an out-of-scope domain cannot be created.
    rv = client.post('/api/scim/v2/Groups', json=group_payload('team@admin.example'), headers=auth_headers(app))
    assert rv.status_code == 403
    # Out-of-scope members are refused like missing ones.
    for who in ('outside', 'breakglass'):
        rv = client.post('/api/scim/v2/Groups', json=group_payload(
            'team@managed.example', members=[alice_id, scoped[who][1]]), headers=auth_headers(app))
        assert rv.status_code == 400
        assert 'is not an active resource' in rv.get_json()['detail']
    rv = client.post('/api/scim/v2/Groups', json=group_payload('team@managed.example', members=[alice_id]),
                     headers=auth_headers(app))
    assert rv.status_code == 201


def test_existing_groups_outside_the_scope_are_hidden(app, client, scoped):
    with app.app_context():
        models.db.session.add(models.Domain(name='other.example'))
        models.db.session.commit()
    app.config['SCIM_DOMAINS'] = {'*'}
    group = create_group(localpart='outside-team')   # in example.com
    group_id = scim_id(group)
    app.config['SCIM_DOMAINS'] = {'managed.example'}
    assert _list(client, app, 'Groups')['totalResults'] == 0
    assert client.get(f'/api/scim/v2/Groups/{group_id}', headers=auth_headers(app)).status_code == 404
    assert client.delete(f'/api/scim/v2/Groups/{group_id}', headers=auth_headers(app)).status_code == 404
    assert models.db.session.get(models.Alias, 'outside-team@example.com') is not None


def test_bulk_requests_respect_the_scope(app, client, scoped):
    _, outside_id = scoped['outside']
    rv = client.post('/api/scim/v2/Bulk', json={
        'schemas': ['urn:ietf:params:scim:api:messages:2.0:BulkRequest'],
        'Operations': [{'method': 'DELETE', 'path': f'/Users/{outside_id}'}],
    }, headers=auth_headers(app))
    assert rv.status_code == 200
    assert rv.get_json()['Operations'][0]['status'] == '404'
    assert models.User.get('mike@admin.example').enabled


@pytest.mark.parametrize('settings,expected', [
    ({}, set()),                                                   # nothing configured: no access
    ({'OIDC_ENABLED': True, 'OIDC_REQUIRED_DOMAINS': {'sso.example'}}, {'sso.example'}),
    ({'OIDC_ENABLED': False, 'OIDC_REQUIRED_DOMAINS': {'sso.example'}}, set()),
    ({'SCIM_DOMAINS': {'scim.example'}, 'OIDC_ENABLED': True,
      'OIDC_REQUIRED_DOMAINS': {'sso.example'}}, {'scim.example'}),
])
def test_scope_defaults(app, settings, expected):
    from mailu import scim_scope
    app.config['SCIM_DOMAINS'] = set()
    app.config.pop('OIDC_ENABLED', None)
    app.config.pop('OIDC_REQUIRED_DOMAINS', None)
    app.config.update(settings)
    with app.test_request_context():
        assert scim_scope.domains() == expected


def test_without_a_scope_scim_sees_nothing(app, client):
    _user('alice@managed.example')
    app.config['SCIM_DOMAINS'] = set()
    assert _list(client, app, 'Users')['totalResults'] == 0
    rv = client.post('/api/scim/v2/Users', json={'schemas': [USER_SCHEMA], 'userName': 'x@managed.example'},
                     headers=auth_headers(app))
    assert rv.status_code == 403
