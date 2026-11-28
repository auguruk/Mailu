"""Requests shaped like authentik's SCIM provider, using the property
mappings documented in docs/integrations/oidc-authentik.rst."""

from mailu import models


USER_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:User'
GROUP_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:Group'
GROUP_EXTENSION = 'https://mailu.io/schemas/scim/2.0/Group'
PATCH_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:PatchOp'


def headers(app):
    return {
        'Authorization': f'Bearer {app.config["API_TOKEN"]}',
        'Content-Type': 'application/scim+json',
    }


def authentik_user(email, *, active=True):
    # authentik's default user mapping, with userName replaced by the email
    # address, plus the schemas and externalId that authentik adds itself.
    return {
        'schemas': [USER_SCHEMA],
        'externalId': 'b7d1c0e0a6f94b6a8d1e5c2f3a4b5c6d',
        'userName': email,
        'name': {'formatted': 'Alice Example', 'givenName': 'Alice', 'familyName': 'Example'},
        'displayName': 'Alice Example',
        'locale': 'en',
        'active': active,
        'emails': [{'value': email, 'type': 'other', 'primary': True}],
    }


def authentik_group(alias_address):
    return {
        'schemas': [GROUP_SCHEMA, GROUP_EXTENSION],
        'externalId': '6f1e2d3c-4b5a-4c6d-8e7f-0a1b2c3d4e5f',
        'displayName': 'Sales team',
        GROUP_EXTENSION: {'aliasAddress': alias_address},
    }


def test_authentik_user_lifecycle(app, client):
    models.db.session.add(models.Domain(name='example.com'))
    models.db.session.commit()

    rv = client.post('/api/scim/v2/Users', json=authentik_user('alice@example.com'), headers=headers(app))
    assert rv.status_code == 201, rv.get_json()
    user_id = rv.get_json()['id']
    user = models.User.get('alice@example.com')
    assert user.enabled
    assert user.displayed_name == 'Alice Example'

    # authentik sends PUT for every user update, including deactivation.
    rv = client.put(f'/api/scim/v2/Users/{user_id}', json=authentik_user('alice@example.com', active=False), headers=headers(app))
    assert rv.status_code == 200, rv.get_json()
    models.db.session.expire_all()
    assert not models.User.get('alice@example.com').enabled

    # authentik links existing users after a 409 by filtering on userName.
    rv = client.get('/api/scim/v2/Users', query_string={'filter': 'userName eq "alice@example.com"'}, headers=headers(app))
    assert rv.status_code == 200
    assert [r['id'] for r in rv.get_json()['Resources']] == [user_id]


def test_authentik_group_with_patched_members(app, client):
    models.db.session.add(models.Domain(name='example.com'))
    models.db.session.commit()
    user_id = client.post('/api/scim/v2/Users', json=authentik_user('alice@example.com'), headers=headers(app)).get_json()['id']

    rv = client.post('/api/scim/v2/Groups', json=authentik_group('sales@example.com'), headers=headers(app))
    assert rv.status_code == 201, rv.get_json()
    group_id = rv.get_json()['id']

    # authentik uses PATCH for membership when the provider supports it.
    rv = client.patch(f'/api/scim/v2/Groups/{group_id}', json={
        'schemas': [PATCH_SCHEMA],
        'Operations': [{'op': 'add', 'path': 'members', 'value': [{'value': user_id}]}],
    }, headers=headers(app))
    assert rv.status_code == 200, rv.get_json()
    models.db.session.expire_all()
    assert models.db.session.get(models.Alias, 'sales@example.com').destination == ['alice@example.com']


def test_authentik_default_group_mapping_is_rejected(app, client):
    # Without the Mailu extension there is no routing address for the alias.
    rv = client.post('/api/scim/v2/Groups', json={
        'schemas': [GROUP_SCHEMA], 'displayName': 'Sales team', 'externalId': 'x',
    }, headers=headers(app))
    assert rv.status_code == 400
