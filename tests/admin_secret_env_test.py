"""Every sensitive setting the admin app reads must reach its Gunicorn process.

core/admin/start.py removes sensitive variables from the environment and
passes back only those listed in admin_secrets. A setting missing from that
list is silently empty in the running app, as OIDC_CLIENT_SECRET was.
"""

import ast
import os
import sys

ROOT = os.path.join(os.path.dirname(__file__), '..')
sys.path.insert(0, os.path.join(ROOT, 'core', 'base', 'libs', 'socrate'))

from socrate import supervisor  # noqa: E402
from mailu.configuration import DEFAULT_CONFIG  # noqa: E402


def admin_secret_names():
    tree = ast.parse(open(os.path.join(ROOT, 'core', 'admin', 'start.py'), encoding='utf-8').read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id == 'admin_secrets' for target in node.targets):
            names = node.value.generators[0].iter
            return {element.value for element in names.elts}
    raise AssertionError('admin_secrets not found in start.py')


def test_every_sensitive_setting_reaches_the_admin_process():
    passed = admin_secret_names()
    missing = sorted(
        name for name in DEFAULT_CONFIG
        if supervisor._is_sensitive(name) and name not in passed  # pylint: disable=protected-access
    )
    assert missing == []
