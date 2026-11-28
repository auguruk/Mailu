import ssl

import flask
import pytest

from mailu import configuration, models


def _configured_app(monkeypatch, database_uri, engine_options=None):
    monkeypatch.setenv('DB_FLAVOR', '')
    monkeypatch.setenv('SQLALCHEMY_DATABASE_URI', database_uri)
    app = flask.Flask(__name__)
    if engine_options is not None:
        app.config['SQLALCHEMY_ENGINE_OPTIONS'] = engine_options
    configuration.ConfigManager().init_app(app)
    return app


@pytest.mark.parametrize(
    'database_uri',
    [
        'mysql+mysqldb://mailu:secret@database/mailu',
        'mariadb+mariadbconnector://mailu:secret@database/mailu',
    ],
)
def test_mysql_engine_uses_read_committed_and_preserves_options(
    env_setup,
    monkeypatch,
    database_uri,
):
    app = _configured_app(
        monkeypatch,
        database_uri,
        {
            'isolation_level': 'SERIALIZABLE',
            'pool_pre_ping': True,
        },
    )

    assert app.config['SQLALCHEMY_ENGINE_OPTIONS'] == {
        'isolation_level': 'READ COMMITTED',
        'pool_pre_ping': True,
    }


@pytest.mark.parametrize(
    'database_uri',
    [
        'sqlite:////data/main.db',
        'postgresql+pg8000://mailu:secret@database/mailu',
    ],
)
def test_other_database_engines_keep_existing_options(
    env_setup,
    monkeypatch,
    database_uri,
):
    app = _configured_app(
        monkeypatch,
        database_uri,
        {'pool_pre_ping': True},
    )

    assert app.config['SQLALCHEMY_ENGINE_OPTIONS'] == {
        'pool_pre_ping': True,
    }
    assert app.config['SQLALCHEMY_DATABASE_URI'] == database_uri


def test_generated_sqlite_database_uri_waits_for_concurrent_writer(
    env_setup,
    monkeypatch,
):
    monkeypatch.setenv('DB_FLAVOR', 'sqlite')
    monkeypatch.setenv('SQLITE_DATABASE_FILE', 'data/main.db')
    app = flask.Flask(__name__)

    configuration.ConfigManager().init_app(app)

    assert app.config['SQLALCHEMY_DATABASE_URI'] == (
        'sqlite:////data/main.db?timeout=30'
    )


def test_default_sqlite_database_uri_waits_for_concurrent_writer(
    env_setup,
    monkeypatch,
):
    monkeypatch.setenv('DB_FLAVOR', '')
    monkeypatch.delenv('SQLALCHEMY_DATABASE_URI')
    app = flask.Flask(__name__)

    configuration.ConfigManager().init_app(app)

    assert app.config['SQLALCHEMY_DATABASE_URI'] == (
        'sqlite:////data/main.db?timeout=30'
    )


def test_generated_mysql_database_uri_uses_read_committed(
    env_setup,
    monkeypatch,
):
    monkeypatch.setenv('DB_FLAVOR', 'mysql')
    monkeypatch.setenv('DB_PW', 'secret')
    app = flask.Flask(__name__)

    configuration.ConfigManager().init_app(app)

    assert app.config['SQLALCHEMY_DATABASE_URI'].startswith(
        'mysql+pymysql://',
    )
    assert app.config['SQLALCHEMY_ENGINE_OPTIONS'] == {
        'isolation_level': 'READ COMMITTED',
    }


class _BinlogCursor:
    def __init__(self, settings):
        self.settings = settings
        self.statement = None
        self.closed = False

    def execute(self, statement):
        self.statement = statement

    def fetchone(self):
        return self.settings

    def close(self):
        self.closed = True


class _BinlogConnection:
    def __init__(self, settings):
        self.cursor_instance = _BinlogCursor(settings)

    def cursor(self):
        return self.cursor_instance


@pytest.mark.parametrize(
    ('settings', 'blocked'),
    [
        ((0, 1, 'STATEMENT'), False),
        ((1, 0, 'STATEMENT'), False),
        ((1, 1, 'ROW'), False),
        ((1, 1, 'MIXED'), False),
        ((1, 1, 'STATEMENT'), True),
    ],
)
def test_mysql_binlog_preflight_rejects_only_active_statement_logging(
    settings,
    blocked,
):
    connection = _BinlogConnection(settings)

    if blocked:
        with pytest.raises(RuntimeError, match='binlog_format=STATEMENT'):
            models._reject_mysql_statement_binlog(connection, None)
    else:
        models._reject_mysql_statement_binlog(connection, None)

    assert connection.cursor_instance.statement == (
        'SELECT @@GLOBAL.log_bin, @@SESSION.sql_log_bin, '
        '@@SESSION.binlog_format'
    )
    assert connection.cursor_instance.closed is True


def _config(monkeypatch, **env):
    for name in ('DB_FLAVOR', 'SQLALCHEMY_DATABASE_URI', 'SQLALCHEMY_ENGINE_OPTIONS'):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    config = configuration.ConfigManager()
    config.init_app(flask.Flask(__name__))
    return config.config


@pytest.mark.parametrize('uri', [
    'postgresql://mailu:pw@db/mailu', 'postgres://mailu:pw@db/mailu',
    'postgresql+psycopg://mailu:pw@db/mailu', 'postgresql+psycopg2://mailu:pw@db/mailu',
    'postgresql+pg8000://mailu:pw@db/mailu',
])
def test_postgresql_urls_use_pg8000(monkeypatch, uri):
    config = _config(monkeypatch, SQLALCHEMY_DATABASE_URI=uri)
    assert config['SQLALCHEMY_DATABASE_URI'] == 'postgresql+pg8000://mailu:pw@db/mailu'
    assert 'connect_args' not in (config.get('SQLALCHEMY_ENGINE_OPTIONS') or {})


def test_postgresql_flavor_uses_pg8000(monkeypatch):
    config = _config(monkeypatch, DB_FLAVOR='postgresql', DB_USER='mailu', DB_PW='pw',
                     DB_HOST='db', DB_NAME='mailu')
    assert config['SQLALCHEMY_DATABASE_URI'].startswith('postgresql+pg8000://mailu:pw@db/mailu')


def _pg8000_ssl_context(monkeypatch, appendix):
    config = _config(monkeypatch, DB_FLAVOR='postgresql', DB_USER='mailu', DB_PW='pw',
                     DB_HOST='db', DB_NAME='mailu', DB_APPENDIX=appendix)
    assert config['SQLALCHEMY_DATABASE_URI'] == 'postgresql+pg8000://mailu:pw@db/mailu'
    return (config.get('SQLALCHEMY_ENGINE_OPTIONS') or {}).get('connect_args', {}).get('ssl_context')


def test_pg8000_sslmode_disable_and_prefer_need_no_context(monkeypatch):
    assert _pg8000_ssl_context(monkeypatch, '?sslmode=disable') is None
    assert _pg8000_ssl_context(monkeypatch, '?sslmode=prefer') is None


def test_pg8000_sslmode_require_encrypts_without_verifying(monkeypatch):
    context = _pg8000_ssl_context(monkeypatch, '?sslmode=require')
    assert context.verify_mode == ssl.CERT_NONE and not context.check_hostname


def test_pg8000_sslmode_verify_full_checks_certificate_and_host(monkeypatch):
    context = _pg8000_ssl_context(monkeypatch, '?sslmode=verify-full')
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


def test_pg8000_sslmode_verify_ca_checks_certificate_only(monkeypatch):
    context = _pg8000_ssl_context(monkeypatch, '?sslmode=verify-ca')
    assert context.verify_mode == ssl.CERT_REQUIRED and not context.check_hostname


def test_pg8000_keeps_other_url_options(monkeypatch):
    config = _config(monkeypatch, SQLALCHEMY_DATABASE_URI='postgresql://mailu:pw@db/mailu?sslmode=require&application_name=mailu')
    assert config['SQLALCHEMY_DATABASE_URI'] == 'postgresql+pg8000://mailu:pw@db/mailu?application_name=mailu'


def test_mysql_flavor_uses_pymysql(monkeypatch):
    config = _config(monkeypatch, DB_FLAVOR='mysql', DB_USER='mailu', DB_PW='pw', DB_HOST='db', DB_NAME='mailu')
    assert config['SQLALCHEMY_DATABASE_URI'].startswith('mysql+pymysql://mailu:pw@db/mailu')


@pytest.mark.parametrize('uri, expected', [
    ('mysql://mailu:pw@db/mailu', 'mysql+pymysql://mailu:pw@db/mailu'),
    ('mysql+mysqldb://mailu:pw@db/mailu', 'mysql+pymysql://mailu:pw@db/mailu'),
    ('mysql+mysqlconnector://mailu:pw@db/mailu?charset=utf8mb4', 'mysql+pymysql://mailu:pw@db/mailu?charset=utf8mb4'),
    ('mariadb+mariadbconnector://mailu:pw@db/mailu', 'mariadb+pymysql://mailu:pw@db/mailu'),
    ('mysql+pymysql://mailu:pw@db/mailu', 'mysql+pymysql://mailu:pw@db/mailu'),
    ('sqlite:///:memory:', 'sqlite:///:memory:'),
])
def test_other_mysql_drivers_are_switched_to_pymysql(monkeypatch, uri, expected):
    assert _config(monkeypatch, SQLALCHEMY_DATABASE_URI=uri)['SQLALCHEMY_DATABASE_URI'] == expected


@pytest.mark.parametrize('uri, driver', [
    ('mysql+pymysql://mailu:pw@db/mailu', 'pymysql'),
    ('postgresql+pg8000://mailu:pw@db/mailu', 'pg8000'),
])
def test_pure_python_drivers_are_installed(uri, driver):
    import sqlalchemy
    assert sqlalchemy.create_engine(uri).dialect.driver == driver
