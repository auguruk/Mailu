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
        'postgresql+psycopg://mailu:secret@database/mailu',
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
        'mariadb+mariadbconnector://',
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


@pytest.mark.parametrize('uri', [
    'postgresql://mailu:pw@db/mailu', 'postgres://mailu:pw@db/mailu',
])
def test_postgresql_urls_use_psycopg(monkeypatch, uri):
    monkeypatch.setenv('SQLALCHEMY_DATABASE_URI', uri)
    config = configuration.ConfigManager()
    config.init_app(flask.Flask(__name__))
    assert config.config['SQLALCHEMY_DATABASE_URI'] == 'postgresql+psycopg://mailu:pw@db/mailu'


def test_postgresql_flavor_uses_psycopg(monkeypatch):
    for key, value in {'DB_FLAVOR': 'postgresql', 'DB_USER': 'mailu', 'DB_PW': 'pw',
                       'DB_HOST': 'db', 'DB_NAME': 'mailu'}.items():
        monkeypatch.setenv(key, value)
    config = configuration.ConfigManager()
    config.init_app(flask.Flask(__name__))
    assert config.config['SQLALCHEMY_DATABASE_URI'].startswith('postgresql+psycopg://mailu:pw@db/mailu')


def test_mysql_connector_urls_use_the_installed_mariadb_driver(monkeypatch):
    monkeypatch.setenv('SQLALCHEMY_DATABASE_URI', 'mysql+mysqlconnector://mailu:pw@db/mailu')
    config = configuration.ConfigManager()
    config.init_app(flask.Flask(__name__))
    assert config.config['SQLALCHEMY_DATABASE_URI'] == 'mariadb+mariadbconnector://mailu:pw@db/mailu'
