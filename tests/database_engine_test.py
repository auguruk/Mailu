import sqlalchemy

from mailu import models


def test_configure_database_engine_registers_mariadb_binlog_check():
    # Building an engine does not connect, so no server is needed.
    engine = sqlalchemy.create_engine('mariadb+mariadbconnector://user:pw@localhost/mail')
    models.configure_database_engine(engine)
    models.configure_database_engine(engine)  # idempotent
    assert sqlalchemy.event.contains(engine, 'connect', models._reject_mysql_statement_binlog)
