"""Operator-only PostgreSQL role and schema provisioning."""

from psycopg import Connection, Error, connect, sql
from pydantic import SecretStr, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.config import ROOT_ENV_FILE
from app.db.names import API_ROLE, APP_SCHEMA, MIGRATOR_ROLE, SEARCH_PATH, WORKER_ROLE


class ProvisionSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ROOT_ENV_FILE, extra="ignore", hide_input_in_errors=True
    )

    postgres_host: str = "127.0.0.1"
    postgres_port: int = 5432
    postgres_db: str = "forensix"
    postgres_user: str = "forensix"
    postgres_password: SecretStr
    forensix_api_password: SecretStr
    forensix_worker_password: SecretStr
    forensix_migrator_password: SecretStr

    def open(self, user: str, password: str) -> Connection:
        return connect(
            host=self.postgres_host,
            port=self.postgres_port,
            dbname=self.postgres_db,
            user=user,
            password=password,
            connect_timeout=5,
            require_auth="scram-sha-256",
        )


class ProvisionError(RuntimeError):
    pass


def ensure_role(connection: Connection, settings: ProvisionSettings, role: str, password: str):
    attributes = connection.execute(
        """SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication,
                  rolbypassrls, rolinherit,
                  EXISTS (SELECT 1 FROM pg_auth_members
                          WHERE member = pg_roles.oid OR roleid = pg_roles.oid),
                  EXISTS (SELECT 1 FROM pg_database WHERE datdba = pg_roles.oid)
           FROM pg_roles WHERE rolname = %s""",
        (role,),
    ).fetchone()
    if attributes is not None:
        if attributes != (True, False, False, False, False, False, False, False, False):
            raise ProvisionError(
                f"Existing role {role} has unexpected capabilities or memberships."
            )
        try:
            with settings.open(role, password) as existing:
                existing.execute("SELECT 1")
        except Error:
            raise ProvisionError(
                f"Could not authenticate existing role {role}. "
                "Check its saved credential and access."
            ) from None
        return

    verifier = connection.pgconn.encrypt_password(
        password.encode(), role.encode(), algorithm=b"scram-sha-256"
    ).decode()
    connection.execute(
        sql.SQL(
            "CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOREPLICATION NOBYPASSRLS PASSWORD {}"
        ).format(sql.Identifier(role), sql.Literal(verifier))
    )


def provision(settings: ProvisionSettings) -> None:
    credentials = {
        settings.postgres_user: settings.postgres_password.get_secret_value(),
        MIGRATOR_ROLE: settings.forensix_migrator_password.get_secret_value(),
        API_ROLE: settings.forensix_api_password.get_secret_value(),
        WORKER_ROLE: settings.forensix_worker_password.get_secret_value(),
    }
    passwords = credentials.values()
    if len(credentials) != 4 or len(set(passwords)) != 4 or any(not p.strip() for p in passwords):
        raise ProvisionError(
            "Provisioning requires four distinct identities and nonempty passwords."
        )

    with settings.open(settings.postgres_user, credentials[settings.postgres_user]) as connection:
        connection.execute("SET LOCAL search_path TO pg_catalog")
        connection.execute("SET LOCAL log_statement TO 'none'")
        connection.execute("SET LOCAL log_min_error_statement TO 'panic'")
        connection.execute("SELECT pg_advisory_xact_lock(189472031, 3)")

        schema = sql.Identifier(APP_SCHEMA)
        database = sql.Identifier(settings.postgres_db)
        migrator = sql.Identifier(MIGRATOR_ROLE)
        api = sql.Identifier(API_ROLE)
        worker = sql.Identifier(WORKER_ROLE)

        for role in (MIGRATOR_ROLE, API_ROLE, WORKER_ROLE):
            ensure_role(connection, settings, role, credentials[role])

        owner = connection.execute(
            "SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = %s",
            (APP_SCHEMA,),
        ).fetchone()
        if owner is None:
            connection.execute(
                sql.SQL("CREATE SCHEMA {} AUTHORIZATION {}").format(schema, migrator)
            )
        elif owner != (MIGRATOR_ROLE,):
            raise ProvisionError("Application schema already exists with an unexpected owner.")

        connection.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(database))
        connection.execute(sql.SQL("REVOKE ALL ON SCHEMA public FROM PUBLIC"))
        connection.execute(sql.SQL("REVOKE ALL ON SCHEMA {} FROM PUBLIC").format(schema))
        connection.execute(
            sql.SQL("REVOKE CREATE ON SCHEMA {} FROM {}, {}").format(schema, api, worker)
        )
        connection.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(schema, api))
        for role in (migrator, api, worker):
            connection.execute(
                sql.SQL("REVOKE CREATE, TEMPORARY ON DATABASE {} FROM {}").format(database, role)
            )
            connection.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(database, role))
            connection.execute(
                sql.SQL("ALTER ROLE {} IN DATABASE {} SET search_path TO {}").format(
                    role, database, sql.SQL(SEARCH_PATH)
                )
            )
            connection.execute(
                sql.SQL("ALTER ROLE {} IN DATABASE {} SET timezone TO 'UTC'").format(role, database)
            )
        connection.execute(
            sql.SQL(
                "ALTER DEFAULT PRIVILEGES FOR ROLE {} REVOKE EXECUTE ON ROUTINES FROM PUBLIC"
            ).format(migrator)
        )
        connection.execute(
            sql.SQL(
                "ALTER DEFAULT PRIVILEGES FOR ROLE {} REVOKE USAGE ON TYPES FROM PUBLIC"
            ).format(migrator)
        )


def main() -> int:
    try:
        provision(ProvisionSettings())
    except ProvisionError as error:
        print(error)
        return 1
    except ValidationError:
        print("Database provisioning configuration is missing or invalid.")
        return 1
    except Error as error:
        code = error.sqlstate or "connection"
        print(
            f"Database provisioning failed ({type(error).__name__}, {code}). "
            "Check bootstrap access."
        )
        return 1
    print("Database identities and application schema are provisioned.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
