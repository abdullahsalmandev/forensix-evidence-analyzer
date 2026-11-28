"""Provision the first Administrator with a concealed interactive password."""

import argparse
import sys
from getpass import getpass

from pydantic import ValidationError
from sqlalchemy import exists, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.session import build_engine
from app.models import User
from app.models.common import UserRole
from app.schemas.auth import UserCreate
from app.security.passwords import hash_password, password_allowed
from app.services.authentication import audit
from app.services.users import add_user, lock_administration


def initialize(db: Session, payload: UserCreate) -> bool:
    password = payload.password.get_secret_value()
    if not password_allowed(password) or payload.role != UserRole.ADMINISTRATOR:
        return False
    digest = hash_password(password)
    with db.begin():
        lock_administration(db)
        if db.scalar(select(exists().where(User.id.is_not(None)))):
            return False
        user = add_user(db, payload, digest, temporary=False)
        audit(db, "INITIAL_ADMIN_CREATED", target_type="USER", target=user.id)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--username", required=True)
    parser.add_argument("--email", required=True)
    parser.add_argument("--display-name", required=True)
    args = parser.parse_args()
    if not sys.stdin.isatty():
        parser.exit(1, "First administrator setup requires an interactive terminal.\n")
    password = getpass("Administrator password: ")
    if password != getpass("Confirm password: "):
        parser.exit(1, "The passwords do not match.\n")
    if not password_allowed(password):
        parser.exit(1, "Choose a unique password between 15 and 256 characters.\n")
    try:
        payload = UserCreate(**vars(args), role=UserRole.ADMINISTRATOR, password=password)
        engine = build_engine(Settings())
        try:
            with Session(engine) as db:
                created = initialize(db, payload)
        finally:
            engine.dispose()
    except (ValidationError, SQLAlchemyError):
        parser.exit(1, "Administrator setup failed. Check account fields and database readiness.\n")
    if not created:
        parser.exit(1, "First administrator setup is unavailable because user records exist.\n")
    print("First administrator created.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
