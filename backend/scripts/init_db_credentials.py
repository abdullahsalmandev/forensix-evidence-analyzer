"""Fill missing local database credentials without displaying or replacing existing values."""

import argparse
import os
import re
import secrets
from pathlib import Path
from tempfile import NamedTemporaryFile

ROOT = Path(__file__).resolve().parents[2]
PASSWORD_KEYS = (
    "POSTGRES_PASSWORD",
    "FORENSIX_AUTH_SIGNING_SECRET",
    "FORENSIX_MIGRATOR_PASSWORD",
    "FORENSIX_API_PASSWORD",
    "FORENSIX_WORKER_PASSWORD",
)


def initialize(path: Path, *, existing: bool) -> None:
    if path.is_symlink():
        raise ValueError("The environment file must be a regular local file.")
    if existing and not path.is_file():
        raise ValueError("Restore the original .env file before upgrading an existing volume.")
    source = path if path.exists() else ROOT / ".env.example"
    contents = source.read_text()
    for key in PASSWORD_KEYS:
        pattern = re.compile(rf"^(?:export[ \t]+)?{key}[ \t]*=([^\n]*)$", re.MULTILINE)
        matches = list(pattern.finditer(contents))
        if len(matches) > 1:
            raise ValueError(f"Resolve duplicate {key} entries before continuing.")
        value = matches[0].group(1).strip() if matches else ""
        if value and not re.fullmatch(r"""(?:''|""|)[ \t]*(?:#.*)?""", value):
            continue
        if existing and key == "POSTGRES_PASSWORD":
            raise ValueError("Set the original POSTGRES_PASSWORD before upgrading.")
        assignment = f"{key}={secrets.token_hex(32)}"
        if matches:
            contents = pattern.sub(assignment, contents)
        else:
            contents = f"{contents.rstrip()}\n{assignment}\n"
    if path.exists() and contents == path.read_text():
        path.chmod(0o600)
        return
    with NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write(contents)
            output.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--existing", action="store_true", help="Require the original bootstrap password"
    )
    parser.add_argument("--env-file", type=Path, default=ROOT / ".env")
    args = parser.parse_args()
    try:
        initialize(args.env_file, existing=args.existing)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Credential setup failed. {error}\n")
    print("Local database credentials are set in the environment file.")
