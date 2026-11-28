"""Import optional dependencies in isolated subprocesses and report failures."""

import json
import subprocess
import sys

LIBRARIES = {
    "pytsk3": ("pytsk3", "pytsk3"),
    "libewf / pyewf": ("libewf-python", "pyewf"),
    "python-magic": ("python-magic", "magic"),
    "yara-python": ("yara-python", "yara"),
    "python-registry": ("python-registry", "Registry.Registry"),
    "exifread": ("ExifRead", "exifread"),
    "cryptography": ("cryptography", "cryptography"),
    "Jinja2": ("Jinja2", "jinja2"),
    "WeasyPrint": ("WeasyPrint", "weasyprint"),
}

PROBE = """
import importlib
import json
import sys
from importlib.metadata import PackageNotFoundError, version

distribution, module_name = sys.argv[1:3]
try:
    installed_version = version(distribution)
except PackageNotFoundError:
    installed_version = None

try:
    module = importlib.import_module(module_name)
except Exception as exc:
    print(json.dumps({
        'version': installed_version, 'status': 'FAIL',
        'detail': f'{type(exc).__name__}: {exc}',
    }))
    raise SystemExit(1)

if installed_version is None:
    installed_version = getattr(module, '__version__', None)
    if installed_version is None and callable(getattr(module, 'get_version', None)):
        installed_version = module.get_version()
print(json.dumps({'version': installed_version, 'status': 'OK'}, default=str))
"""


def main() -> int:
    failures = 0
    for name, (distribution, module) in LIBRARIES.items():
        try:
            result = subprocess.run(
                [sys.executable, "-c", PROBE, distribution, module],
                capture_output=True,
                text=True,
                timeout=30,
            )
            try:
                details = json.loads(result.stdout.splitlines()[-1])
            except (IndexError, json.JSONDecodeError):
                details = {
                    "status": "FAIL",
                    "detail": result.stderr.strip() or f"Process exit code {result.returncode}",
                }
            failures += result.returncode != 0 or details["status"] != "OK"
        except subprocess.TimeoutExpired:
            failures += 1
            details = {"status": "FAIL", "detail": "Import exceeded 30 seconds"}
        print(f"{name} {json.dumps(details)}")
    return int(failures > 0)


if __name__ == "__main__":
    raise SystemExit(main())
