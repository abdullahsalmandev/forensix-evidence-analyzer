"""Local HTML/PDF renderer. Run as a bounded child of the worker."""

import json
import resource
import sys
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape


def format_value(value: object) -> str:
    if value is None:
        return "Unavailable"
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def html_document(snapshot: dict) -> str:
    environment = Environment(
        loader=FileSystemLoader(Path(__file__).parent / "templates"),
        autoescape=select_autoescape(("html",)),
        undefined=StrictUndefined,
    )
    environment.filters["format_value"] = format_value
    return environment.get_template("examination-v1.html").render(**snapshot)


def pdf_document(html: str) -> bytes:
    from weasyprint import HTML
    from weasyprint.urls import URLFetcher, URLFetchingError

    class NoResources(URLFetcher):
        def fetch(self, url, headers=None):
            raise URLFetchingError("Report resource retrieval is disabled")

    document = HTML(string=html, url_fetcher=NoResources()).render()
    if not 1 <= len(document.pages) <= 180:
        raise ValueError("Report page limit")
    return document.write_pdf()


def main() -> None:
    resource.setrlimit(resource.RLIMIT_AS, (400 * 1024**2, 400 * 1024**2))
    resource.setrlimit(resource.RLIMIT_CPU, (80, 80))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024**2, 16 * 1024**2))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    folder = Path(sys.argv[1])
    snapshot = json.loads((folder / "input.json").read_bytes())
    html = html_document(snapshot)
    (folder / "report.html").write_text(html, encoding="utf-8")
    (folder / "report.pdf").write_bytes(pdf_document(html))


if __name__ == "__main__":
    main()
