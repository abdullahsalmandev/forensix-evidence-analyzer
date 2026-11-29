from collections.abc import Iterator
from ipaddress import AddressValueError, IPv4Address

from app.forensic.investigation.records import Observation

PATTERNS = {
    "EMAIL": r"(?<![\w.+-])[\w.+-]{1,64}@[A-Z0-9.-]{1,190}\.[A-Z]{2,24}(?![\w.-])",
    "URL": r"https?://[^\s<>\x00-\x1f]{1,1024}",
    "IPV4": r"(?<![\d.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\d.])",
    "PHONE": r"(?<!\w)\+?[0-9](?:[ ()-]?[0-9]){6,14}(?!\w)",
}


def compile_search(mode: str, query: str, pattern: str | None):
    import regex

    source = (
        PATTERNS[pattern]
        if mode == "PATTERN"
        else regex.escape(query)
        if mode == "KEYWORD"
        else query
    )
    return regex.compile(source, regex.IGNORECASE | regex.VERSION0)


def decode(data: bytes) -> tuple[str, str, int]:
    for bom, encoding in (
        (b"\xff\xfe", "utf-16-le"),
        (b"\xfe\xff", "utf-16-be"),
        (b"\xef\xbb\xbf", "utf-8"),
    ):
        if data.startswith(bom):
            return data[len(bom) :].decode(encoding), encoding, len(bom)
    if b"\x00" in data:
        raise ValueError("BINARY_CONTENT")
    return data.decode("utf-8"), "utf-8", 0


def matches(data: bytes, compiled, pattern: str | None, limit: int) -> Iterator[Observation]:
    try:
        text, encoding, offset = decode(data)
    except (ValueError, UnicodeError):
        yield Observation(
            "SEARCH_STATUS",
            "file",
            "Unsupported text encoding or binary content",
            status="UNSUPPORTED",
        )
        return
    prior = count = 0
    try:
        for match in compiled.finditer(text, timeout=0.25):
            start, end = match.span()
            if start == end:
                continue
            if pattern == "IPV4":
                try:
                    IPv4Address(match[0])
                except AddressValueError:
                    continue
            if count >= limit:
                yield Observation("SEARCH_STATUS", "cap", "Match limit reached", status="PARTIAL")
                return
            offset += len(text[prior:start].encode(encoding))
            length = len(match[0].encode(encoding))
            yield Observation(
                "TEXT_MATCH",
                f"bytes:{offset}",
                "Decoded text match",
                {
                    "offset": offset,
                    "length": length,
                    "encoding": encoding,
                    "basis": "DECODED_TEXT",
                    "match": match[0][:160].replace("\x00", "�"),
                    "context": text[max(0, start - 60) : min(len(text), end + 60)][:320].replace(
                        "\x00", "�"
                    ),
                },
                status="MATCH",
            )
            prior = start
            count += 1
    except TimeoutError:
        yield Observation(
            "SEARCH_STATUS", "timeout", "Regex evaluation timed out", status="TIMEOUT"
        )
