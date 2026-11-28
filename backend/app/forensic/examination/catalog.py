import csv
import io
import re

ALGORITHMS = {"MD5": 32, "SHA1": 40, "SHA256": 64}
MAX_SET = 10000


def parse_digests(content: str, layout: str) -> set[tuple[str, str]]:
    result = set()

    def add(algorithm: str, value: str) -> None:
        algorithm = algorithm.strip().upper().replace("-", "")
        value = value.strip().lower()
        if algorithm not in ALGORITHMS or not re.fullmatch(
            rf"[0-9a-f]{{{ALGORITHMS[algorithm]}}}",
            value,
        ):
            raise ValueError("INVALID_DIGEST")
        result.add((algorithm, value))

    if layout == "NSRL":
        reader = csv.DictReader(io.StringIO(content), strict=True)
        if not reader.fieldnames or not {"MD5", "SHA-1"} <= set(reader.fieldnames):
            raise ValueError("INVALID_NSRL_HEADER")
        for number, row in enumerate(reader, 1):
            if number > MAX_SET or None in row or not row["MD5"] or not row["SHA-1"]:
                raise ValueError("INVALID_NSRL_ROW")
            add("MD5", row["MD5"])
            add("SHA1", row["SHA-1"])
    else:
        rows = (
            csv.reader(io.StringIO(content), strict=True)
            if layout == "CSV"
            else (line.split() for line in content.splitlines())
        )
        for number, row in enumerate(rows, 1):
            if number > MAX_SET:
                raise ValueError("SET_LIMIT")
            if not row or (number == 1 and [v.lower() for v in row] == ["algorithm", "digest"]):
                continue
            if len(row) == 1 and layout == "TEXT":
                digest = row[0]
                algorithm = next(
                    (name for name, size in ALGORITHMS.items() if size == len(digest)), ""
                )
                add(algorithm, digest)
            elif len(row) == 2:
                add(*row)
            else:
                raise ValueError("INVALID_HASH_ROW")
    if not result or len(result) > MAX_SET:
        raise ValueError("SET_LIMIT")
    return result


def compile_rules(source: str):
    import yara

    yara.set_config(max_match_data=16, max_strings_per_rule=256, stack_size=16384)
    # Deny the token even inside comments and literals, keeping the accepted rule dialect simple.
    if len(source.encode()) > 32768 or re.search(r"\b(?:import|include)\b", source, re.I):
        raise ValueError("RULE_CAPABILITY_DENIED")
    return yara.compile(source=source, includes=False, error_on_warning=True)
