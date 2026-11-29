from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from io import BytesIO
from math import isfinite

from app.forensic.investigation.records import Observation, clean

FIELDS = {
    "Image Make": "make",
    "Image Model": "model",
    "Image ImageWidth": "width",
    "Image ImageLength": "height",
    "EXIF ExifImageWidth": "exif_width",
    "EXIF ExifImageLength": "exif_height",
    "Image Orientation": "orientation",
    "Image Software": "software",
    "GPS GPSLatitude": "latitude_raw",
    "GPS GPSLatitudeRef": "latitude_ref",
    "GPS GPSLongitude": "longitude_raw",
    "GPS GPSLongitudeRef": "longitude_ref",
    "EXIF DateTimeOriginal": "capture_raw",
    "EXIF DateTimeDigitized": "digitization_raw",
    "EXIF OffsetTimeOriginal": "capture_offset",
    "EXIF OffsetTimeDigitized": "digitization_offset",
}


def offset_minutes(raw: str) -> int:
    if len(raw) != 6 or raw[0] not in "+-" or raw[3] != ":":
        raise ValueError
    hours, minutes = int(raw[1:3]), int(raw[4:6])
    if hours > 14 or minutes > 59 or hours == 14 and minutes:
        raise ValueError
    return (hours * 60 + minutes) * (-1 if raw[0] == "-" else 1)


def coordinate(tags: dict, prefix: str, limit: int) -> float | None:
    try:
        values = tags[f"GPS GPS{prefix}"].values
        parts = [float(value.num / value.den) for value in values]
        direction = str(tags[f"GPS GPS{prefix}Ref"])
        allowed = ("N", "S") if prefix == "Latitude" else ("E", "W")
        if len(parts) != 3 or not all(isfinite(part) and part >= 0 for part in parts):
            return None
        degrees, minutes, seconds = parts
        value = degrees + minutes / 60 + seconds / 3600
        if value > limit or minutes >= 60 or seconds >= 60 or direction not in allowed:
            return None
        return value * (-1 if direction in ("S", "W") else 1)
    except (KeyError, AttributeError, TypeError, ValueError, ZeroDivisionError):
        return None


def extract_exif(data: bytes, assumption: int | None) -> Iterator[Observation]:
    import exifread

    if not data.startswith((b"\xff\xd8", b"II*\x00", b"MM\x00*")):
        raise ValueError("UNSUPPORTED_IMAGE_HEADER")
    tags = exifread.process_file(BytesIO(data), details=False, extract_thumbnail=False, strict=True)
    values = {name: clean(tags[tag], 500) for tag, name in FIELDS.items() if tag in tags}
    if not values:
        yield Observation(
            "EXTRACTION_STATUS",
            "EXIF",
            "No supported EXIF tags",
            status="UNSUPPORTED",
            warnings=["NO_EXIF"],
        )
        return
    gps = {
        name.lower(): coordinate(tags, name, limit)
        for name, limit in (("Latitude", 90), ("Longitude", 180))
    }
    values.update({key: number for key, number in gps.items() if number is not None})
    yield Observation("IMAGE_METADATA", "EXIF", "Image metadata claims", values)
    for subtype, stamp, offset in (
        ("IMAGE_CAPTURE", "capture_raw", "capture_offset"),
        ("IMAGE_DIGITIZATION", "digitization_raw", "digitization_offset"),
    ):
        raw = values.get(stamp)
        if raw is None:
            continue
        warnings = []
        zone = "TIMEZONE_UNCERTAIN"
        utc = None
        details = {}
        try:
            date = datetime.strptime(raw, "%Y:%m:%d %H:%M:%S")
            if offset in values:
                minutes = offset_minutes(values[offset])
                zone = "EMBEDDED_OFFSET"
            else:
                minutes = assumption
                if minutes is not None:
                    zone = "INVESTIGATOR_OFFSET"
            if minutes is not None:
                utc = date.replace(tzinfo=timezone(timedelta(minutes=minutes))).astimezone(UTC)
                details["offset_minutes"] = minutes
            else:
                warnings.append("NO_TIMEZONE")
        except (ValueError, OverflowError):
            warnings.append("INVALID_EXIF_TIMESTAMP_OR_OFFSET")
        yield Observation(
            subtype,
            stamp,
            subtype.replace("_", " ").title(),
            details,
            raw,
            utc,
            zone,
            "SECOND",
            warnings,
        )
