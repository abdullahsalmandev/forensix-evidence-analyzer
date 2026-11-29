from collections.abc import Callable, Iterator
from datetime import UTC
from io import BytesIO
from itertools import islice

from app.forensic.investigation.records import Observation, clean

OS = r"Microsoft\Windows NT\CurrentVersion"
UNINSTALL = r"Microsoft\Windows\CurrentVersion\Uninstall"
RECENT = r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"


def value_data(value: object) -> object:
    if isinstance(value, bytes):
        return {"hex": value[:512].hex(), "bytes": len(value), "truncated": len(value) > 512}
    if isinstance(value, list):
        return [value_data(item) for item in value[:32]]
    if type(value) is int:
        return value
    return clean(value, 1024)


def extract_registry(data: bytes, filename: str, check: Callable) -> Iterator[Observation]:
    from Registry import Registry

    if not data.startswith(b"regf") or len(data) < 4096:
        raise ValueError("INVALID_REGISTRY_HEADER")
    registry = Registry.Registry(BytesIO(data))
    dirty = data[4:8] != data[8:12]
    warnings = ["REGISTRY_LOGS_NOT_REPLAYED"] if dirty else []

    def get(path):
        try:
            return registry.open(path)
        except Registry.RegistryKeyNotFoundException:
            return None

    def record(key, subtype, names):
        check()
        raw_stamp = key._nkrecord.unpack_qword(4)
        stamp = key.timestamp() if raw_stamp else None
        utc = stamp.replace(tzinfo=UTC) if stamp else None
        values = {
            clean(value.name(), 200): {
                "value": value_data(value.value()),
                "raw": value_data(value.raw_data()),
            }
            for value in islice(key.values(), 64)
            if names(value.name())
        }
        return Observation(
            subtype,
            clean(key.path(), 500),
            clean(key.path()),
            {"key": clean(key.path()), "registry_values": values},
            str(raw_stamp),
            utc,
            "REGISTRY_KEY_LAST_WRITE",
            "MICROSECOND",
            warnings.copy(),
        )

    found = False
    if filename == "system":
        selection = get("Select")
        if selection is None:
            raise ValueError("MISSING_CONTROL_SET")
        control = selection.value("Current").value()
        if type(control) is not int or not 1 <= control <= 999:
            raise ValueError("INVALID_CONTROL_SET")
        root = get(rf"ControlSet{control:03}\Enum\USBSTOR")
        if root is not None:
            for device in islice(root.subkeys(), 64):
                for instance in islice(device.subkeys(), 32):
                    found = True
                    yield record(
                        instance,
                        "USB_STORAGE_KEY",
                        lambda name: (
                            name
                            in {
                                "FriendlyName",
                                "DeviceDesc",
                                "HardwareID",
                                "CompatibleIDs",
                                "Mfg",
                                "ClassGUID",
                                "ContainerID",
                                "Service",
                                "ParentIdPrefix",
                                "Capabilities",
                            }
                        ),
                    )
    elif filename == "software":
        key = get(OS)
        if key is not None:
            found = True
            yield record(
                key,
                "OS_VERSION_KEY",
                lambda name: (
                    name
                    in {
                        "ProductName",
                        "CurrentBuild",
                        "DisplayVersion",
                        "EditionID",
                        "CurrentVersion",
                        "InstallationType",
                        "BuildLabEx",
                        "InstallDate",
                    }
                ),
            )
        for path in (UNINSTALL, "Wow6432Node\\" + UNINSTALL):
            root = get(path)
            if root is None:
                continue
            for item in islice(root.subkeys(), 96):
                found = True
                yield record(
                    item,
                    "INSTALLED_APPLICATION_KEY",
                    lambda name: (
                        name
                        in {
                            "DisplayName",
                            "DisplayVersion",
                            "Publisher",
                            "InstallDate",
                        }
                    ),
                )
    else:
        key = get(RECENT)
        if key is not None:
            for item in (key, *islice(key.subkeys(), 32)):
                found = True
                yield record(
                    item, "RECENT_DOCS_KEY", lambda name: name.isdecimal() or name == "MRUListEx"
                )
    if not found:
        yield Observation(
            "EXTRACTION_STATUS",
            "hive",
            "No supported registry keys were found",
            status="UNSUPPORTED",
            warnings=[*warnings, "NO_SUPPORTED_KEYS"],
        )
