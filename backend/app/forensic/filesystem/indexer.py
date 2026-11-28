import unicodedata
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from app.forensic.analyzers import AnalysisContext, IndexLimit
from app.forensic.readers.preserved import Unsupported
from app.models.analysis import IndexedFile, IndexedVolume


def display(value: bytes) -> str:
    return "".join(
        "�" if char == "/" or unicodedata.category(char).startswith("C") else char
        for char in value.decode("utf-8", "replace")
    )[:255]


def timestamp(meta: Any, field: str) -> datetime | None:
    seconds = getattr(meta, field, 0)
    if not seconds:
        return None
    nanos = getattr(meta, f"{field}_nano", 0)
    try:
        return datetime.fromtimestamp(seconds, UTC).replace(microsecond=abs(nanos) // 1000)
    except (ValueError, OverflowError, OSError):
        return None


def logical(ctx: AnalysisContext) -> None:
    volume = IndexedVolume(
        id=uuid4(),
        job_id=ctx.job_id,
        ordinal=0,
        offset=0,
        size=sum(part.size for part in ctx.reader.parts),
        filesystem="LOGICAL",
    )
    ctx.save(volume)
    parents = {}
    for position, part in enumerate(ctx.reader.parts):
        names = part.path.split("/")
        for depth, name in enumerate(names[:-1], 1):
            path = "/".join(names[:depth])
            if path not in parents:
                parent = uuid4()
                ctx.entry(
                    IndexedFile(
                        id=parent,
                        volume_id=volume.id,
                        parent_id=parents.get("/".join(names[: depth - 1])),
                        name=name,
                        path=path,
                        kind="DIRECTORY",
                        allocation="ALLOCATED",
                    )
                )
                parents[path] = parent
        ctx.entry(
            IndexedFile(
                id=uuid4(),
                volume_id=volume.id,
                parent_id=parents.get("/".join(names[:-1])),
                name=names[-1],
                path=part.path,
                component=position,
                kind="FILE",
                allocation="ALLOCATED",
                size=part.size,
            ),
            lambda count: ctx.reader.component_preview(position, count),
        )


def walk(ctx: AnalysisContext, tsk: Any, fs: Any, volume: IndexedVolume) -> None:
    def lookup(name: str, default: int = -1) -> int:
        return int(getattr(tsk, name, default))

    root = int(fs.info.root_inum)
    # Stack contains live iterators only for this ancestry, including directory hard links.
    stack = [(iter(fs.open_dir(inode=root)), None, "", (root,))]
    while stack:
        children, parent, prefix, ancestry = stack[-1]
        ctx.check()
        try:
            source = next(children)
        except StopIteration:
            stack.pop()
            continue
        except (OSError, RuntimeError):
            ctx.incomplete = True
            stack.pop()
            continue
        info = source.info
        name = info.name
        if name is None or not name.name or name.name in (b".", b".."):
            continue
        if name.type == lookup("TSK_FS_NAME_TYPE_VIRT") or name.type == lookup(
            "TSK_FS_NAME_TYPE_VIRT_DIR"
        ):
            continue
        meta = info.meta
        raw = bytes(name.name)[:4096]
        filename = display(raw)
        path = f"{prefix}/{filename}" if prefix else filename
        inode = int(name.meta_addr) if 0 <= name.meta_addr < 2**63 else None
        allocation = "UNKNOWN"
        if name.flags & lookup("TSK_FS_NAME_FLAG_UNALLOC"):
            allocation = "DELETED"
        elif name.flags & lookup("TSK_FS_NAME_FLAG_ALLOC") and meta is not None:
            if meta.flags & lookup("TSK_FS_META_FLAG_ALLOC"):
                allocation = "ALLOCATED"
        if meta is not None and (
            (allocation == "DELETED" and meta.flags & lookup("TSK_FS_META_FLAG_ALLOC"))
            or (getattr(name, "meta_seq", 0) and name.meta_seq != getattr(meta, "seq", 0))
        ):
            meta = None
            if allocation != "DELETED":
                allocation = "UNKNOWN"
        kind = "UNKNOWN"
        if name.type == lookup("TSK_FS_NAME_TYPE_DIR") or (
            meta is not None and meta.type == lookup("TSK_FS_META_TYPE_DIR")
        ):
            kind = "DIRECTORY"
        elif meta is not None:
            kind = "FILE" if meta.type == lookup("TSK_FS_META_TYPE_REG") else "SPECIAL"
        elif name.type == lookup("TSK_FS_NAME_TYPE_REG"):
            kind = "FILE"
        row = IndexedFile(
            id=uuid4(),
            volume_id=volume.id,
            parent_id=parent,
            name=filename,
            path=path,
            inode=inode,
            source_name_hex=raw.hex(),
            kind=kind,
            allocation=allocation,
            size=int(meta.size) if meta is not None and 0 <= meta.size < 2**63 else None,
            created=timestamp(meta, "crtime"),
            modified=timestamp(meta, "mtime"),
            accessed=timestamp(meta, "atime"),
            changed=timestamp(meta, "ctime"),
        )
        ctx.entry(
            row,
            (lambda count: source.read_random(0, count))
            if kind == "FILE" and allocation == "ALLOCATED"
            else None,
        )
        if kind == "DIRECTORY" and allocation == "ALLOCATED" and inode is not None:
            if inode in ancestry or len(ancestry) >= 32:
                ctx.incomplete = True
                continue
            try:
                stack.append((iter(source.as_directory()), row.id, path, (*ancestry, inode)))
            except (OSError, RuntimeError):
                ctx.incomplete = True


def disk(ctx: AnalysisContext) -> None:
    try:
        import pytsk3 as tsk
    except ImportError as exc:
        raise Unsupported("TSK_READER_UNAVAILABLE") from exc

    class Image(tsk.Img_Info):
        def __init__(self, base: int, extent: int):
            self.base = base
            self.extent = extent
            super().__init__(url="", type=tsk.TSK_IMG_TYPE_EXTERNAL)

        def get_size(self):
            return self.extent

        def read(self, offset, size):
            if offset < 0 or offset > self.extent:
                return b""
            return ctx.reader.read(self.base + offset, min(size, self.extent - offset))

        def close(self):
            pass

    size = ctx.reader.media_size
    assert size is not None
    image = Image(0, size)
    supported = {
        getattr(tsk, f"TSK_FS_TYPE_{name}"): name
        for name in ("NTFS", "FAT32", "FAT12", "FAT16", "EXFAT", "EXT4")
        if hasattr(tsk, f"TSK_FS_TYPE_{name}")
    }
    geometry = []
    try:
        table = tsk.Volume_Info(image)
        sector_size = int(table.info.block_size)
        for part in table:
            ctx.check()
            if not part.flags & tsk.TSK_VS_PART_FLAG_ALLOC:
                continue
            start, length = int(part.start), int(part.len)
            offset, extent = start * sector_size, length * sector_size
            if sector_size <= 0 or offset < 0 or extent <= 0 or offset + extent > size:
                ctx.incomplete = True
                continue
            geometry.append(
                (
                    offset,
                    extent,
                    sector_size,
                    start,
                    length,
                    display(part.desc),
                    str(table.info.vstype),
                )
            )
            if len(geometry) >= 128:
                ctx.incomplete = True
                break
    except (OSError, RuntimeError):
        pass
    if not geometry:
        geometry.append((0, size, None, None, None, None, None))
    for ordinal, (offset, extent, block, start, length, label, table_type) in enumerate(geometry):
        ctx.check()
        filesystem = None
        try:
            partition_image = Image(offset, extent)
            fs = tsk.FS_Info(partition_image)
            filesystem = supported.get(fs.info.ftype)
            if filesystem is None:
                fs = None
        except (OSError, RuntimeError):
            fs = None
        volume = IndexedVolume(
            id=uuid4(),
            job_id=ctx.job_id,
            ordinal=ordinal,
            offset=offset,
            size=extent,
            sector_size=block,
            start_sector=start,
            sector_count=length,
            label=label,
            filesystem=filesystem,
            partition_table=table_type,
        )
        ctx.save(volume)
        if fs is None:
            ctx.incomplete = True
            continue
        try:
            walk(ctx, tsk, fs, volume)
        except (OSError, RuntimeError) as exc:
            if isinstance(exc, IndexLimit):
                raise
            ctx.incomplete = True


def index(ctx: AnalysisContext) -> None:
    if ctx.reader.kind in ("LOGICAL", "FILE"):
        logical(ctx)
    else:
        disk(ctx)
