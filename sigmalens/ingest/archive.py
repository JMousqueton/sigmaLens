"""Hostile-archive-safe extraction. Everything lands under dest; nothing else is ever written."""
import bz2
import gzip
import os
import tarfile
import zipfile

from .limits import LimitExceeded, Limits, UnsafeArchive

CHUNK = 1 << 16


class _Budget:
    def __init__(self, limits: Limits):
        self.l, self.bytes, self.files = limits, 0, 0

    def add_file(self):
        self.files += 1
        if self.files > self.l.max_files:
            raise LimitExceeded("too many files")

    def add_bytes(self, n: int):
        self.bytes += n
        if self.bytes > self.l.max_uncompressed_bytes:
            raise LimitExceeded("uncompressed size limit")


def _target(dest: str, name: str) -> str:
    if not name or "\x00" in name or os.path.isabs(name) or name.startswith(("/", "\\")):
        raise UnsafeArchive("bad member name")
    parts = name.replace("\\", "/").split("/")
    if ".." in parts:
        raise UnsafeArchive("path traversal")
    path = os.path.realpath(os.path.join(dest, *parts))
    if not path.startswith(os.path.realpath(dest) + os.sep):
        raise UnsafeArchive("path traversal")
    return path


def _copy(src, path: str, budget: _Budget, csize: int):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    written = 0
    with open(path, "wb") as out:
        while chunk := src.read(CHUNK):
            written += len(chunk)
            budget.add_bytes(len(chunk))
            if csize and written > max(csize, 1) * budget.l.max_ratio and written > (1 << 20):
                raise LimitExceeded("decompression ratio")
            out.write(chunk)


def _unique(path: str) -> str:
    base, n = path, 1
    while os.path.lexists(path):
        path = f"{base}.{n}"
        n += 1
    return path


def kind(path: str) -> str | None:
    with open(path, "rb") as f:
        h = f.read(8)
    if h[:4] == b"PK\x03\x04" or h[:4] == b"PK\x05\x06":
        return "zip"
    if h[:2] == b"\x1f\x8b":
        return "gzip"
    if h[:3] == b"BZh":
        return "bzip2"
    if h[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if tarfile.is_tarfile(path):
        return "tar"
    return None


def extract_all(src: str, dest: str, limits: Limits) -> list[str]:
    """Recursively unpack src into dest. Returns the list of non-archive files."""
    budget = _Budget(limits)
    os.makedirs(dest, exist_ok=True)
    out: list[str] = []
    _walk(src, dest, budget, 0, out, os.path.basename(src))
    return out


def _walk(src, dest, budget, depth, out, label):
    k = kind(src)
    if k is None:
        path = _unique(_target(dest, label.replace("/", "__").replace("\\", "__")))
        if depth == 0:
            budget.add_file()
            with open(src, "rb") as f:
                _copy(f, path, budget, 0)
        else:  # already counted when extracted
            os.replace(src, path)
        out.append(path)
        return
    if depth >= budget.l.max_depth:
        raise LimitExceeded("archive nesting too deep")
    sub = os.path.join(dest, f".x{depth}_{budget.files}_{len(out)}")
    os.makedirs(sub)
    members: list[str] = []
    csize = os.path.getsize(src)
    if k == "zip":
        with zipfile.ZipFile(src) as z:
            for i in z.infolist():
                if i.is_dir():
                    continue
                if (i.external_attr >> 16) & 0o170000 == 0o120000:
                    raise UnsafeArchive("symlink in archive")
                p = _target(sub, i.filename)
                budget.add_file()
                with z.open(i) as f:
                    _copy(f, p, budget, i.compress_size)
                members.append(p)
    elif k == "tar":
        with tarfile.open(src) as t:
            for m in t:
                if m.isdir():
                    continue
                if not m.isreg():
                    raise UnsafeArchive("non-regular member in tar")
                p = _target(sub, m.name)
                budget.add_file()
                _copy(t.extractfile(m), p, budget, csize)
                members.append(p)
    elif k in ("gzip", "bzip2"):
        opener = gzip.open if k == "gzip" else bz2.open
        name = os.path.basename(src)
        name = name.rsplit(".", 1)[0] if "." in name else name + ".out"
        p = _target(sub, name)
        budget.add_file()
        with opener(src, "rb") as f:
            _copy(f, p, budget, csize)
        members.append(p)
    elif k == "7z":
        import py7zr
        with py7zr.SevenZipFile(src) as z:
            infos = [i for i in z.list() if not i.is_directory]
            if len(infos) > budget.l.max_files:
                raise LimitExceeded("too many files")
            if sum(i.uncompressed for i in infos) > budget.l.max_uncompressed_bytes - budget.bytes:
                raise LimitExceeded("uncompressed size limit")
            for i in infos:
                if i.is_symlink:
                    raise UnsafeArchive("symlink in archive")
                _target(sub, i.filename)
            # names, symlinks and declared sizes were all validated above, before any byte is written
            z.extractall(sub)  # noqa: S202
        for root, _, files in os.walk(sub):
            for fn in files:
                p = os.path.join(root, fn)
                if os.path.islink(p):
                    raise UnsafeArchive("symlink in archive")
                budget.add_file()
                budget.add_bytes(os.path.getsize(p))
                members.append(p)
    for m in members:
        rel = os.path.relpath(m, sub)
        _walk(m, dest, budget, depth + 1, out, rel)
