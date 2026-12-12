"""Format detection and event iterators. Each parser yields dicts (raw, possibly nested)."""
import csv
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterator

csv.field_size_limit(1 << 24)
AUDIT_RE = re.compile(r"^type=(\w+) msg=audit\((\d+\.\d+):(\d+)\):\s*(.*)$")
KV_RE = re.compile(r'(\w+)=("[^"]*"|\S*)')
FORMATS = ("evtx", "evtx_json", "evtx_xml", "auditd", "sysmon_linux", "csv", "xml", "json", "jsonl")


def detect(path: str) -> str | None:
    with open(path, "rb") as f:
        head = f.read(4096)
    if head[:8] == b"ElfFile\x00":
        return "evtx"
    text = head.decode("utf-8", "replace").lstrip("﻿ \t\r\n")
    if not text:
        return None
    if text.startswith("<"):
        if "<Events" in text[:300] or "<Event xmlns" in text[:300]:
            return "evtx_xml"
        if "<Event>" in text[:300] and "SysmonForLinux" in text:
            return "sysmon_linux"
        if "<Event" in text[:200] and "<System>" in text:
            return "sysmon_linux" if "Linux" in text else "evtx_xml"
        return "xml"
    if AUDIT_RE.match(text.splitlines()[0]):
        return "auditd"
    if text[0] in "[{":
        first = text.splitlines()[0].strip()
        if first.startswith("{") and first.endswith("}"):
            try:
                json.loads(first)
                return "jsonl"
            except ValueError:
                pass
        return "json"
    if "," in text.splitlines()[0] and len(text.splitlines()) > 1:
        return "csv"
    return None


def iter_events(path: str, fmt: str) -> Iterator[dict]:
    return _PARSERS[fmt](path)


def _evtx(path):
    from evtx import PyEvtxParser
    for rec in PyEvtxParser(path).records_json():
        yield json.loads(rec["data"])


def _jsonl(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    o = json.loads(line)
                except ValueError:
                    continue
                if isinstance(o, dict):
                    yield o


def _json(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        o = json.load(f)
    if isinstance(o, dict):
        for k in ("Events", "events", "records", "hits"):
            if isinstance(o.get(k), list):
                o = o[k]
                break
        else:
            o = [o]
    for e in o:
        if isinstance(e, dict):
            yield e


def _csv(path):
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        yield from csv.DictReader(f)


def _strip(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _el(e: ET.Element) -> dict:
    d: dict = {}
    for k, v in e.attrib.items():
        d[_strip(k)] = v
    for c in e:
        name = _strip(c.tag)
        if name == "Data" and "Name" in c.attrib:  # EventData/Data[@Name]
            d[c.attrib["Name"]] = c.text or ""
        elif len(c) or c.attrib:
            d[name] = _el(c)
            if c.text and c.text.strip():
                d[name]["#text"] = c.text.strip()
        else:
            d[name] = c.text or ""
    return d


def _xml(path):
    # defusedxml blocks entity expansion attacks
    from defusedxml import ElementTree as DET
    root = DET.parse(path).getroot()
    items = list(root) if _strip(root.tag) != "Event" else [root]
    for e in items:
        yield _el(e)


def _auditd(path):
    cur_id, cur = None, {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = AUDIT_RE.match(line.rstrip("\n"))
            if not m:
                continue
            typ, ts, ser, rest = m.groups()
            if ser != cur_id and cur:
                yield cur
                cur = {}
            cur_id = ser
            cur.setdefault("type", typ)
            cur.setdefault("timestamp", ts)
            cur["audit_id"] = ser
            for k, v in KV_RE.findall(rest):
                cur[k if k not in cur else f"{typ}_{k}"] = v.strip('"')
    if cur:
        yield cur


_PARSERS = {"evtx": _evtx, "evtx_json": _jsonl, "evtx_xml": _xml, "sysmon_linux": _xml,
            "auditd": _auditd, "csv": _csv, "xml": _xml, "json": _json, "jsonl": _jsonl}
