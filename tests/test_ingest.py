import bz2
import gzip
import json
import os
import sqlite3
import tarfile
import zipfile

import pytest
from sample_evtx_helper import sample_evtx_path

from sigmalens.ingest.archive import extract_all
from sigmalens.ingest.flatten import flatten
from sigmalens.ingest.formats import detect
from sigmalens.ingest.limits import LimitExceeded, Limits, UnsafeArchive
from sigmalens.ingest.loader import Loader

L = lambda **k: Limits(**{"max_uncompressed_bytes": 10**7, "max_files": 50, "max_events": 1000, **k})
HERE = os.path.dirname(__file__)


def test_flatten_collision_and_case():
    f = flatten({"Event": {"System": {"EventID": 1, "Computer": "a"}, "EventData": {"Image": "x", "Computer": "b"}}})
    assert f["EventID"] == "1" and f["Computer"] == "a" and f["Event_EventData_Computer"] == "b"


def test_detect_and_load_jsonl_csv_audit_xml(tmp_path):
    p = tmp_path
    (p / "a.jsonl").write_text('{"Image":"C:\\\\x.exe","EventID":1}\n{"image":"y"}\n')
    (p / "b.csv").write_text("a,b\n1,2\n3,4\n")
    (p / "c.log").write_text('type=SYSCALL msg=audit(1.5:9): exe="/bin/ls" uid=0\ntype=EXECVE msg=audit(1.5:9): a0="ls"\n'
                             'type=SYSCALL msg=audit(2.5:10): exe="/bin/id"\n')
    (p / "d.xml").write_text("<Events><Event><System><EventID>4</EventID></System></Event></Events>")
    assert [detect(str(p / n)) for n in ("a.jsonl", "b.csv", "c.log", "d.xml")] == \
        ["jsonl", "csv", "auditd", "evtx_xml"]
    ld = Loader(str(p / "e.sqlite"), 100)
    counts = [ld.load_file(str(p / n))[1] for n in ("a.jsonl", "b.csv", "c.log", "d.xml")]
    ld.close()
    assert counts == [2, 2, 2, 1]
    db = sqlite3.connect(p / "e.sqlite")
    assert db.execute("select count(*) from logs where Image is not null").fetchone()[0] == 2  # case merge


def test_real_evtx():
    path = sample_evtx_path()
    assert detect(path) == "evtx"
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        ld = Loader(os.path.join(d, "e.sqlite"), 100000)
        fmt, n = ld.load_file(path)
        ld.close()
        db = sqlite3.connect(os.path.join(d, "e.sqlite"))
        assert n > 0
        assert db.execute("select count(*) from logs where EventID is not null").fetchone()[0] == n
        assert "Image" in {r[1] for r in db.execute("pragma table_info(logs)")}


def test_event_limit(tmp_path):
    (tmp_path / "a.jsonl").write_text('{"a":1}\n' * 10)
    ld = Loader(str(tmp_path / "e.sqlite"), 5)
    with pytest.raises(LimitExceeded):
        ld.load_file(str(tmp_path / "a.jsonl"))


def test_hostile_field_names_are_inert(tmp_path):
    (tmp_path / "a.jsonl").write_text(json.dumps({'x"; DROP TABLE logs;--': "1", "<script>": "2"}) + "\n")
    ld = Loader(str(tmp_path / "e.sqlite"), 10)
    ld.load_file(str(tmp_path / "a.jsonl"))
    ld.close()
    assert sqlite3.connect(tmp_path / "e.sqlite").execute("select count(*) from logs").fetchone()[0] == 1


def mkzip(path, members):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in members:
            z.writestr(n, d)


def test_extract_nested_formats(tmp_path):
    inner = tmp_path / "in.zip"
    mkzip(inner, [("deep/a.jsonl", '{"a":1}\n')])
    outer = tmp_path / "out.tar.gz"
    with tarfile.open(outer, "w:gz") as t:
        t.add(inner, arcname="in.zip")
    (tmp_path / "g.jsonl.gz").write_bytes(gzip.compress(b'{"b":1}\n'))
    (tmp_path / "b.jsonl.bz2").write_bytes(bz2.compress(b'{"c":1}\n'))
    for src, n in ((outer, 1), (tmp_path / "g.jsonl.gz", 1), (tmp_path / "b.jsonl.bz2", 1)):
        files = extract_all(str(src), str(tmp_path / f"d{src.name}"), L())
        assert len(files) == n and all(os.path.isfile(f) for f in files)


def test_7z(tmp_path):
    import py7zr
    (tmp_path / "x.jsonl").write_text('{"a":1}\n')
    with py7zr.SevenZipFile(tmp_path / "a.7z", "w") as z:
        z.write(tmp_path / "x.jsonl", "x.jsonl")
    assert len(extract_all(str(tmp_path / "a.7z"), str(tmp_path / "d"), L())) == 1


def test_zip_path_traversal(tmp_path):
    mkzip(tmp_path / "e.zip", [("../../evil.txt", "x")])
    with pytest.raises(UnsafeArchive):
        extract_all(str(tmp_path / "e.zip"), str(tmp_path / "d"), L())
    assert not (tmp_path.parent / "evil.txt").exists()


def test_tar_symlink_rejected(tmp_path):
    with tarfile.open(tmp_path / "s.tar", "w") as t:
        i = tarfile.TarInfo("l")
        i.type, i.linkname = tarfile.SYMTYPE, "/etc/passwd"
        t.addfile(i)
    with pytest.raises(UnsafeArchive):
        extract_all(str(tmp_path / "s.tar"), str(tmp_path / "d"), L())


def test_zip_bomb_ratio(tmp_path):
    mkzip(tmp_path / "b.zip", [("z.txt", b"\0" * (50 * 1024 * 1024))])
    with pytest.raises(LimitExceeded):
        extract_all(str(tmp_path / "b.zip"), str(tmp_path / "d"), L(max_uncompressed_bytes=10**9))


def test_total_size_and_file_count_and_depth(tmp_path):
    mkzip(tmp_path / "big.zip", [("a", os.urandom(300_000))])
    with pytest.raises(LimitExceeded):
        extract_all(str(tmp_path / "big.zip"), str(tmp_path / "d1"), L(max_uncompressed_bytes=100_000))
    mkzip(tmp_path / "many.zip", [(f"f{i}", "x") for i in range(10)])
    with pytest.raises(LimitExceeded):
        extract_all(str(tmp_path / "many.zip"), str(tmp_path / "d2"), L(max_files=5))
    cur = tmp_path / "n0.zip"
    mkzip(cur, [("f.txt", "x")])
    for i in range(1, 6):
        nxt = tmp_path / f"n{i}.zip"
        mkzip(nxt, [(f"n{i-1}.zip", cur.read_bytes())])
        cur = nxt
    with pytest.raises(LimitExceeded):
        extract_all(str(cur), str(tmp_path / "d3"), L(max_depth=3))


def test_real_world_field_names_are_preserved_and_dotted_paths_added(tmp_path):
    import sqlite3

    from sigmalens.ingest.flatten import flatten
    assert flatten({"cs-method": "GET", "c-useragent": "x"}) == {"cs-method": "GET", "c-useragent": "x"}
    f = flatten({"gcp": {"audit": {"method_name": "m"}}}, dotted=True)
    assert f == {"method_name": "m", "gcp.audit.method_name": "m"}
    assert "gcp.audit.method_name" not in flatten({"gcp": {"audit": {"method_name": "m"}}})   # not for evtx/xml
    (tmp_path / "w3c.csv").write_text("date,cs-method,cs-uri-query,c-useragent\n2026-01-01,POST,a=1,curl/8\n")
    (tmp_path / "c.jsonl").write_text('{"properties": {"message": "hello"}, "x\\"; DROP TABLE logs;--": "1"}\n')
    ld = Loader(str(tmp_path / "e.sqlite"), 100)
    ld.load_file(str(tmp_path / "w3c.csv"))
    ld.load_file(str(tmp_path / "c.jsonl"))
    ld.close()
    db = sqlite3.connect(tmp_path / "e.sqlite")
    cols = {r[1] for r in db.execute("pragma table_info(logs)")}
    assert {"cs-method", "cs-uri-query", "c-useragent", "properties.message", "message"} <= cols
    assert db.execute('select count(*) from logs where "cs-method"=\'post\'').fetchone()[0] == 1       # still case-insensitive
    assert db.execute('select count(*) from logs where "properties.message"=\'HELLO\'').fetchone()[0] == 1
    assert db.execute("select count(*) from logs").fetchone()[0] == 2                                    # table intact
