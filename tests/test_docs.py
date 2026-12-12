import os
import re

ROOT = os.path.dirname(os.path.dirname(__file__))


def test_every_env_var_read_by_code_is_documented():
    readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    names = set()
    for dp, _, fs in os.walk(os.path.join(ROOT, "sigmalens")):
        for f in fs:
            if f.endswith(".py"):
                src = open(os.path.join(dp, f), encoding="utf-8").read()
                names |= set(re.findall(r'environ\.get\(\s*"([A-Z][A-Z0-9_]+)"', src))
                names |= set(re.findall(r'_int\(\s*"([A-Z][A-Z0-9_]+)"', src))
                names |= set(re.findall(r'environ\[\s*"([A-Z][A-Z0-9_]+)"', src))
    assert len(names) >= 25, names
    missing = sorted(n for n in names if f"`{n}`" not in readme)
    assert not missing, f"undocumented environment variables: {missing}"


def test_no_em_dashes_in_docs_or_ui_copy():
    bad = []
    for rel in ("README.md", "SECURITY.md", "LICENSE-NOTES.md", "docs", "sigmalens/web", "sigmalens/report/assets", "scripts", "certs/README.md"):
        p = os.path.join(ROOT, rel)
        files = [p] if os.path.isfile(p) else [os.path.join(d, f) for d, _, fs in os.walk(p) for f in fs]
        for f in files:
            if f.endswith((".md", ".html", ".js", ".css", ".sh", ".json")) and "—" in open(f, encoding="utf-8").read():
                bad.append(os.path.relpath(f, ROOT))
    assert not bad, bad


def test_zscaler_switch_only_changes_tls_when_enabled(monkeypatch):
    import ssl

    from sigmalens import rulesets_fetch as rf
    for k in ("SL_ZSCALER", "SL_ZSCALER_CA", "SSL_CERT_FILE", "SL_RELAX_X509_STRICT"):
        monkeypatch.delenv(k, raising=False)
    assert rf._ssl_context().verify_flags & ssl.VERIFY_X509_STRICT            # production default: untouched
    monkeypatch.setenv("SL_ZSCALER", "1")
    ctx = rf._ssl_context()
    assert not ctx.verify_flags & ssl.VERIFY_X509_STRICT and ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    monkeypatch.setenv("SL_ZSCALER_CA", "/nonexistent.pem")
    import pytest
    with pytest.raises(FileNotFoundError):
        rf._ssl_context()


def test_env_migration_renames_names_only_and_never_overwrites_a_new_setting():
    from sigmalens.envmigrate import migrate_text
    old = ("# secrets\nLL_MASTER_KEY=abc=123\nexport LL_DATA_DIR=./data\nLL_PUBLIC_URL=http://x   # comment LL_X\n"
           "# LL_SMTP_HOST=mail.example\n# set LL_MAIL_BACKEND=smtp for real mail\nSL_DATA_DIR=/already\nOTHER=1\n")
    new, renamed, superseded = migrate_text(old)
    assert "SL_MASTER_KEY=abc=123\n" in new and "SL_PUBLIC_URL=http://x   # comment LL_X\n" in new and "# SL_SMTP_HOST=mail.example\n" in new
    assert "# set SL_MAIL_BACKEND=smtp for real mail" in new and "OTHER=1\n" in new
    assert "# [migrated: SL_DATA_DIR is already set] export LL_DATA_DIR=./data" in new and new.count("SL_DATA_DIR=/already") == 1
    assert renamed == ["LL_MASTER_KEY", "LL_PUBLIC_URL", "LL_SMTP_HOST"] and superseded == ["LL_DATA_DIR"]
    assert migrate_text(new)[1] == []                                   # idempotent: a second run has nothing to do


def test_old_ll_settings_are_ignored_and_reported():
    from sigmalens.config import warn_about_old_names
    env = {"LL_PUBLIC_URL": "https://old.example", "SL_MAIL_BACKEND": "dev", "UNRELATED": "1"}
    assert warn_about_old_names(env) == ["LL_PUBLIC_URL"]
    assert "SL_PUBLIC_URL" not in env and env["SL_MAIL_BACKEND"] == "dev"      # nothing is copied over: the old name has no effect
    assert warn_about_old_names({"SL_X": "1"}) == []


def test_javascript_files_have_valid_syntax():
    import shutil
    import subprocess
    node = shutil.which("node")
    if not node:
        import pytest
        pytest.skip("node is not installed")
    for rel in ("sigmalens/web/app.js", "sigmalens/web/theme.js", "sigmalens/report/assets/report.js"):
        r = subprocess.run([node, "--check", os.path.join(ROOT, rel)], capture_output=True, text=True)
        assert r.returncode == 0, f"{rel}: {r.stderr[:300]}"


def test_zscaler_mode_keeps_the_full_trust_store_even_when_ssl_cert_file_holds_only_the_proxy_root(monkeypatch, tmp_path):
    import ssl

    import certifi

    from sigmalens import rulesets_fetch as rf
    only_proxy = tmp_path / "only-root.pem"
    only_proxy.write_text(open(os.path.join(ROOT, "certs", "zscaler-root-ca.pem")).read())
    monkeypatch.setenv("SSL_CERT_FILE", str(only_proxy))
    monkeypatch.setenv("SL_ZSCALER", "1")
    monkeypatch.delenv("SL_ZSCALER_CA", raising=False)
    n_zscaler_mode = len(rf._ssl_context().get_ca_certs())
    monkeypatch.delenv("SL_ZSCALER")
    plain = ssl.create_default_context(cafile=str(only_proxy))
    assert n_zscaler_mode > 100 > len(plain.get_ca_certs())              # certifi's roots are there, not just the one proxy root
    assert n_zscaler_mode >= len(ssl.create_default_context(cafile=certifi.where()).get_ca_certs())
