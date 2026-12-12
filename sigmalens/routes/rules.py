"""rules routes."""
import os
import uuid

from fastapi import HTTPException, Query, Request
from pydantic import BaseModel, Field

from .. import catalogue, userrules
from ..engine.rulesets import current as current_ruleset
from .common import Principal


def register(app, api, d) -> None:
    s, c, limit, need = d.s, d.c, d.limit, d.need
    # ---------------- personal rules ----------------
    class CheckIn(BaseModel):
        yaml: str = Field(max_length=300_000)
        sample: str | None = Field(None, max_length=100_000)

    @api.post("/my-rules/check")
    def my_rules_check(body: CheckIn, req: Request):
        """Validate a rule, show the SQL it becomes and optionally test it against pasted sample events. Saves nothing."""
        need(req, "admin", "analyst")
        limit(req, "rule-check", 60, 60)
        return userrules.check(body.yaml, body.sample, rs_path())

    def rs_path():
        """Where a correlation rule may look up the rules it counts: the latest SigmaHQ ruleset."""
        row = latest_sigmahq()
        return row["path"] if row else None

    def my_rule_row(rid: str, p: Principal):
        row = c.store.one("SELECT * FROM user_rules WHERE id=? AND user_id=?", (rid, p.id)) if catalogue.RULE_ID.match(rid) else None
        if not row:
            raise HTTPException(404, "Not found")
        return row

    @api.get("/my-rules")
    def my_rules_list(req: Request):
        p = need(req)
        return [dict(r) for r in c.store.all("SELECT id,title,level,enabled,created_at,updated_at FROM user_rules WHERE user_id=? "
                                             "ORDER BY title COLLATE NOCASE", (p.id,))]

    @api.get("/my-rules/{rid}")
    def my_rules_get(rid: str, req: Request):
        return dict(my_rule_row(rid, need(req)))

    class RuleIn(BaseModel):
        yaml: str = Field(max_length=300_000)

    def validated(text: str) -> dict:
        res = userrules.check(text, None, rs_path())
        if not res["ok"]:
            raise HTTPException(422, "; ".join(res["errors"][:3]))
        return res

    @api.post("/my-rules")
    def my_rules_create(body: RuleIn, req: Request):
        p = need(req, "admin", "analyst")
        if c.store.one("SELECT COUNT(*) AS n FROM user_rules WHERE user_id=?", (p.id,))["n"] >= s.quota_user_rules:
            raise HTTPException(429, f"You can keep at most {s.quota_user_rules} personal rules. Delete some first.")
        res = validated(body.yaml)
        rid, now = str(uuid.uuid4()), c.clock.now().isoformat()
        c.store.execute("INSERT INTO user_rules(id,user_id,title,level,yaml,enabled,created_at,updated_at) VALUES (?,?,?,?,?,1,?,?)",
                        (rid, p.id, res["title"][:200], res["level"], body.yaml, now, now))
        c.audit(p.id, "user_rule_created", rid)
        return {"id": rid}

    @api.put("/my-rules/{rid}")
    def my_rules_update(rid: str, body: RuleIn, req: Request):
        p = need(req, "admin", "analyst")
        my_rule_row(rid, p)
        res = validated(body.yaml)
        c.store.execute("UPDATE user_rules SET title=?, level=?, yaml=?, updated_at=? WHERE id=?",
                        (res["title"][:200], res["level"], body.yaml, c.clock.now().isoformat(), rid))
        c.audit(p.id, "user_rule_updated", rid)
        return {"ok": True}

    class EnabledIn(BaseModel):
        enabled: bool

    @api.patch("/my-rules/{rid}")
    def my_rules_enable(rid: str, body: EnabledIn, req: Request):
        p = need(req, "admin", "analyst")
        my_rule_row(rid, p)
        c.store.execute("UPDATE user_rules SET enabled=? WHERE id=?", (int(body.enabled), rid))
        return {"ok": True}

    @api.delete("/my-rules/{rid}")
    def my_rules_delete(rid: str, req: Request):
        p = need(req)
        my_rule_row(rid, p)
        c.store.execute("DELETE FROM user_rules WHERE id=?", (rid,))
        c.audit(p.id, "user_rule_deleted", rid)
        return {"ok": True}

    # ---------------- unified catalogue: latest SigmaHQ, my rules, or both ----------------
    def latest_sigmahq():
        return current_ruleset(c.store)

    def latest_named(name: str):
        """The newest installed copy of a ruleset such as hayabusa."""
        return c.store.one("SELECT * FROM rulesets WHERE name=? ORDER BY created_at DESC LIMIT 1", (name,))

    def my_entries(p: Principal) -> list[dict]:
        out = []
        for r in c.store.all("SELECT * FROM user_rules WHERE user_id=?", (p.id,)):
            e = catalogue.entry_from_text(f"mine-{r['id']}.yml", r["yaml"])
            if e:
                out.append(e | {"id": r["id"], "src": "mine", "enabled": bool(r["enabled"]), "rs": ""})
        return out

    @api.get("/catalogue")
    def catalogue_list(req: Request, dataset: str = Query("sigmahq", pattern="^(sigmahq|hayabusa|mine|all)$"), q: str = Query("", max_length=200),
                       level: str = Query("", max_length=20), tactic: str = Query("", max_length=40), product: str = Query("", max_length=40),
                       status: str = Query("", max_length=20), technique: str = Query("", max_length=12),
                       category: str = Query("", max_length=60), offset: int = Query(0, ge=0, le=100000),
                       limit_: int = Query(50, alias="limit", ge=1, le=200)):
        """Rules of the latest SigmaHQ or Hayabusa ruleset, of the caller's own rules, or all of them."""
        p = need(req)
        entries: list[dict] = []
        rs = latest_sigmahq()
        if dataset in ("sigmahq", "all") and rs and os.path.isdir(rs["path"]):
            entries += [e | {"src": "sigmahq", "rs": rs["id"], "enabled": True} for e in catalogue.index(s.data_dir, rs)["rules"]]
        hb = latest_named("hayabusa")
        if dataset in ("hayabusa", "all") and hb and os.path.isdir(hb["path"]):
            known = {e["id"] for e in entries}   # Hayabusa re-ships many SigmaHQ rules: list each rule id once in "All"
            entries += [e | {"src": "hayabusa", "rs": hb["id"], "enabled": True} for e in catalogue.index(s.data_dir, hb)["rules"] if e["id"] not in known]
        if dataset in ("mine", "all"):
            entries += my_entries(p)
        found = catalogue.search({"rules": entries}, q, level, tactic, product, status, technique.upper(), category)
        keys = ("id", "title", "level", "status", "tactics", "techniques", "product", "category", "service", "date", "modified", "src", "rs", "enabled", "kind")
        return {"total": len(found), "all": len(entries), "offset": offset, "facets": catalogue.facets_for(entries),
                "sigmahq": {"id": rs["id"], "version": rs["version"], "rule_count": rs["rule_count"], "added": rs["created_at"]} if rs else None,
                "hayabusa": {"id": hb["id"], "version": hb["version"], "rule_count": hb["rule_count"], "added": hb["created_at"]} if hb else None,
                "mine": c.store.one("SELECT COUNT(*) AS n FROM user_rules WHERE user_id=?", (p.id,))["n"],
                "items": [{k: e.get(k) for k in keys} | {"description": e["description"][:220]} for e in found[offset:offset + limit_]]}

    @api.get("/catalogue/item")
    def catalogue_item(req: Request, src: str = Query(pattern="^(sigmahq|hayabusa|mine)$"), id: str = Query(max_length=80),   # noqa: A002
                       rs: str = Query("", max_length=40)):
        p = need(req)
        if not catalogue.RULE_ID.match(id):
            raise HTTPException(404, "Not found")
        if src == "mine":
            row = my_rule_row(id, p)
            e = catalogue.entry_from_text("mine.yml", row["yaml"])
            if not e:
                raise HTTPException(404, "Not found")
            return {k: v for k, v in e.items() if k != "file"} | catalogue.detail_from_text(row["yaml"]) | {
                "id": row["id"], "src": "mine", "enabled": bool(row["enabled"]), "ruleset": "Your rules", "ruleset_version": row["updated_at"][:10]}
        row = ruleset_or_404(rs)
        e = next((x for x in catalogue.index(s.data_dir, row)["rules"] if x["id"] == id), None)
        if not e:
            raise HTTPException(404, "Not found")
        try:
            d = catalogue.detail(row["path"], e)
        except (OSError, ValueError):
            raise HTTPException(404, "Not found") from None
        return {k: v for k, v in e.items() if k != "file"} | d | {"src": src, "rs": row["id"], "ruleset": row["name"], "ruleset_version": row["version"]}

    # ---------------- rulesets + admin ----------------
    @api.get("/rulesets")
    def rulesets_list(req: Request):
        need(req)
        cur = current_ruleset(c.store)   # the one being followed comes first, so it is what analyses select by default
        rows = sorted(c.store.all("SELECT * FROM rulesets ORDER BY created_at DESC"), key=lambda r: not (cur and r["id"] == cur["id"]))
        return [dict(r) | {"path": None, "current": bool(cur and r["id"] == cur["id"])} for r in rows]

    def ruleset_or_404(rid: str):
        try:
            uuid.UUID(rid)
        except ValueError:
            raise HTTPException(404, "Not found") from None
        row = c.store.one("SELECT * FROM rulesets WHERE id=?", (rid,))
        if not row or not os.path.isdir(row["path"]):
            raise HTTPException(404, "Not found")
        return row

    @api.get("/rulesets/{rid}/rules")
    def rules_catalogue(rid: str, req: Request, q: str = Query("", max_length=200), level: str = Query("", max_length=20),
                        tactic: str = Query("", max_length=40), product: str = Query("", max_length=40),
                        status: str = Query("", max_length=20), technique: str = Query("", max_length=12),
                        category: str = Query("", max_length=60), offset: int = Query(0, ge=0, le=100000),
                        limit_: int = Query(50, alias="limit", ge=1, le=200)):
        """Searchable catalogue of every rule in a ruleset (metadata only). Any signed-in user may browse it."""
        need(req)
        idx = catalogue.index(s.data_dir, ruleset_or_404(rid))
        found = catalogue.search(idx, q, level, tactic, product, status, technique.upper(), category)
        keys = ("id", "title", "level", "status", "tactics", "techniques", "product", "category", "service", "date", "modified")
        return {"total": len(found), "all": len(idx["rules"]), "offset": offset, "unreadable": idx["unreadable"], "facets": idx["facets"],
                "items": [{k: e.get(k) for k in keys} | {"description": e["description"][:220]} for e in found[offset:offset + limit_]]}

    @api.get("/rulesets/{rid}/rules/{rule_id}")
    def rule_detail(rid: str, rule_id: str, req: Request):
        need(req)
        row = ruleset_or_404(rid)
        e = next((x for x in catalogue.index(s.data_dir, row)["rules"] if x["id"] == rule_id), None) if catalogue.RULE_ID.match(rule_id) else None
        if not e:
            raise HTTPException(404, "Not found")
        try:
            d = catalogue.detail(row["path"], e)
        except (OSError, ValueError):
            raise HTTPException(404, "Not found") from None
        return {k: v for k, v in e.items() if k != "file"} | d | {"ruleset": row["name"], "ruleset_version": row["version"]}
