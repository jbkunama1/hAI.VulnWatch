"""hAI.VulnWatch MCP-Server (Streamable HTTP, Bearer-Auth) - liest dieselbe SQLite-DB wie die Web-App."""
import os, re, json, sqlite3, hmac, sys
from datetime import datetime, timedelta, timezone
from mcp.server.fastmcp import FastMCP

DB = os.getenv("DB_PATH", "/data/vulnwatch.db")
PORT = int(os.getenv("MCP_PORT", "8056"))
TOKEN = os.getenv("MCP_TOKEN") or os.getenv("APP_TOKEN", "")
DEFAULT_WL = os.getenv("WATCHLIST", "docker,portainer,debian,dietpi,linux kernel,plesk,cloudflare,esp32,arduino,fhem,zigbee,telegram,llama.cpp,openssl,openssh,nginx,apache,php,mariadb,mysql,python,node.js,github,ionos")
STATUSES = ("new", "important", "done", "ignored")

mcp = FastMCP("hAI.VulnWatch", host="0.0.0.0", port=PORT,
              instructions="Abfrage der VulnWatch-Datenbank: Schwachstellen (CVE/Advisories) aus vielen Quellen, Watchlist-Treffer, KEV, Notizen und Prompts.")


def _conn(rw=False):
    if not os.path.exists(DB):
        raise RuntimeError(f"Datenbank {DB} nicht gefunden - Web-App muss einmal gestartet sein.")
    c = sqlite3.connect(DB if rw else f"file:{DB}?mode=ro", uri=not rw, timeout=30)
    c.row_factory = sqlite3.Row
    return c


def _with_wl(c):
    r = c.execute("SELECT v FROM meta WHERE k='watchlist'").fetchone()
    kws = [k.strip().lower() for k in re.split(r"[,\n]", (r["v"] if r else DEFAULT_WL) or "") if k.strip()]
    rx = re.compile("|".join(r"(?<![a-z0-9])" + re.escape(k) + r"(?![a-z0-9])" for k in kws)) if kws else None
    c.create_function("wl_match", 3, lambda *p: 1 if rx and rx.search(" ".join(x or "" for x in p).lower()) else 0)
    return c


def _row(r, full=False):
    links = json.loads(r["links"] or "{}")
    d = {"key": r["key"], "cve": r["cve"] or None, "title": (r["title"] or "")[:200], "cvss": r["cvss"], "kev": bool(r["kev"]),
         "watchlist_match": bool(r["watch"]), "status": r["status"], "published": r["published"], "first_seen": r["first_seen"],
         "sources": r["sources"].split(","), "has_note": bool(r["note"] or r["prompt"])}
    if full:
        d.update(summary=r["summary"], links=links, note=r["note"], prompt=r["prompt"])
    else:
        d["summary"] = (r["summary"] or "")[:400]
        d["url"] = next(iter(links.values()), "")
    return d


SELECT = """SELECT i.*, wl_match(i.key, i.title, i.summary) watch, COALESCE(n.note,'') note,
            COALESCE(n.prompt,'') prompt, COALESCE(n.status,'new') status
            FROM items i LEFT JOIN notes n ON n.key=i.key"""


def _search(query="", source="", min_cvss=0.0, kev_only=False, watchlist_only=False, status="", hours=0, limit=20, sort="published", keys=None, full=False):
    w, a = ["1=1"], []
    if keys: w.append("i.key IN (%s)" % ",".join("?" * len(keys))); a += list(keys)
    if query: w.append("(i.key LIKE ? OR i.title LIKE ? OR i.summary LIKE ? OR n.note LIKE ?)"); a += [f"%{query}%"] * 4
    if source: w.append("(',' || i.sources || ',') LIKE ?"); a.append(f"%,{source},%")
    if status:
        if status not in STATUSES: raise ValueError(f"status muss einer von {STATUSES} sein")
        w.append("COALESCE(n.status,'new')=?"); a.append(status)
    if min_cvss: w.append("i.cvss>=?"); a.append(float(min_cvss))
    if kev_only: w.append("i.kev=1")
    if watchlist_only: w.append("wl_match(i.key, i.title, i.summary)=1")
    if hours: w.append("i.first_seen>=?"); a.append((datetime.now(timezone.utc) - timedelta(hours=int(hours))).isoformat())
    order = {"cvss": "i.cvss DESC", "first_seen": "i.first_seen DESC"}.get(sort, "i.published DESC")
    c = _with_wl(_conn())
    try:
        rows = c.execute(f"{SELECT} WHERE {' AND '.join(w)} ORDER BY {order} LIMIT ?", a + [max(1, min(int(limit), 100))]).fetchall()
    finally:
        c.close()
    return [_row(r, full) for r in rows]


@mcp.tool()
def search_vulnerabilities(query: str = "", source: str = "", min_cvss: float = 0.0, kev_only: bool = False,
                           watchlist_only: bool = False, status: str = "", hours: int = 0, limit: int = 20,
                           sort: str = "published") -> list[dict]:
    """Sucht Schwachstellen. query: Freitext (CVE-ID, Produkt, Notiz). source: exakter Quellenname (z. B. 'NVD', 'CISA KEV').
    min_cvss: Mindest-CVSS. kev_only: nur aktiv ausgenutzte (CISA KEV). watchlist_only: nur Treffer der eigenen Produkt-Watchlist.
    status: new|important|done|ignored. hours: nur zuletzt entdeckte (0 = alle). sort: published|cvss|first_seen. limit max. 100."""
    return _search(query, source, min_cvss, kev_only, watchlist_only, status, hours, limit, sort)


@mcp.tool()
def recent_vulnerabilities(hours: int = 24, min_cvss: float = 7.0, watchlist_only: bool = True, limit: int = 20) -> list[dict]:
    """Neu entdeckte Schwachstellen der letzten Stunden, standardmaessig nur ab CVSS 7 und nur Watchlist-Treffer, nach CVSS sortiert."""
    return _search(hours=hours, min_cvss=min_cvss, watchlist_only=watchlist_only, limit=limit, sort="cvss")


@mcp.tool()
def get_vulnerability(cve_id: str) -> dict:
    """Vollstaendiger Eintrag zu einer CVE-ID (oder internem Key): Beschreibung, alle Quellen mit Links, Notiz, Prompt, Status."""
    r = _search(keys=[cve_id.strip().upper() if cve_id.upper().startswith("CVE-") else cve_id.strip()], full=True, limit=1)
    return r[0] if r else {"error": f"{cve_id} nicht gefunden"}


@mcp.tool()
def list_kev(hours: int = 168, watchlist_only: bool = False, limit: int = 30) -> list[dict]:
    """Aktiv ausgenutzte Schwachstellen (CISA KEV), standardmaessig der letzten 7 Tage."""
    return _search(kev_only=True, hours=hours, watchlist_only=watchlist_only, limit=limit, sort="first_seen")


@mcp.tool()
def get_stats() -> dict:
    """Statistik: Anzahl Eintraege, KEV, Watchlist-Treffer, Notizen, Status-Verteilung, neueste Eintraege (24 h)."""
    c = _with_wl(_conn())
    try:
        q = lambda s, *a: c.execute(s, a).fetchone()[0]
        since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
        by_status = {r[0]: r[1] for r in c.execute("SELECT COALESCE(n.status,'new'), COUNT(*) FROM items i LEFT JOIN notes n ON n.key=i.key GROUP BY 1")}
        return {"items": q("SELECT COUNT(*) FROM items"), "kev": q("SELECT COUNT(*) FROM items WHERE kev=1"),
                "watchlist_matches": q("SELECT COUNT(*) FROM items WHERE wl_match(key,title,summary)=1"),
                "with_notes": q("SELECT COUNT(*) FROM notes WHERE note<>'' OR prompt<>''"),
                "new_last_24h": q("SELECT COUNT(*) FROM items WHERE first_seen>=?", since),
                "critical_cvss_9_plus": q("SELECT COUNT(*) FROM items WHERE cvss>=9"), "by_status": by_status}
    finally:
        c.close()


@mcp.tool()
def list_sources() -> list[dict]:
    """Alle Quellen mit Status des letzten Abrufs (ok/Fehler), Zeitpunkt und Gesamtzahl neuer Eintraege."""
    c = _conn()
    try:
        return [{"name": r["name"], "enabled": bool(r["enabled"]), "last_run": r["last_run"],
                 "last_ok": None if r["last_ok"] is None else bool(r["last_ok"]), "last_msg": r["last_msg"], "total_new": r["count"]}
                for r in c.execute("SELECT * FROM src ORDER BY name")]
    finally:
        c.close()


@mcp.tool()
def get_watchlist() -> dict:
    """Aktuelle Produkt-Watchlist (Schluesselwoerter, auf die Treffer markiert werden)."""
    c = _conn()
    try:
        r = c.execute("SELECT v FROM meta WHERE k='watchlist'").fetchone()
    finally:
        c.close()
    txt = r["v"] if r else DEFAULT_WL
    return {"keywords": [k.strip() for k in re.split(r"[,\n]", txt) if k.strip()]}


@mcp.tool()
def set_note(key: str, note: str = "", prompt: str = "", status: str = "new") -> dict:
    """Setzt Notiz, Prompt und Status (new|important|done|ignored) zu einem Eintrag (key = CVE-ID). Ueberschreibt vorhandene Werte."""
    if status not in STATUSES: return {"error": f"status muss einer von {STATUSES} sein"}
    key = key.strip().upper() if key.upper().startswith("CVE-") else key.strip()
    c = _conn(rw=True)
    try:
        if not c.execute("SELECT 1 FROM items WHERE key=?", (key,)).fetchone(): return {"error": f"{key} nicht gefunden"}
        c.execute("""INSERT INTO notes(key,note,prompt,status,updated) VALUES(?,?,?,?,?)
            ON CONFLICT(key) DO UPDATE SET note=excluded.note, prompt=excluded.prompt, status=excluded.status, updated=excluded.updated""",
                  (key, note, prompt, status, datetime.now(timezone.utc).isoformat(timespec="seconds")))
        c.commit()
    finally:
        c.close()
    return {"ok": True, "key": key, "status": status}


@mcp.tool()
def export_markdown(cve_ids: list[str]) -> str:
    """Exportiert die angegebenen CVE-IDs als Markdown (Beschreibung, Quellen, Notiz, Prompt)."""
    items = _search(keys=[k.strip().upper() for k in cve_ids], full=True, limit=100)
    L = ["# Schwachstellen-Export", ""]
    for r in items:
        L += [f"## {r['cve'] or r['key']} - {r['title']}", "", f"- CVSS: {r['cvss'] or '-'} | KEV: {'ja' if r['kev'] else 'nein'} | Watchlist: {'ja' if r['watchlist_match'] else 'nein'} | Status: {r['status']}",
              "- Quellen: " + ", ".join(f"[{k}]({v})" for k, v in r["links"].items()), "", r["summary"] or "", ""]
        if r["note"]: L += ["**Notiz:** " + r["note"], ""]
        if r["prompt"]: L += ["**Prompt:** " + r["prompt"], ""]
        L += ["---", ""]
    return "\n".join(L)


class Auth:
    def __init__(self, app): self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            if scope["path"] == "/health":
                await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
                return await send({"type": "http.response.body", "body": b"ok"})
            got = dict(scope["headers"]).get(b"authorization", b"").decode()
            if not hmac.compare_digest(got, f"Bearer {TOKEN}"):
                await send({"type": "http.response.start", "status": 401, "headers": [(b"content-type", b"text/plain"), (b"www-authenticate", b"Bearer")]})
                return await send({"type": "http.response.body", "body": b"unauthorized"})
        await self.app(scope, receive, send)


if __name__ == "__main__":
    if not TOKEN and os.getenv("MCP_ALLOW_NO_AUTH") != "1":
        sys.exit("MCP_TOKEN (oder APP_TOKEN) setzen - oder MCP_ALLOW_NO_AUTH=1 (nicht empfohlen).")
    import uvicorn
    app = mcp.streamable_http_app()
    uvicorn.run(Auth(app) if TOKEN else app, host="0.0.0.0", port=PORT)
