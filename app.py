
import os, re, json, time, sqlite3, hashlib, threading, html
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
import requests
from flask import Flask, request, jsonify, render_template, Response

DB = os.getenv("DB_PATH", "/data/vulnwatch.db")
INTERVAL = int(os.getenv("INTERVAL_MIN", "15")) * 60
APP_TOKEN = os.getenv("APP_TOKEN", "")
TG_TOKEN, TG_CHAT = os.getenv("TG_TOKEN", ""), os.getenv("TG_CHAT", "")
NOTIFY_CVSS = float(os.getenv("NOTIFY_CVSS", "9.0"))
NVD_KEY, GH_TOKEN = os.getenv("NVD_API_KEY", ""), os.getenv("GITHUB_TOKEN", "")
UA = {"User-Agent": "vulnwatch/1.0"}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
TAG_RE = re.compile(r"<[^>]+>")
lock = threading.Lock()
app = Flask(__name__)

RSS = {
 "cve.now": "https://cve.now/feed",
 "cve.bz": "https://cve.bz/cve/feed.rss",
 "CISA Advisories": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
 "BSI BürgerCERT": "https://wid.cert-bund.de/content/public/buergercert/rss",
 "Debian DSA": "https://www.debian.org/security/dsa.en.rdf",
 "Ubuntu USN": "https://ubuntu.com/security/notices/rss.xml",
 "Microsoft MSRC": "https://api.msrc.microsoft.com/update-guide/rss",
 "Cisco PSIRT": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
 "Fortinet PSIRT": "https://filestore.fortinet.com/fortiguard/rss/ir.xml",
 "Exploit-DB": "https://www.exploit-db.com/rss.xml",
 "Zero Day Initiative": "https://www.zerodayinitiative.com/rss/published/",
 "VulDB": "https://vuldb.com/?rss.recent",
 "Heise Security": "https://www.heise.de/security/feed.xml",
 "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
 "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
 "Krebs on Security": "https://krebsonsecurity.com/feed/",
 "Project Zero": "https://googleprojectzero.blogspot.com/feeds/posts/default",
 "Docker Security (GHSA moby)": "https://github.com/moby/moby/security/advisories.atom",
}

WL = {"re": None}
DEFAULT_WL = os.getenv("WATCHLIST", "docker,portainer,debian,dietpi,linux kernel,plesk,cloudflare,esp32,arduino,fhem,zigbee,telegram,llama.cpp,openssl,openssh,nginx,apache,php,mariadb,mysql,python,node.js,github,ionos")
ONLY_WL = os.getenv("ALERT_ONLY_WATCHLIST", "1") == "1"

def build_wl(txt):
    kws = [k.strip().lower() for k in re.split(r"[,\n]", txt or "") if k.strip()]
    WL["re"] = re.compile("|".join(r"(?<![a-z0-9])" + re.escape(k) + r"(?![a-z0-9])" for k in kws)) if kws else None

def wl_match(*parts):
    return 1 if WL["re"] and WL["re"].search(" ".join(x or "" for x in parts).lower()) else 0

def db():
    c = sqlite3.connect(DB, timeout=30); c.row_factory = sqlite3.Row
    c.create_function("wl_match", 3, wl_match); return c

def init():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS items(key TEXT PRIMARY KEY, cve TEXT, title TEXT, summary TEXT, url TEXT,
          cvss REAL DEFAULT 0, kev INTEGER DEFAULT 0, published TEXT, first_seen TEXT, sources TEXT, links TEXT DEFAULT '{}');
        CREATE TABLE IF NOT EXISTS notes(key TEXT PRIMARY KEY, note TEXT DEFAULT '', prompt TEXT DEFAULT '',
          status TEXT DEFAULT 'new', updated TEXT);
        CREATE TABLE IF NOT EXISTS custom(name TEXT PRIMARY KEY, url TEXT);
        CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS src(name TEXT PRIMARY KEY, enabled INTEGER DEFAULT 1, last_run TEXT, last_ok INTEGER, last_msg TEXT, count INTEGER DEFAULT 0);
        CREATE INDEX IF NOT EXISTS i_pub ON items(published);
        """)
        for n in list(RSS) + ["NVD", "CISA KEV", "GitHub Advisories", "ENISA EUVD", "cve.bz JSON", "CERT-Bund (BSI)"]:
            c.execute("INSERT OR IGNORE INTO src(name) VALUES(?)", (n,))

DEFCFG = {"interval": INTERVAL // 60, "notify_cvss": NOTIFY_CVSS, "only_wl": 1 if ONLY_WL else 0, "tg_enabled": 1,
          "tg_token": TG_TOKEN, "tg_chat": TG_CHAT, "nvd_key": NVD_KEY, "gh_token": GH_TOKEN, "retention_days": 0}
SECRETS = ("tg_token", "nvd_key", "gh_token")

def cfg(k):
    d = DEFCFG[k]
    with db() as c:
        r = c.execute("SELECT v FROM meta WHERE k=?", ("cfg_" + k,)).fetchone()
    if not r: return d
    try: return type(d)(float(r["v"])) if isinstance(d, (int, float)) else r["v"]
    except Exception: return d

def now(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def getmeta(k, d=""):
    with db() as c:
        r = c.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone(); return r["v"] if r else d
def setmeta(k, v):
    with db() as c: c.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (k, v))

def tg(text):
    tok, chat = cfg("tg_token"), cfg("tg_chat")
    if not (tok and chat and cfg("tg_enabled")): return "Telegram nicht konfiguriert/aktiv"
    try:
        r = requests.post(f"https://api.telegram.org/bot{tok}/sendMessage",
            json={"chat_id": chat, "text": text[:4000], "disable_web_page_preview": True}, timeout=15)
        return "ok" if r.ok else f"HTTP {r.status_code}: {r.text[:150]}"
    except Exception as e: print("tg:", e); return str(e)[:150]

def clean(s, n=1500):
    return html.unescape(TAG_RE.sub(" ", s or "")).strip()[:n]

def upsert(source, title, summary, url, cvss=0.0, kev=0, published="", cve="", guid=""):
    cve = (cve or "").upper()
    if not cve:
        m = CVE_RE.search(title or "")
        cve = m.group(0).upper() if m else ""
    key = cve or "x:" + hashlib.sha1((source + (guid or url or title)).encode()).hexdigest()[:16]
    published = published or now()
    with lock, db() as c:
        r = c.execute("SELECT * FROM items WHERE key=?", (key,)).fetchone()
        if not r:
            c.execute("INSERT INTO items VALUES(?,?,?,?,?,?,?,?,?,?,?)", (key, cve, title, summary, url, cvss, kev,
                published, now(), source, json.dumps({source: url})))
            if (kev or cvss >= cfg("notify_cvss")) and (not cfg("only_wl") or wl_match(key, title, summary)):
                tg(f"🔐 {key} | CVSS {cvss}{' | KEV' if kev else ''} | {source}\n{title[:200]}\n{url}")
            return True
        srcs = r["sources"].split(",")
        links = json.loads(r["links"] or "{}")
        if source not in srcs: srcs.append(source)
        links.setdefault(source, url)
        c.execute("UPDATE items SET sources=?, links=?, cvss=?, kev=?, summary=?, title=? WHERE key=?",
            (",".join(srcs), json.dumps(links), max(r["cvss"] or 0, cvss or 0), max(r["kev"], kev),
             summary if len(summary or "") > len(r["summary"] or "") else r["summary"],
             r["title"] if r["title"] and not r["title"].startswith("CVE-") else (title or r["title"]), key))
        if kev and not r["kev"] and (not cfg("only_wl") or wl_match(key, r["title"], r["summary"])): tg(f"🚨 {key} jetzt in CISA KEV (aktiv ausgenutzt)\n{r['title'][:200]}")
    return False

# ---------- Fetcher ----------
def parse_json_feed(name, j):
    n = 0
    for a in (j.get("items", []) if isinstance(j, dict) else j):
        t = clean(a.get("title", ""), 300); cve = CVE_RE.search(t) or CVE_RE.search(a.get("id", "") or "")
        if upsert(name, t, clean(a.get("content_text") or a.get("content_html") or a.get("summary", "")), a.get("url", ""), 0, 0,
                  norm_date(a.get("date_published", "")), cve.group(0) if cve else "", str(a.get("id", ""))): n += 1
    return n

def f_rss(name, url=None):
    def run():
        r = requests.get(url or RSS[name], headers=UA, timeout=40); r.raise_for_status()
        if r.content.lstrip()[:1] in (b"{", b"["): return parse_json_feed(name, r.json())
        root = ET.fromstring(r.content); n = 0
        for it in root.iter():
            tag = it.tag.split("}")[-1]
            if tag not in ("item", "entry"): continue
            g = lambda *t: next((x for ch in it for x in [ch] if x.tag.split("}")[-1] in t and (x.text or x.attrib.get("href"))), None)
            te, le, de, pe, ie = g("title"), g("link"), g("description", "summary", "content", "encoded"), g("pubDate", "published", "updated", "date"), g("guid", "id")
            link = (le.attrib.get("href") or le.text or "").strip() if le is not None else ""
            title = clean(te.text if te is not None else "", 300)
            summ = clean(de.text if de is not None else "")
            cve = CVE_RE.search(title) or CVE_RE.search(summ[:300])
            if upsert(name, title, summ, link, published=norm_date(pe.text if pe is not None else ""),
                      cve=cve.group(0) if cve else "", guid=(ie.text if ie is not None else link)): n += 1
        return n
    return run

def norm_date(s):
    if not s: return ""
    from email.utils import parsedate_to_datetime
    try: return parsedate_to_datetime(s).astimezone(timezone.utc).isoformat(timespec="seconds")
    except Exception: pass
    try: return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc).isoformat(timespec="seconds")
    except Exception: return ""

def f_nvd():
    start = getmeta("nvd_last") or (datetime.now(timezone.utc) - timedelta(hours=6)).isoformat(timespec="milliseconds")
    end = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    h = {"apiKey": cfg("nvd_key"), **UA} if cfg("nvd_key") else UA
    n, idx = 0, 0
    while True:
        r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0", headers=h, timeout=60,
            params={"pubStartDate": start, "pubEndDate": end, "startIndex": idx, "resultsPerPage": 500})
        r.raise_for_status(); j = r.json()
        for v in j.get("vulnerabilities", []):
            c = v["cve"]; m = c.get("metrics", {}); sc = 0.0
            for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if k in m: sc = m[k][0]["cvssData"]["baseScore"]; break
            d = next((x["value"] for x in c.get("descriptions", []) if x["lang"] == "en"), "")
            kev = 1 if c.get("cisaExploitAdd") else 0
            if upsert("NVD", d[:200], d, f"https://nvd.nist.gov/vuln/detail/{c['id']}", sc, kev, norm_date(c.get("published", "")+"+00:00"), c["id"]): n += 1
        idx += j.get("resultsPerPage", 0)
        if idx >= j.get("totalResults", 0) or not j.get("resultsPerPage"): break
        time.sleep(1 if cfg("nvd_key") else 6)
    setmeta("nvd_last", end); return n

def f_kev():
    j = requests.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", headers=UA, timeout=60).json()
    n = 0
    for v in j.get("vulnerabilities", [])[-200:]:
        t = f"{v.get('vendorProject')} {v.get('product')}: {v.get('vulnerabilityName')}"
        s = f"{v.get('shortDescription')} Maßnahme: {v.get('requiredAction')} (Frist: {v.get('dueDate')}; Ransomware: {v.get('knownRansomwareCampaignUse')})"
        if upsert("CISA KEV", t, s, f"https://nvd.nist.gov/vuln/detail/{v['cveID']}", 0, 1, norm_date(v.get("dateAdded", "") + "T00:00:00+00:00"), v["cveID"]): n += 1
    return n

def f_ghsa():
    h = {"Accept": "application/vnd.github+json", **UA}
    if cfg("gh_token"): h["Authorization"] = f"Bearer {cfg('gh_token')}"
    j = requests.get("https://api.github.com/advisories", headers=h, timeout=40, params={"per_page": 100, "sort": "published", "direction": "desc"}).json()
    n = 0
    for a in j:
        sc = ((a.get("cvss") or {}).get("score")) or {"critical": 9.5, "high": 8, "medium": 5, "low": 2}.get(a.get("severity"), 0)
        if upsert("GitHub Advisories", a.get("summary", ""), clean(a.get("description", "")), a.get("html_url", ""), sc, 0,
                  norm_date(a.get("published_at", "")), a.get("cve_id") or "", a.get("ghsa_id", "")): n += 1
    return n

def f_euvd():
    j = requests.get("https://euvdservices.enisa.europa.eu/api/lastvulnerabilities", headers=UA, timeout=40).json()
    n = 0
    for a in (j if isinstance(j, list) else j.get("items", [])):
        al = CVE_RE.search(a.get("aliases", "") or "")
        eid = a.get("id", "")
        if upsert("ENISA EUVD", (a.get("description") or "")[:200], a.get("description", ""), f"https://euvd.enisa.europa.eu/vulnerability/{eid}",
                  float(a.get("baseScore") or 0), 0, norm_date(a.get("datePublished", "")), al.group(0) if al else "", eid): n += 1
    return n

def f_cvebz():
    j = requests.get("https://cve.bz/cve/feed.json", headers=UA, timeout=40).json()
    n = 0
    for a in j.get("items", []):
        t = a.get("title", ""); cve = CVE_RE.search(t) or CVE_RE.search(a.get("id", ""))
        if upsert("cve.bz JSON", t, clean(a.get("content_text") or a.get("content_html", "")), a.get("url", ""), 0, 0,
                  norm_date(a.get("date_published", "")), cve.group(0) if cve else "", a.get("id", "")): n += 1
    return n

BSI_BASE = "https://wid.cert-bund.de/.well-known/csaf/white/"
BSI_MAX = 120
SEV_TXT = {"kritisch": 9.5, "hoch": 8.0, "mittel": 5.0, "niedrig": 2.0}

def _parse_ts(s):
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z"):
        try: return datetime.strptime(s.strip(), fmt).astimezone(timezone.utc)
        except ValueError: pass
    return datetime.now(timezone.utc)

def _bsi_products(branches, out):
    for b in branches or []:
        if b.get("category") == "product_name" and b.get("name"): out.append(b["name"])
        _bsi_products(b.get("branches"), out)

def bsi_item(j):
    d = j["document"]; tr = d["tracking"]
    wid = re.sub(r"^WID-SEC-W-", "WID-SEC-", tr["id"].upper())
    notes = d.get("notes", [])
    note = lambda cat: next((n.get("text", "") for n in notes if n.get("category") == cat), "")
    general = "; ".join(f"{n.get('title')}: {n.get('text')}".replace("\n", ", ") for n in notes if n.get("category") == "general")
    prods = []
    _bsi_products((j.get("product_tree") or {}).get("branches"), prods)
    prods = list(dict.fromkeys(prods))
    cves, score = [], 0.0
    for v in j.get("vulnerabilities", []):
        if v.get("cve"): cves.append(v["cve"])
        for sc in v.get("scores", []):
            for k in ("cvss_v4", "cvss_v3", "cvss_v2"):
                if k in sc: score = max(score, float(sc[k].get("baseScore", 0))); break
    cves = list(dict.fromkeys(cves))
    sev = (d.get("aggregate_severity") or {}).get("text", "")
    score = score or SEV_TXT.get(sev.lower(), 0.0)
    parts = [note("summary"), note("description")]
    if general: parts.append(general)
    if prods: parts.append("Produkte: " + ", ".join(prods[:25]) + (" ..." if len(prods) > 25 else ""))
    if cves: parts.append(f"CVEs ({len(cves)}): " + ", ".join(cves))
    parts.append(f"BSI-Risiko: {sev or '-'} | Status: {tr.get('status', '')} | Version: {tr.get('version', '')}")
    return dict(wid=wid, title=clean(d.get("title", wid), 300), summary="\n".join(p for p in parts if p)[:6000],
                url=f"https://wid.cert-bund.de/portal/wid/securityadvisory?name={wid}", cvss=score,
                published=norm_date(tr.get("initial_release_date", "")))

def f_bsi():
    last = getmeta("bsi_last") or (datetime.now(timezone.utc) - timedelta(hours=72)).isoformat()
    last_dt = datetime.fromisoformat(last)
    r = requests.get(BSI_BASE + "changes.csv", headers=UA, timeout=60); r.raise_for_status()
    import csv, io
    rows = [(row[0], _parse_ts(row[1])) for row in csv.reader(io.StringIO(r.text)) if len(row) >= 2]
    new = sorted((x for x in rows if x[1] > last_dt), key=lambda x: x[1])[:BSI_MAX]
    n, errs = 0, 0
    for path, ts in new:
        try:
            dr = requests.get(BSI_BASE + path, headers=UA, timeout=60); dr.raise_for_status()
            it = bsi_item(dr.json())
            if upsert("CERT-Bund (BSI)", f"{it['title']}", it["summary"], it["url"], it["cvss"], 0, it["published"], it["wid"], it["wid"]): n += 1
        except Exception as e:
            errs += 1; print("bsi:", path, e)
    if new and errs == len(new): raise RuntimeError(f"alle {errs} BSI-Dokumente fehlgeschlagen")
    if new: setmeta("bsi_last", new[-1][1].isoformat())
    return n

FETCH = {"CERT-Bund (BSI)": f_bsi, "NVD": f_nvd, "CISA KEV": f_kev, "GitHub Advisories": f_ghsa, "ENISA EUVD": f_euvd, "cve.bz JSON": f_cvebz}
for _n in RSS: FETCH[_n] = f_rss(_n)

def run_source(name):
    try:
        fn = FETCH.get(name)
        if not fn:
            with db() as c: row = c.execute("SELECT url FROM custom WHERE name=?", (name,)).fetchone()
            if not row: raise RuntimeError("Quelle unbekannt")
            fn = f_rss(name, row["url"])
        n = fn(); ok, msg = 1, f"{n} neu"
    except Exception as e: n, ok, msg = 0, 0, str(e)[:200]
    with db() as c:
        c.execute("UPDATE src SET last_run=?, last_ok=?, last_msg=?, count=count+? WHERE name=?", (now(), ok, msg, n, name))

def run_all():
    with db() as c: names = [r["name"] for r in c.execute("SELECT name FROM src WHERE enabled=1")]
    for n in names: run_source(n)

def cleanup(days):
    cut = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with lock, db() as c:
        cur = c.execute("""DELETE FROM items WHERE first_seen<? AND key NOT IN
            (SELECT key FROM notes WHERE note<>'' OR prompt<>'' OR status IN ('important','done'))""", (cut,))
        return cur.rowcount

def loop():
    time.sleep(3)
    while True:
        try:
            run_all()
            if cfg("retention_days") > 0: cleanup(int(cfg("retention_days")))
        except Exception as e: print("loop:", e)
        time.sleep(max(60, int(cfg("interval")) * 60))

# ---------- Auth + API ----------
@app.before_request
def auth():
    if not APP_TOKEN: return
    a = request.authorization
    if not (a and a.password == APP_TOKEN):
        return Response("Login", 401, {"WWW-Authenticate": 'Basic realm="vulnwatch"'})

@app.route("/")
def index(): return render_template("index.html", interval=cfg("interval"))

def query_items(q, limit=100, offset=0, keys=None):
    a, w = [], ["1=1"]
    if keys:
        w.append("i.key IN (%s)" % ",".join("?" * len(keys))); a += list(keys)
    if q.get("q"):
        w.append("(i.key LIKE ? OR i.title LIKE ? OR i.summary LIKE ? OR n.note LIKE ?)"); a += [f"%{q['q']}%"] * 4
    if q.get("source"): w.append("(',' || i.sources || ',') LIKE ?"); a.append(f"%,{q['source']},%")
    if q.get("status"): w.append("COALESCE(n.status,'new')=?"); a.append(q["status"])
    if q.get("min_cvss"): w.append("i.cvss>=?"); a.append(float(q["min_cvss"]))
    if q.get("kev") == "1": w.append("i.kev=1")
    if q.get("watch") == "1": w.append("wl_match(i.key, i.title, i.summary)=1")
    if q.get("noted") == "1": w.append("(n.note<>'' OR n.prompt<>'')")
    if q.get("days"): w.append("i.first_seen>=?"); a.append((datetime.now(timezone.utc) - timedelta(days=int(q["days"]))).isoformat())
    sort = {"cvss": "i.cvss DESC", "seen": "i.first_seen DESC"}.get(q.get("sort"), "i.published DESC")
    where = " AND ".join(w)
    sql = f"""SELECT i.*, wl_match(i.key, i.title, i.summary) watch, COALESCE(n.note,'') note, COALESCE(n.prompt,'') prompt, COALESCE(n.status,'new') status
              FROM items i LEFT JOIN notes n ON n.key=i.key WHERE {where} ORDER BY {sort} LIMIT ? OFFSET ?"""
    with db() as c:
        rows = [dict(r) for r in c.execute(sql, a + [limit, offset])]
        tot = c.execute(f"SELECT COUNT(*) FROM items i LEFT JOIN notes n ON n.key=i.key WHERE {where}", a).fetchone()[0]
    return rows, tot

@app.route("/api/items")
def items():
    rows, tot = query_items(request.args, int(request.args.get("limit", 100)), int(request.args.get("offset", 0)))
    return jsonify(items=rows, total=tot)

def to_md(rows):
    L = [f"# Schwachstellen-Export", "", f"Erstellt: {datetime.now().strftime('%d.%m.%Y %H:%M')} · {len(rows)} Einträge", ""]
    for r in rows:
        links = json.loads(r.get("links") or "{}")
        L += [f"## {r['cve'] or r['key']} – {(r['title'] or '').splitlines()[0][:150] if r['title'] else ''}", ""]
        L += [f"- **CVSS:** {r['cvss'] or '–'}", f"- **KEV (aktiv ausgenutzt):** {'ja' if r['kev'] else 'nein'}",
              f"- **Watchlist-Treffer:** {'ja' if r.get('watch') else 'nein'}", f"- **Status:** {r['status']}",
              f"- **Veröffentlicht:** {(r['published'] or '')[:16].replace('T', ' ')}",
              "- **Quellen:** " + ", ".join(f"[{k}]({v})" if v else k for k, v in links.items()), ""]
        if r["summary"]: L += ["**Beschreibung**", "", r["summary"], ""]
        if r["note"]: L += ["**Notiz**", "", r["note"], ""]
        if r["prompt"]: L += ["**Prompt**", "", "```", r["prompt"], "```", ""]
        L += ["---", ""]
    return "\n".join(L)

@app.route("/api/export", methods=["POST"])
def export():
    d = request.json or {}
    rows, _ = query_items(d.get("filters") or {}, min(int(d.get("limit", 500)), 2000), 0, d.get("keys") or None)
    return Response(to_md(rows), mimetype="text/markdown",
        headers={"Content-Disposition": f"attachment; filename=vulnwatch-{datetime.now().strftime('%Y%m%d-%H%M')}.md"})

@app.route("/api/item", methods=["POST"])
def save():
    d = request.json
    with db() as c:
        c.execute("""INSERT INTO notes(key,note,prompt,status,updated) VALUES(?,?,?,?,?)
          ON CONFLICT(key) DO UPDATE SET note=excluded.note, prompt=excluded.prompt, status=excluded.status, updated=excluded.updated""",
          (d["key"], d.get("note", ""), d.get("prompt", ""), d.get("status", "new"), now()))
    return jsonify(ok=1)

@app.route("/api/sources", methods=["GET", "POST"])
def sources():
    if request.method == "POST":
        d = request.json
        with db() as c: c.execute("UPDATE src SET enabled=? WHERE name=?", (1 if d["enabled"] else 0, d["name"]))
    with db() as c: return jsonify([dict(r) for r in c.execute("SELECT * FROM src ORDER BY name")])

@app.route("/api/refresh", methods=["POST"])
def refresh():
    threading.Thread(target=run_all, daemon=True).start(); return jsonify(ok=1)

@app.route("/api/default_prompt", methods=["GET", "POST"])
def dp():
    if request.method == "POST": setmeta("default_prompt", request.json.get("v", ""))
    return jsonify(v=getmeta("default_prompt", "Analysiere diese Schwachstelle: Betrifft sie meinen Stack (Debian/DietPi, Docker, Portainer, FHEM, Plesk, ESP32)? Wie dringend ist sie, und was sind konkrete Gegenmaßnahmen?"))

@app.route("/api/watchlist", methods=["GET", "POST"])
def watchlist():
    if request.method == "POST":
        setmeta("watchlist", request.json.get("v", "")); build_wl(request.json.get("v", ""))
    return jsonify(v=getmeta("watchlist", DEFAULT_WL))

@app.route("/api/config", methods=["GET", "POST"])
def config():
    if request.method == "POST":
        for k, v in (request.json or {}).items():
            if k in DEFCFG and v != "••••":
                setmeta("cfg_" + k, str(int(v) if isinstance(v, bool) else v))
    out = {k: cfg(k) for k in DEFCFG}
    for k in SECRETS: out[k] = "••••" if out[k] else ""
    return jsonify(out)

@app.route("/api/custom", methods=["POST"])
def custom_add():
    d = request.json or {}
    name, url = "★ " + (d.get("name") or "").strip().lstrip("★ "), (d.get("url") or "").strip()
    if len(name) < 3 or not url.startswith(("http://", "https://")): return jsonify(error="Name und http(s)-URL nötig"), 400
    with db() as c:
        c.execute("INSERT OR REPLACE INTO custom VALUES(?,?)", (name, url))
        c.execute("INSERT OR IGNORE INTO src(name) VALUES(?)", (name,))
    threading.Thread(target=run_source, args=(name,), daemon=True).start()
    return jsonify(ok=1, name=name)

@app.route("/api/custom/delete", methods=["POST"])
def custom_del():
    n = request.json.get("name")
    with db() as c:
        c.execute("DELETE FROM custom WHERE name=?", (n,)); c.execute("DELETE FROM src WHERE name=?", (n,))
    return jsonify(ok=1)

@app.route("/api/source_run", methods=["POST"])
def source_run():
    threading.Thread(target=run_source, args=(request.json["name"],), daemon=True).start(); return jsonify(ok=1)

@app.route("/api/admin/<act>", methods=["GET", "POST"])
def admin(act):
    d = request.json if request.method == "POST" and request.is_json else {}
    if act == "stats":
        with db() as c:
            return jsonify(items=c.execute("SELECT COUNT(*) FROM items").fetchone()[0],
                notes=c.execute("SELECT COUNT(*) FROM notes WHERE note<>'' OR prompt<>''").fetchone()[0],
                kev=c.execute("SELECT COUNT(*) FROM items WHERE kev=1").fetchone()[0],
                db_kb=os.path.getsize(DB) // 1024, nvd_last=getmeta("nvd_last", "–"))
    if act == "test_tg": return jsonify(result=tg("✅ VulnWatch Testnachricht"))
    if act == "cleanup": return jsonify(deleted=cleanup(int(d.get("days", 90))))
    if act == "backfill":
        setmeta("nvd_last", (datetime.now(timezone.utc) - timedelta(hours=min(int(d.get("hours", 24)), 2900))).isoformat(timespec="milliseconds"))
        threading.Thread(target=run_source, args=("NVD",), daemon=True).start(); return jsonify(ok=1)
    if act == "backup":
        import tempfile
        from flask import send_file
        tmp = os.path.join(tempfile.gettempdir(), "vulnwatch-backup.db")
        src, dst = sqlite3.connect(DB), sqlite3.connect(tmp); src.backup(dst); dst.close(); src.close()
        return send_file(tmp, as_attachment=True, download_name=f"vulnwatch-{datetime.now().strftime('%Y%m%d')}.db")
    return jsonify(error="unbekannt"), 404

@app.route("/health")
def health(): return "ok"

init()
build_wl(getmeta("watchlist", DEFAULT_WL))
if os.getenv("DISABLE_SCHEDULER") != "1":
    threading.Thread(target=loop, daemon=True).start()

