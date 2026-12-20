<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=gradient&customColorList=12,20,24&height=190&section=header&text=hAI.VulnWatch&fontSize=60&fontColor=ffffff&animation=fadeIn&desc=Sicherheitsl%C3%BCcken%20sammeln%20%C2%B7%20filtern%20%C2%B7%20kommentieren%20%C2%B7%20exportieren&descSize=17&descAlignY=72" alt="hAI.VulnWatch Banner"/>

[![Build](https://github.com/jbkunama1/hAI.VulnWatch/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/jbkunama1/hAI.VulnWatch/actions/workflows/docker-publish.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-Web_App-000000?style=for-the-badge&logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-Datenbank-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![Docker](https://img.shields.io/badge/GHCR-Image-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![MCP](https://img.shields.io/badge/MCP-Server-7c3aed?style=for-the-badge)
![Telegram](https://img.shields.io/badge/Telegram-Alerts-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)

![Quellen](https://img.shields.io/badge/Quellen-23+-ff6b6b?style=flat-square)
![Plattformen](https://img.shields.io/badge/amd64-arm64-0ea5e9?style=flat-square)
![Self-hosted](https://img.shields.io/badge/Self--hosted-ja-8b5cf6?style=flat-square)
![Mobile](https://img.shields.io/badge/Mobile-optimiert-f59e0b?style=flat-square)
![Sprache](https://img.shields.io/badge/UI-Deutsch-ec4899?style=flat-square)
![Status](https://img.shields.io/badge/Status-Prototyp-06b6d4?style=flat-square)

**Ein Dashboard für alle neuen CVEs und Advisories – zusammengeführt, gefiltert auf *deine* Produkte, mit Notizen, KI-Prompts, Markdown-Export und MCP-Schnittstelle.**

</div>

---

## ✨ Features

| | Feature | Beschreibung |
|---|---|---|
| 🌐 | **23+ Quellen** | NVD, CISA KEV, GitHub Advisories, ENISA EUVD, cve.now, cve.bz, CERT-Bund, Debian, Ubuntu, MSRC, Cisco, Fortinet, Exploit-DB, ZDI u. v. m. |
| 🔗 | **Zusammenführung** | Mehrere Quellen zur selben CVE werden zu *einer* Zeile mit Quellen-Badges und Links |
| 🎯 | **Watchlist** | Eigene Produkte (docker, debian, plesk, esp32 …) → Markierung, Filter und gezielte Alerts |
| 📝 | **Notizen & Prompts** | Pro CVE Notiz, Prompt und Status (`new` · `important` · `done` · `ignored`) |
| 📋 | **Prompt-Kopieren** | Prompt + CVE-Daten + Notiz in einem Klick für deine KI |
| ⬇️ | **Markdown-Export** | Auswahl, `important`, „mit Notiz" oder aktuelle Filteransicht als `.md` |
| ➕ | **Eigene URLs** | Beliebige RSS-, Atom- oder JSON-Feeds ergänzen |
| 🔔 | **Telegram-Alerts** | Bei KEV oder CVSS ab Schwelle – optional nur bei Watchlist-Treffern |
| 🤖 | **MCP-Server** | KI-Clients fragen die Datenbank per Streamable HTTP ab (siehe [MCP.md](MCP.md)) |
| ⚙️ | **Admin-Menü** | Intervall, Keys, Quellen, Retention, Backup, NVD-Nachladen |
| 📱 | **Mobil nutzbar** | Responsive Oberfläche ohne Build-Step |

## 🧭 Architektur

```mermaid
flowchart LR
    subgraph Quellen["🌐 Quellen"]
        A1[NVD API 2.0]
        A2[CISA KEV]
        A3[GitHub Advisories]
        A4[ENISA EUVD]
        A5[RSS / Atom / JSON-Feeds]
        A6[★ Eigene URLs]
    end
    Quellen -->|alle X Min.| B[⚙️ Fetcher & Merge]
    B --> C[(🗄️ SQLite)]
    B -->|KEV / CVSS + Watchlist| D[🔔 Telegram]
    C --> E[🖥️ Web-UI :8055]
    C --> H[🤖 MCP-Server :8056]
    E --> F[📝 Notizen & Prompts]
    E --> G[⬇️ Markdown-Export]
    F --> C
    H -->|Bearer-Token| I[KI-Clients]
```

## 🚀 Schnellstart (fertiges Image von GHCR)

Das Image wird bei jedem Push auf `main` per GitHub Actions gebaut (`linux/amd64` und `linux/arm64`) und nach `ghcr.io/jbkunama1/hai.vulnwatch` veröffentlicht. Auf dem Server brauchst du nur zwei Dateien:

```bash
mkdir -p vulnwatch && cd vulnwatch
curl -fsSLO https://raw.githubusercontent.com/jbkunama1/hAI.VulnWatch/main/docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/jbkunama1/hAI.VulnWatch/main/.env.example -o .env
nano .env            # APP_TOKEN und MCP_TOKEN setzen!
docker compose up -d
```

➡️ Web-App: **http://SERVER:8055** (Basic Auth: beliebiger Benutzername, Passwort = `APP_TOKEN`)

➡️ MCP-Server: **http://SERVER:8056/mcp** (Header `Authorization: Bearer <MCP_TOKEN>`)

**Update:** `docker compose pull && docker compose up -d`

> 📦 Neue GHCR-Pakete sind standardmäßig privat. Stelle das Paket auf *Public* oder logge dich mit einem Token (`read:packages`) per `docker login ghcr.io` ein. Details in [INSTALL.md](INSTALL.md).

### 🔧 Konfiguration (`.env`)

| Variable | Standard | Bedeutung |
|---|---|---|
| `APP_TOKEN` | `change-me` | Passwort der Web-App (**unbedingt ändern**) |
| `MCP_TOKEN` | `change-me-mcp` | Bearer-Token des MCP-Servers (**unbedingt ändern**) |
| `WEB_PORT` / `MCP_HOST_PORT` | `8055` / `8056` | Host-Ports |
| `VULNWATCH_TAG` | `latest` | Image-Tag, z. B. ein Commit-SHA zum Festnageln |
| `INTERVAL_MIN` | `15` | Abrufintervall in Minuten |
| `NVD_API_KEY` | – | Kostenloser NVD-Key, höheres Rate-Limit |
| `GITHUB_TOKEN` | – | Höheres Limit für GitHub Advisories |
| `TG_TOKEN` / `TG_CHAT` | – | Telegram-Bot und Chat-ID für Alerts |
| `NOTIFY_CVSS` | `9.0` | Alert bei KEV oder CVSS ≥ Wert |
| `ALERT_ONLY_WATCHLIST` | `1` | Alerts nur bei Watchlist-Treffern |
| `WATCHLIST` | siehe `.env.example` | Start-Produktliste (später im Admin-Menü änderbar) |

> 💡 Die Werte aus der `.env` sind **Startwerte**. Was du im Admin-Menü speicherst, hat danach Vorrang. `APP_TOKEN` und `MCP_TOKEN` ändern sich nur über die `.env`.

## 🗺️ Quellen im Überblick

| Kategorie | Quellen |
|---|---|
| 🛰️ **APIs** | NVD · CISA KEV · GitHub Advisories · ENISA EUVD · cve.bz (JSON) |
| 📰 **CVE-Feeds** | cve.now · cve.bz (RSS) |
| 🏛️ **Behörden & Hersteller** | CISA · CERT-Bund (BSI) · Debian DSA · Ubuntu USN · Microsoft MSRC · Cisco PSIRT · Fortinet PSIRT |
| 💣 **Exploits & Datenbanken** | Exploit-DB · Zero Day Initiative · VulDB |
| 🗞️ **News & Blogs** | Heise Security · The Hacker News · BleepingComputer · Krebs on Security · Project Zero |
| 🐳 **Container** | Docker/moby Security Advisories |
| ★ **Eigene** | Beliebige Feed-URLs im Admin-Menü |

> ⚠️ Nicht jede Feed-URL ist dauerhaft stabil. Unter **⚙ Admin → Quellen** zeigt ein ✅/❌ den Status des letzten Abrufs. Eine kaputte Quelle stoppt die anderen nicht.

## 🖥️ Bedienung

1. **Liste filtern:** Suche, Quelle, Status, CVSS, Zeitraum, 🎯 Meine Produkte, KEV, „mit Notiz".
2. **Eintrag öffnen:** Klick auf die Zeile → Beschreibung, Notiz, Prompt, Status.
3. **Prompt verwenden:** „📋 Prompt + CVE kopieren" → in deine KI einfügen.
4. **Exportieren:** Einträge anhaken → „⬇ MD-Export".
5. **Verwalten:** „⚙ Admin" → Allgemein · Quellen · Eigene URLs · Wartung.

## 🤖 MCP-Server

Der MCP-Server läuft als zweiter Container und liest dieselbe Datenbank. Tools: `search_vulnerabilities`, `recent_vulnerabilities`, `get_vulnerability`, `list_kev`, `get_stats`, `list_sources`, `get_watchlist`, `set_note`, `export_markdown`. Einrichtung und Client-Konfiguration stehen in [MCP.md](MCP.md).

## 🗂️ Projektstruktur

```text
hAI.VulnWatch/
├── app.py                # Flask-App, Fetcher, Scheduler, API
├── mcp_server.py         # MCP-Server (Streamable HTTP, Bearer-Auth)
├── templates/
│   └── index.html        # Single-Page-UI
├── Dockerfile
├── docker-compose.yml    # nutzt das GHCR-Image und die .env
├── .env.example          # Vorlage für alle Einstellungen
├── requirements.txt
├── INSTALL.md · MCP.md
├── .github/workflows/
│   └── docker-publish.yml  # Build & Push nach GHCR (amd64/arm64)
└── data/                 # SQLite-DB (Volume, nicht committen)
```

## 🔐 Sicherheitshinweise

- 🔑 `APP_TOKEN` und `MCP_TOKEN` in der `.env` ändern (lange Zufallswerte, z. B. `openssl rand -hex 32`).
- 🌐 Web-App und MCP-Server nur im LAN, per VPN oder hinter HTTPS-Reverse-Proxy (z. B. Cloudflare Tunnel) betreiben. Cloud-KI-Clients blockieren private IPs; für sie ist eine öffentliche HTTPS-URL nötig, für lokale Clients nicht.
- 🙈 Die `.env` gehört nicht ins Repository (steht in der `.gitignore`).
- 💾 Backup der Datenbank direkt im Admin-Menü (Wartung).

## 🛣️ Roadmap

- [ ] OSV als zusätzliche Quelle
- [ ] Vollständiger CVE-List-Import von cve.org
- [ ] Mehrere Watchlists mit eigenen Alert-Regeln
- [ ] Healthcheck-Endpoint mit Quellen-Status (Prometheus/Uptime Kuma)

## 📄 Lizenz

Veröffentlicht unter der [MIT-Lizenz](LICENSE) · © 2026 Daniel Lienhard

<div align="center">

Gebaut mit ☕ und 🐳 · Teil der **hAI**-Projekte

<img src="https://capsule-render.vercel.app/api?type=waving&color=gradient&customColorList=12,20,24&height=100&section=footer" alt="Footer"/>

</div>
