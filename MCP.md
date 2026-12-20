# MCP-Server (intern)

Der MCP-Server liest dieselbe SQLite-Datenbank wie die Web-App und stellt sie KI-Clients per **Streamable HTTP** bereit.

- Endpoint: `http://SERVER:8056/mcp`
- Health: `http://SERVER:8056/health` (ohne Auth)
- Auth: `Authorization: Bearer <MCP_TOKEN>` (Fallback: `APP_TOKEN`)
- Start: laeuft als zweiter Service `vulnwatch-mcp` in der `docker-compose.yml`

## Tools

| Tool | Zweck |
|---|---|
| `search_vulnerabilities` | Freitext, Quelle, CVSS, KEV, Watchlist, Status, Zeitraum, Sortierung |
| `recent_vulnerabilities` | Neu entdeckte Eintraege (Standard: 24 h, CVSS >= 7, nur Watchlist) |
| `get_vulnerability` | Vollstaendiger Eintrag inkl. Quellen-Links, Notiz, Prompt |
| `list_kev` | Aktiv ausgenutzte Schwachstellen (CISA KEV) |
| `get_stats` | Zaehler und Status-Verteilung |
| `list_sources` | Quellen mit Status des letzten Abrufs |
| `get_watchlist` | Aktuelle Produkt-Schluesselwoerter |
| `set_note` | Notiz, Prompt und Status zu einem Eintrag setzen (einziges schreibendes Tool) |
| `export_markdown` | CVE-IDs als Markdown exportieren |

## Client-Konfiguration

Beispiel fuer Clients mit Remote-MCP-Unterstuetzung (Streamable HTTP):

```json
{
  "mcpServers": {
    "vulnwatch": {
      "url": "http://SERVER:8056/mcp",
      "headers": { "Authorization": "Bearer <MCP_TOKEN>" }
    }
  }
}
```

Clients ohne Header-Unterstuetzung koennen ueber `mcp-remote` angebunden werden:

```bash
npx mcp-remote http://SERVER:8056/mcp --header "Authorization: Bearer <MCP_TOKEN>"
```

## Sicherheit

- Ohne Token startet der Server nicht (Ausnahme: `MCP_ALLOW_NO_AUTH=1`, nicht empfohlen).
- Nur im internen Netz, per VPN oder hinter einem Reverse-Proxy mit HTTPS betreiben.
- `set_note` kann Notizen ueberschreiben; die Datenbank hat sonst keine Schreibzugriffe durch den MCP-Server.
