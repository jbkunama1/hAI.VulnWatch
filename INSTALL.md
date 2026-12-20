# Installation (fertiges Image von GHCR)

Das Image wird bei jedem Push auf `main` per GitHub Actions gebaut (linux/amd64 und linux/arm64) und nach `ghcr.io/jbkunama1/hai.vulnwatch` veroeffentlicht. Auf dem Server brauchst du nur `docker-compose.yml` und `.env`.

```bash
mkdir -p /home/Scripts/vulnwatch && cd /home/Scripts/vulnwatch
curl -fsSLO https://raw.githubusercontent.com/jbkunama1/hAI.VulnWatch/main/docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/jbkunama1/hAI.VulnWatch/main/.env.example -o .env
nano .env            # APP_TOKEN und MCP_TOKEN setzen
docker compose up -d
```

- Web-App: `http://SERVER:8055`
- MCP-Server: `http://SERVER:8056/mcp` (siehe MCP.md)

## Update

```bash
docker compose pull && docker compose up -d
```

Ein bestimmter Stand laesst sich in `.env` mit `VULNWATCH_TAG=<commit-sha>` festnageln.

## Image privat?

Neue GHCR-Pakete sind standardmaessig privat. Entweder das Paket unter GitHub -> Profil -> Packages -> hai.vulnwatch -> Package settings -> Change visibility auf **Public** stellen oder auf dem Server einloggen:

```bash
echo <PAT mit read:packages> | docker login ghcr.io -u jbkunama1 --password-stdin
```

## Lokal selbst bauen

```bash
docker build -t ghcr.io/jbkunama1/hai.vulnwatch:latest .
```
