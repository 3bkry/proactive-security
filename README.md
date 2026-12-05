# SentinelAI: Proactive Security Agent

**SentinelAI is an open-source, self-hosted security agent for Linux servers.** It reads your server logs as they're written, spots attacks with a fast rule engine, can ask an AI model for a second opinion, and blocks attacking IPs with `iptables`. It alerts you on Telegram, where one tap bans or unbans.

[![CI](https://github.com/3bkry/proactive-security/actions/workflows/ci.yml/badge.svg)](https://github.com/3bkry/proactive-security/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

## Why

Small teams run production servers without a security team. Plenty of tools collect logs, but someone still has to read them. SentinelAI reads the logs, decides, and acts, and it keeps a human in the loop on Telegram.

- **Works offline.** The rule engine needs no API key and no cloud account. AI analysis is optional.
- **Doesn't block on a guess.** Each finding adds to a threat score per IP, and only rules marked `instant` (for example Log4Shell) block on a single hit.
- **Keeps your logs on your server.** Without an AI provider, nothing leaves the server. With one, only suspicious, truncated log lines are sent for analysis.

## Features

- **Log sources:** `syslog`, `auth.log`, nginx, Apache and PM2. You can add any file with `sentinelctl watch <file>`.
- **Rule engine mapped to the OWASP Top 10:2025:**
  - SQL, NoSQL and OS command injection, XSS, SSTI and SSRF
  - path traversal and probes for secret files (`.env`, `.git`)
  - Log4Shell and Spring4Shell
  - JWT and GraphQL abuse, XXE, webshells, cryptominers
  - WordPress brute force and XML-RPC abuse
  - scanner fingerprints
- **Rate limiting and scan detection:** catches endpoint scanning and request floods. It understands Cloudflare, so it bans the real client IP and not Cloudflare's.
- **Active defense:** bans with `iptables`, with temporary blocks that expire, an IP whitelist and a full unban path.
- **Optional AI analysis:** Google Gemini, **Anthropic Claude**, OpenAI or Zhipu GLM. The AI sorts out the ambiguous lines, adds forensic detail to confirmed hits, and writes incident summaries. Repeated log patterns are cached so they aren't billed twice.
- **Telegram bot:**
  - live alerts with 🚫 Ban and 🔓 Unban buttons
  - `/status`, `/stats` (AI usage and cost) and `/banned` (paginated)
- **`sentinelctl` CLI:** setup wizard, start and stop, manual bans, watching extra files.

## Install

The installer must run as root, because the agent manages `iptables`. Read it before you run it:

```bash
curl -fsSL https://raw.githubusercontent.com/3bkry/proactive-security/main/install.sh -o install.sh
less install.sh
sudo bash install.sh
```

Then run the setup wizard to pick an AI provider (or none), and to add your Telegram bot token and the files to watch:

```bash
sentinelctl setup
sentinelctl start
```

Requirements: Linux with `iptables`, and Node.js 18 or newer.

### What the installer changes

| What | Where |
|------|-------|
| Code | `/opt/sentinel-agent` |
| Config | `/etc/sentinel-agent/config.json` |
| Data and logs | `/var/lib/sentinel-agent`, `/var/log/sentinel-agent` |
| Service | `sentinel-agent.service` (systemd) |
| Group | `sentinel`; your user is added to it |
| Sudo rule | `/etc/sudoers.d/sentinel-ban` lets the `sentinel` group run `iptables` without a password, which active defense needs |

## Commands

| Command | What it does |
|---------|--------------|
| `sentinelctl setup` | Interactive setup: AI provider, API key, Telegram, files to watch |
| `sentinelctl start` / `stop` | Start or stop the agent |
| `sentinelctl ban <ip>` | Ban an IP by hand |
| `sentinelctl watch <file>` | Watch another log file |

## AI providers

AI is optional. If you choose **Offline**, the agent runs on the local rule engine only.

| Provider | Config keys | Default model |
|----------|-------------|---------------|
| Google Gemini | `GEMINI_API_KEY`, `GEMINI_MODEL` | `gemini-3-flash-preview` |
| Anthropic Claude | `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL` | `claude-opus-5-5` |
| OpenAI | `OPENAI_API_KEY`, `OPENAI_MODEL` | `gpt-4o` |
| Zhipu GLM | `ZHIPU_API_KEY`, `ZHIPU_MODEL` | `glm-4-plus` |

Set `AI_PROVIDER` to `gemini`, `anthropic`, `openai`, `zhipu` or `none`.

With Claude, log classification runs at low effort and forensic enrichment at medium effort. On models that support it, a request Claude declines is retried on a fallback model, which matters because real attack payloads can look alarming. If any provider errors or hits a rate limit, the agent pauses AI for five minutes and keeps protecting the server with the rule engine.

## How it works

```
log line ──► watcher ──► OWASP rule engine ──► threat score per IP ──► ban / temp block
                              │                        ▲
                              └──► AI (optional) ──────┘
                                       │
                                       └──► Telegram alert (Ban / Unban)
```

The repository is an npm workspaces monorepo:

| Package | What's in it |
|---------|--------------|
| `apps/agent` | The agent: watcher, rule engine, threat scoring, rate limiter, firewall, AI, Telegram |
| `packages/core` | Shared config, paths, types and the SQLite store |
| `packages/cli` | `sentinelctl` |
| `legacy_python_agent` | The first Python prototype. The TypeScript agent replaced it, and it's kept for reference. |

## Development

```bash
npm install
npm run build      # core, cli, agent
npm test           # rule engine and AI reply parsing tests
```

The tests use Node's built-in test runner through `tsx`, and need no API keys.

## Status and roadmap

This is a working beta. It runs on the maintainer's own production server, but there's no `.deb`/`.rpm` package yet. See [ROADMAP.md](ROADMAP.md) for what's done and what's next.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## Contributing

Pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
