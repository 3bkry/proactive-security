# Roadmap

SentinelAI began as a Python prototype (`legacy_python_agent/`) and is now a TypeScript monorepo. This page tracks what's built and what's next.

## Done

- **Agent core:**
  - log watcher with tailing, and yields to the event loop during large reads
  - parsers for nginx, Apache, syslog and PM2
  - SQLite event store
- **Detection:**
  - OWASP Top 10:2025 rule engine (injection, XSS, SSTI, SSRF, path traversal, Log4Shell, Spring4Shell, webshells, WordPress abuse, scanner fingerprints)
  - threat score per IP that decays over time
  - rate limiting and endpoint-scan detection
  - real client IPs resolved behind Cloudflare
- **Response:**
  - `iptables` bans and temporary blocks that escalate on repeat offences
  - IP whitelist and full unban path
- **AI (optional):**
  - Gemini, Claude, OpenAI or Zhipu for triage, forensic enrichment and incident summaries
  - cache of repeated log patterns
  - five-minute fallback to rules-only mode on any provider error
- **Alerts:** Telegram bot with inline Ban and Unban buttons, `/status`, `/stats` and a paginated `/banned`.
- **Tooling:**
  - `sentinelctl` CLI with a setup wizard, and a one-line installer with a systemd service
  - test suite for the rule engine and AI reply parsing, run in CI on every push

## Next

- [ ] More tests: threat scoring, the rate limiter and the blocker (with a fake firewall)
- [ ] Offline anomaly detection: a statistical baseline per server, as an alternative to AI
- [ ] Local GeoIP (MaxMind) instead of a cloud lookup
- [ ] Email and webhook alerts alongside Telegram
- [ ] `nftables` and `ufw` backends
- [ ] `.deb` and `.rpm` packages
- [ ] Schema validation for the config file
