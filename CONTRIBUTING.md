# Contributing

Thanks for helping make SentinelAI better.

## Setup

```bash
git clone https://github.com/3bkry/proactive-security.git
cd proactive-security
npm install
npm run build
npm test
```

## Guidelines

- **One change per pull request,** with a clear description of what it does and why.
- **New detection rules need tests.** Add a test to `apps/agent/test/rules.test.ts` with at least one log line that should match and one that shouldn't. False positives ban real users, so they matter as much as misses.
- **No secrets in commits.** Real API keys, bot tokens and real attacker logs don't belong in the repo. Use documentation IPs such as `203.0.113.0/24` in tests.
- **Keep the agent working offline.** AI features must stay optional. When AI fails, the agent has to fall back to the rule engine.
- Run `npm run build` and `npm test` before you open the pull request. CI runs both.

## Reporting bugs

Open an issue with your distro, Node.js version, the log line involved (with the IPs masked) and what you expected to happen. Report security problems privately, as described in [SECURITY.md](SECURITY.md).
