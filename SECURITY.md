# Security policy

SentinelAI runs as a privileged service and changes firewall rules, so we take reports seriously.

## Reporting a vulnerability

Please **don't open a public issue** for a security problem. Report it privately through GitHub instead: on this repository's **Security** tab, choose **Report a vulnerability**.

Please include:
- what's affected (agent, CLI or installer) and the commit or version
- steps to reproduce, or a proof of concept
- the impact you expect

You'll get an acknowledgement within 7 days. After a fix ships, we'll credit you unless you'd rather stay anonymous.

## Scope

These are in scope:
- bypasses of the rule engine that let a known attack class through
- ways to make the agent ban the wrong IP, such as header spoofing or Cloudflare IP confusion
- privilege escalation through the installer, the `sentinel` group or the sudo rule
- leaks of API keys or log content

Issues in third-party AI providers are out of scope.
