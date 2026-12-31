# Security policy

## Supported versions

Varys has no numbered releases yet. Security fixes go to the `main` branch only: update with
`git pull`, then `docker compose up -d --build`.

## Reporting a vulnerability

Please do not describe a vulnerability in a public issue.

1. If the repository's **Security** tab shows **Report a vulnerability**, use it: the report stays private.
2. Otherwise, open an issue that only asks for a private contact, **without any detail** of the problem.

In the private report, include:

- the commit you tested (`git rev-parse HEAD`) and how it was started (profiles, `docker-compose.lan.yml`);
- the steps to reproduce, and the role needed: no account, viewer, admin or auditor link;
- what an attacker gains.

Remove real IP addresses, evidence records, passwords and tokens from logs and screenshots.
Test only on your own installation.

## Scope

In scope: the backend, the frontend and its nginx configuration, the Compose files and the Wazuh
policies. Ways to change stored evidence without the integrity check noticing, or to start a scan
outside the allowed ranges, are especially useful to know about.

Out of scope:

- `lab/` and the `demo` profile, whose machines and passwords are weak on purpose;
- the self-signed certificate warning on first start;
- vulnerabilities in Wazuh, nmap or another dependency: report those to their own project, unless
  the problem comes from how Varys uses them.

## Running it safely

- Create the admin account right after the first start: until then, anyone who can reach the page can.
- Keep the web port on a trusted network, and replace the self-signed certificate (see the README).
- Turn on *Verify TLS* for the Wazuh API once it has a trusted certificate; it is off by default.
- Protect the data volume and its backups: they hold the token signing key (unless `SECRET_KEY` is
  set), the evidence, and the Wazuh, SMTP and Telegram credentials saved in Settings.

The protections in place, and where each one is implemented, are listed in
[`docs/security-checklist.md`](docs/security-checklist.md).
