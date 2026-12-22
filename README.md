# README

**NOT FOR PRODUCTION USE**

This project is a personal learning exercise and should not be used in a production environment. It is intended for educational purposes only and may contain bugs, security vulnerabilities, or other issues that make it unsuitable for real-world use.

**Project Overview**

This project is an exploration in making a small basic Security Information and Event Management (SIEM) system, designed to collect, monitor, and analyze security-related data from various sources, providing real-time insights and alerts for potential security threats.

**Disclaimer**

By using this project, you acknowledge that you understand it is not intended for production use and may cause unintended consequences. Use at your own risk.

**Searching**

Events are searched with a small query language, for example
`data.src_ip = "10.0.0.5" and data.alert.severity <= 2`. See
[docs/query-syntax.md](docs/query-syntax.md) for the full syntax.

**Rules and alerts**

A rule is a saved query that the backend runs on a schedule; when it
matches, it raises an alert to acknowledge and close. Rules can be tried
against stored events before they're saved. See [docs/rules.md](docs/rules.md).

**Running**

Every request needs an `X-API-Key` header matching `MINI_SIEM_API_KEY`. Without it set, the API refuses all requests.

```bash
export MINI_SIEM_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uv run mini-siem                      # API on port 8000
uv run mini-siem-users create alice   # create a login for the web frontend
uv run python examples/seed_demo.py   # optional: load demo events
```

`mini-siem-users` also has `list`, `passwd`, `disable`, `enable` and `delete`. Changing a password, disabling or deleting an account logs that user out everywhere.

Sending events (`POST /events`, `POST /sources`) needs only the API key, so collectors and scripts can use it. Everything that shows or changes data also needs a user token: `POST /auth/login` returns one, valid for 8 hours, to send as `Authorization: Bearer <token>`. After 5 failed logins for one username, or 20 from one address, within 15 minutes, further attempts get `429` with a `Retry-After` header. These counters reset when the backend restarts.
