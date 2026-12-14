# AGENTS.md — Penalis Login

Orientation for AI agents working on **Penalis Login**. Follow the workspace `AGENTS.md` for local/production environments and release authorization rules.

---

## 1. Overview & Language Convention

- **Role:** Security and custom login WordPress plugin that replaces `/wp-login.php` with a configurable slug, enforces brute-force / IP / trusted-proxy protections, logs login activity, brands the login screen, and disables legacy auth surfaces (XML-RPC & Application Passwords) by default.
- **Language convention:** Use **English** across all user-facing UI copy (`wp-admin`, login errors, alert emails), code, comments, tests, and documentation.
- **PHP standard:** `declare(strict_types=1);` with PSR-4-style `PenalisLogin\` namespace under `src/`, enforced by `phpcs.xml.dist` (Profile B: PSR-4 + WordPress security, escaping, escaping/DB checks, and `[...]` short arrays).

---

## 2. Architecture & File Map

- `penalis-login.php` — Plugin bootstrap, constants (`PENALIS_LOGIN_VERSION`, `PENALIS_LOGIN_BASENAME`), and `PenalisLogin\` PSR-4 autoloader
- `uninstall.php` — Opt-in data deletion on plugin uninstall (`penalis_login_delete_on_uninstall`)
- `src/Plugin.php` — Service wiring & hook registration
- `src/Helpers.php` — Environment/request guards, option readers, slug validation, and cross-plugin role/dashboard helpers
- `src/ClientIpResolver.php` — Trusted-proxy-aware client IP resolution (validates `REMOTE_ADDR` against IP/CIDR allowlist before walking `X-Forwarded-For` right-to-left)
- `src/SecurityHandler.php` — `wp-login.php` / `/wp-admin/` gating, XML-RPC & Application Passwords disablement
- `src/RewriteHandler.php` & `src/UrlFilter.php` — Custom login slug routing and WordPress auth URL filtering
- `src/LoginBranding.php` — Custom login screen styles, dark mode, and brand icon
- `src/LoginAttemptLimiter.php`, `src/IpAccessControl.php`, `src/LoginNotifier.php` — Rate limiting, IP rules, and email alerts
- `src/ActivityLogger.php` & `src/ActivityPruner.php` — Login activity recorder & daily retention cron
- `src/Api/LoginSlugEndpoint.php` — Nginx `auth_request` endpoint (`penalis-login/v1/is-login-slug`)
- `src/Admin/` & `src/Database/` — Tabbed settings (`GeneralTab`, `ProtectionTab`, `ActivityTab`), WP Dashboard security widget, and DB schema/repositories
- `tests/run-tests.php` — Standalone PHP CLI unit tests
- `scripts/deploy-release.sh` — Atomic VPS release deployment script

---

## 3. Cross-Plugin Integration Contracts

Keep sibling-plugin boundaries decoupled through these filters and error codes:
- `penalis_dashboard_login_in_progress` *(filter, bool)* — Set by frontend dashboard login flows so `ActivityLogger` attributes attempts to `dashboard`.
- `penalis_staff_only_login` *(`WP_Error` code)* — Returned when non-staff accounts try authenticating via `wp-login.php` or the custom login slug instead of `/dashboard/`.
- `penalis_login_dashboard_url` *(filter, string)* — Filters redirect destination from `Helpers::getDashboardUrl()` for non-staff sessions (defaults to `Penalis_Dashboard::dashboard_url()` when active, else `home_url( '/dashboard/' )`).
- `penalis_login_wp_admin_roles` *(filter, string[])* — Filters roles permitted into `wp-admin` via `Helpers::canAccessWpAdmin()` (default: `['administrator', 'editor', 'author']`).

---

## 4. Security & Runtime Invariants

- **Trusted proxy anti-spoofing:** Never trust `X-Forwarded-For`, `CF-Connecting-IP`, or `X-Real-IP` unless `REMOTE_ADDR` matches a configured entry in `trusted_proxies`.
- **Legacy auth hardening:** Keep XML-RPC (`xmlrpc_enabled`, `xmlrpc_methods`) and Application Passwords (`wp_is_application_passwords_available`) disabled by default without breaking REST cookie/nonce auth or `admin-ajax.php`.
- **Cache bypass:** `RewriteHandler` (`DONOTCACHEPAGE` + `nocache_headers()`) and `LoginSlugEndpoint` (`DONOTCACHEPAGE` + `Cache-Control: no-store, private`) must never be cached by full-page caches or reverse proxies.
- **Anti-lockout & WP-login protection:** Authenticated `wp-admin`-capable users keep direct access; unauthenticated `wp-login.php` redirects must not leak the custom login slug in `Location` headers.
- **Opt-in uninstall:** `uninstall.php` deletes settings, transients, cron hooks, and custom tables only when `penalis_login_delete_on_uninstall` is enabled.

---

## 5. Verification Gates & Release Checklist

Run all checks from the plugin root before committing or tagging a release:

```bash
composer check
find . -name '*.php' -not -path './vendor/*' -print0 | xargs -0 -n1 php -l
bash -n scripts/deploy-release.sh
```

Release checklist (only when explicitly asked):
1. Keep semantic version aligned across `penalis-login.php` (`Version:` header and `PENALIS_LOGIN_VERSION`) and `readme.txt` (`Stable tag:` + `== Changelog ==`).
2. Never commit, push, or touch production unless explicitly requested.
