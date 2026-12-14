# AGENTS.md — Penalis Login

Repository instructions for AI agents working in this repository.

## Overview
- **Role:** Internal/public WordPress plugin that replaces `/wp-login.php` with a configurable login slug, enforces brute-force / IP / proxy-aware protections, logs login activity, brands the login screen, and hardens legacy auth surfaces (XML-RPC & Application Passwords disabled by default).
- **Language convention:** Use **English** across all UI copy, code, comments, tests, and documentation.
- **PHP standard:** `declare(strict_types=1);` with PSR-4-style `PenalisLogin\` namespace under `src/`, enforced by `phpcs.xml.dist` (Profile B: PSR-4 + WordPress security/escaping/DB checks).

## Architecture
- `penalis-login.php` — Plugin bootstrap, constants (`PENALIS_LOGIN_VERSION`, `PENALIS_LOGIN_BASENAME`), and `PenalisLogin\` autoloader
- `src/Plugin.php` — Service wiring & hook registration
- `src/ClientIpResolver.php` — Trusted-proxy-aware client IP resolution (walks `X-Forwarded-For` right-to-left)
- `src/SecurityHandler.php` — `wp-login.php` / `/wp-admin/` gating, XML-RPC & Application Passwords disablement
- `src/RewriteHandler.php` & `src/UrlFilter.php` — Custom login slug routing (`DONOTCACHEPAGE` + `nocache_headers()`) and URL filtering
- `src/LoginAttemptLimiter.php`, `src/IpAccessControl.php`, `src/LoginNotifier.php` — Rate limiting, IP rules, and email alerts
- `src/Api/LoginSlugEndpoint.php` — Nginx `auth_request` endpoint (`Cache-Control: no-store, private`)
- `src/Admin/` & `src/Database/` — Settings tabs, WP Dashboard security widget, and DB repositories
- `src/Helpers.php` — Environment/request guards, filterable dashboard redirect URL (`penalis_login_dashboard_url`), and filterable `wp-admin` role check (`penalis_login_wp_admin_roles`)
- `tests/run-tests.php` — Standalone PHP CLI unit tests

## Verification Gates
```bash
composer check
find . -name '*.php' -not -path './vendor/*' -print0 | xargs -0 -n1 php -l
bash -n scripts/deploy-release.sh
```
