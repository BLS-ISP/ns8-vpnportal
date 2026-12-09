# Changelog

All notable changes to **VPN Portal (`ns8-vpnportal`)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.6] - 2026-12-09

### Security
- **Controller Base Image Migration (`python:3.12-alpine3.25`) & Multi-Stage Hardening:** Migrated `container/Containerfile` from `python:3.12-slim-bookworm` (Debian 12) to a minimal two-stage `python:3.12-alpine3.25` build with `apk upgrade --no-cache`, eliminating all Debian 12 Bookworm OS CVEs (including unfixable CRITICAL `CVE-2023-45853` in `zlib1g` and `CVE-2025-7458` in `libsqlite3-0`/`sqlite3`, plus 57 fixable Debian/pip CVEs).
- **Zero Packaging Tooling in Runtime Container:** Installed Python dependencies in an isolated builder virtualenv using `pip>=26.2.0` and stripped `pip`, `ensurepip`, `setuptools`, and `wheel` completely from the final runtime image, while removing unused OS packages (`sqlite3` CLI, `iptables`, `kmod`).
- **Automated CI Trivy Security Gate & Runtime Smoke Test:** Added in-container runtime verification (`wg`, `openvpn`, `iproute2`, `nftables`, `sysctl`, SQLite DB init, OpenVPN config rendering, `nft` ruleset generation, absence of `pip`) and an automated Trivy CVE scan gate (failing on any fixable `CRITICAL` or `HIGH` vulnerability) to `.github/workflows/build-images.yml`.

### Changed
- **Dependency & Builder Updates:** Updated minimum Python dependency floors in `container/requirements.txt` (`fastapi>=0.115.0`, `uvicorn>=0.34.0`, `pydantic>=2.10.0`, `cryptography>=44.0.0`), updated root `Containerfile` Stage 2 builder to `alpine:3.25`, and added a defensive `podman image exists` / `podman pull` safeguard in `imageroot/update-module.d/10setup` prior to systemd unit restart with `--pull=missing`.

## [1.0.5] - 2026-12-09

### Added
- **Transparent App Icon & Branding Assets:** Added a transparent `256x256` RGBA app icon (`ui/public/logo.png` and `ui/src/assets/module_default_logo.png`), a multi-size `ui/public/favicon.ico`, and sidebar/header logo branding across the Cockpit Admin UI and Self-Service Portal.
- **Automated GitHub Releases & SemVer Tag Publishing:** Updated `.github/workflows/build-images.yml` (and `.github/workflows/test.yml`) to trigger on both pure SemVer tags (`X.Y.Z`, `X.Y.Z-*`) and legacy `v*` tags, automatically creating a GitHub Release with extracted changelog notes (falling back to `--generate-notes`) so `NethServer/ns8-apps` receives an accurate `released_at` timestamp.
- **Dependabot Automation & NS8 Catalog Guardrails:** Added weekly `.github/dependabot.yml` updates covering `github-actions`, `npm` (`/ui`), `pip` (`/container`), and `docker` (`/` and `/container`), plus `[NS8-CATALOG-1]`–`[NS8-CATALOG-4]` checks in `tests/verify_ns8_rules.py`.

### Changed
- **`NethServer/ns8-apps` 9/9 Catalog Compliance:** Replaced the invalid `network` category in `ui/public/metadata.json` with the official NS8 `system_administration` category, expanded catalog descriptions to multilingual `en`, `de`, `it`, `fr`, and `es`, and replaced the truncated `LICENSE` with the full verbatim 674-line GNU GPL v3.0 text so GitHub SPDX detection reports `GPL-3.0`.
- **Webpack 5 Asset & Chunk Optimization:** Configured Webpack 5 `asset/resource` in `ui/vue.config.js` to guarantee `/ui/img/*logo*png` is always emitted as a standalone file (preventing base64 inlining) and restored Webpack chunk splitting for leaner UI bundles.

### Fixed
- **NS8 Global Search (`CTRL+SHIFT+F`) Integration:** Migrated `ui/public/shortcuts.json` from legacy `i18nKey`/`keywords` keys and leading-slash paths to the official NS8 Global Search schema (`name`, `description`, `tags` per locale with relative `path`), and enabled parent keyboard shortcut forwarding via `configureKeyboardShortcuts`.

## [1.0.4] - 2026-11-20

### Fixed
- **NS8 RBAC Authorization for User Domain Binding:** Replaced `ldapproxy@node:accountconsumer` with `cluster:accountconsumer` in `Containerfile` (`org.nethserver.authorizations`) so `agent.bind_user_domains(...)` is permitted to invoke `cluster/bind-user-domains` on `cluster-leader` without failing with `403 Forbidden`.
- **Automated NS8 Audit Enforcement:** Updated `tests/verify_ns8_rules.py` (`[NS8-RULE-4]`) to require `cluster:accountconsumer` and explicitly reject `ldapproxy@node:accountconsumer`.

## [1.0.3] - 2026-11-20

### Added
- **Bilingual UI Language Switcher (`EN | DE`) in Cockpit & Portal:** Both the NS8 Cockpit Admin UI (`ui/src/App.vue`) and the End-User Self-Service Portal (`container/app/portal_static/`) now default to **English (`EN`)** with a persistent `EN | DE` switcher in the top header.
- **Missing User-Domain Warnings & Single-Domain Auto-Selection:** Added prominent inline warning banners (`NsInlineNotification`) with quick-navigation actions on **Status**, **Users & Devices**, and **Settings** whenever no NS8 AD/LDAP user domain is assigned yet, plus automatic pre-selection when exactly one NS8 user domain exists on initial setup.

### Fixed
- **Asynchronous `ns8-ldapproxy` Port Allocation Race:** `vpn_helpers.build_ldap_config()` now polls fresh `Ldapproxy` instances briefly when `get_domain()` returns `None` immediately after `agent.bind_user_domains()`, and falls back safely to `lp.domains` metadata when unbound.
- **Self-Healing Manual Sync (`sync-users`):** `imageroot/actions/sync-users/20sync` automatically refreshes `state/secrets/ldap.json` if `USER_DOMAIN` is configured in the module environment.
- **Carbon `NsComboBox` Typed-Filter Edge Case:** Typing a matching domain name into the user-domain selector without clicking the dropdown option now resolves the selected domain cleanly on save.

## [1.0.2] - 2026-11-20

### Fixed
- **Linux Kernel `nf_tables` `postrouting` Hook Compatibility:** Removed `iifname` match from the `type nat hook postrouting` masquerade rule in `container/app/firewall.py` (`oifname != "<iface>" oifname != "lo" ip saddr <cidr> masquerade`), fixing `EOPNOTSUPP` kernel rejections on Debian 12 / Linux 6.1+ and adding `sudo nft -c -f -` bytecode verification in GitHub Actions CI.
- **Immediate Controller Startup on Module Creation:** Added `imageroot/actions/create-module/80start_services` and resilient error handling around `startup_reconcile()` in `container/app/main.py` so `state/run/admin.sock` is always bound immediately after `add-module`.

## [1.0.1] - 2026-11-20

### Changed
- **Module Image Renamed to `vpnportal` (`ghcr.io/bls-isp/vpnportal`):** Avoids an undocumented NethServer 8 Core collision where `add-module` writes the Redis STRING key `node/<id>/default_instance/<image_id>`, and naming any module `vpn` causes `get-cluster-status/50read` (`rdb.scan_iter('node/*/vpn')` -> `hgetall`) to fail with `redis.exceptions.ResponseError: WRONGTYPE`.
- **Automated Regression Guard:** Added `[NS8-RULE-6]` in `tests/verify_ns8_rules.py` forbidding bare `/vpn` module image basenames.

## [1.0.0] - 2026-11-20

### Added
- **WireGuard Roadwarrior VPN & NS8 AD/OpenLDAP Lifecycle Sync:** Dedicated `wg-<module_id>` interface, live `ns8-ldapproxy` user/group sync (`Samba AD` nested groups & `OpenLDAP RFC2307`), instant peer eviction on account disable/expiry, fail-safe preservation on transient LDAP outages, Split-Tunnel vs. Full-Tunnel `nftables` enforcement, optional static client VPN IPs (`assigned_ip`), and strict NS8 cluster `wg0` (`55820/udp`, `10.5.4.0/24`) isolation.
- **Traefik End-User Self-Service Web Portal & TOTP 2FA:** Strictly isolated `127.0.0.1:${TCP_PORT}` portal behind `ns8-traefik` with live AD/LDAP authentication, rate limiting, CSRF/CSP hardening, `disabled`/`optional`/`required` TOTP 2FA policies, Cockpit helpdesk 2FA reset, QR code & `.conf`/`.ovpn` downloads, and interactive OS setup guides (Windows, macOS, iOS, Android, Linux).
- **OpenVPN 2.6 Dual-Stack Server & Site-to-Site Coupling:** Integrated OpenVPN fallback (`tun-<module_id>`, IPv4 + IPv6/DS-Lite `tcp6-server`/`udp6`, external WAN port remapping `ovpn_public_port`, `tls-crypt` + AES-256-GCM encrypted ECDSA P-256 PKI + live AD/LDAP + TOTP check) and WireGuard Site-to-Site branch office tunnels.
- **NS8 Cockpit Admin UI, Compliance Audit Log & Restic Backup/Restore:** Full Vue 2 + Carbon UI (`Status`, `Users & Devices`, `Site-to-Site`, `Audit Log` with CSV export, `Settings`, `About`), online SQLite Restic backup/restore/clone hooks, and live NS8 VM smoke test (`tests/ns8_smoke_test.sh`).
