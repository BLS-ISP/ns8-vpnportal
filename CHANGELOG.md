# Changelog

All notable changes to **VPN Portal (`ns8-vpnportal`)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
