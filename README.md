<p align="center">
  <img src="ui/public/logo.png" alt="VPN Portal Logo" width="96" height="96" />
</p>

<h1 align="center">VPN Portal (<code>ns8-vpnportal</code>) — WireGuard, OpenVPN Dual-Stack, TOTP Self-Service Portal & Site-to-Site for NethServer 8</h1>

<p align="center">
  <a href="https://github.com/BLS-ISP/ns8-vpnportal/actions/workflows/test.yml"><img src="https://github.com/BLS-ISP/ns8-vpnportal/actions/workflows/test.yml/badge.svg" alt="Test & NS8 Audit" /></a>
  <a href="https://github.com/BLS-ISP/ns8-vpnportal/actions/workflows/build-images.yml"><img src="https://github.com/BLS-ISP/ns8-vpnportal/actions/workflows/build-images.yml/badge.svg" alt="Build Images" /></a>
  <a href="https://github.com/BLS-ISP/ns8-vpnportal/releases"><img src="https://img.shields.io/github/v/release/BLS-ISP/ns8-vpnportal?label=release" alt="Latest Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg" alt="License: GPL-3.0-or-later" /></a>
</p>

**VPN Portal** (`ns8-vpnportal`) is a standalone, production-ready **NethServer 8 (NS8)** rootful module that combines high-speed **WireGuard** roadwarrior connectivity, an **OpenVPN 2.6 IPv4/IPv6 Dual-Stack TCP/UDP fallback server** for restrictive guest and hotel networks, **WireGuard Site-to-Site branch office coupling**, and a **Traefik-integrated End-User Self-Service Web Portal with TOTP 2FA** — directly bound to NS8's central user directories (**Samba Active Directory** and **OpenLDAP** via `ns8-ldapproxy`).

---

## Table of Contents

- [Why VPN Portal?](#why-vpn-portal)
- [Key Features](#key-features)
- [Screenshots](#screenshots)
- [Architecture Overview](#architecture-overview)
- [Installation & Updates](#installation--updates)
  - [Option A: NS8 Software Center (Recommended)](#option-a-ns8-software-center-recommended)
  - [Option B: NS8 Command Line (`add-module` / `update-module`)](#option-b-ns8-command-line-add-module--update-module)
- [Quick-Start Configuration & Router Port Forwarding](#quick-start-configuration--router-port-forwarding)
- [Multi-Language Support (`EN` / `DE`)](#multi-language-support-en--de)
- [NS8 Action & CLI Reference (`api-cli`)](#ns8-action--cli-reference-api-cli)
- [Backup, Restore & Clone](#backup-restore--clone)
- [Building Images & Running Tests](#building-images--running-tests)
- [Troubleshooting](#troubleshooting)
- [Architecture & Design Decisions](#architecture--design-decisions)
- [Data Privacy & Terms](#data-privacy--terms)
- [License](#license)

---

## Why VPN Portal?

Small and medium-sized organizations frequently run NethServer 8 behind standard ISP/SOHO routers (such as FRITZ!Box, Speedport, or OPNsense via port forwarding) or directly on cloud VPS nodes without a dedicated external VPN appliance. Generic standalone VPN containers are decoupled from NS8's account providers, forcing IT teams to maintain accounts twice and leaving VPN profiles active after an employee's Active Directory account is disabled. In addition, UDP-only WireGuard is often blocked on hotel, hospital, conference, and captive-portal Wi-Fi networks.

**VPN Portal** solves these operational gaps natively inside NethServer 8:

1. **Live Directory Lifecycle & Instant Session Eviction:** Binds directly to NS8 user domains (`cluster:accountconsumer` + `ns8-ldapproxy`). Disabling, expiring, deleting, or removing a user from the authorized VPN group immediately removes their WireGuard peers from the Linux kernel and terminates active OpenVPN sessions.
2. **Zero-Ticket Employee Onboarding:** Authorized employees sign in to an HTTPS Self-Service Web Portal behind `ns8-traefik` using their corporate AD/LDAP credentials (protected by optional or mandatory TOTP 2FA) to manage devices within their quota, scan mobile QR codes, download `.conf` / `.ovpn` files, and follow interactive OS setup guides.
3. **Dual-Protocol & DS-Lite Resilience:** High-throughput WireGuard (`UDP`) for daily work alongside an optional OpenVPN 2.6 server (`TCP` or `UDP`, Dual-Stack IPv4/IPv6 for DS-Lite fiber/cable links, and external WAN port remapping such as `443/tcp -> 1194/tcp`) when UDP is blocked.

---

## Key Features

### Identity, Access & Lifecycle (`ns8-ldapproxy`)
- **Native NS8 Account Provider Integration:** Supports **Samba Active Directory (`ad`)** (including nested group resolution via `LDAP_MATCHING_RULE_IN_CHAIN` `1.2.840.113556.1.4.1941`, `userAccountControl` disabled bitmask `0x0002`, and Windows FILETIME `accountExpires`) and **OpenLDAP (`rfc2307`)** (`posixGroup`, `groupOfNames`, `groupOfUniqueNames`, `pwdAccountLockedTime`, `shadowExpire`).
- **Immediate Kernel & Daemon Revocation:** Deauthorized users have active WireGuard peers removed immediately via `wg set <iface> peer <pubkey> remove` and active OpenVPN sessions killed over `openvpn-mgmt.sock` (`kill <username>`).
- **Fail-Safe Outage Handling:** Transient LDAP/AD timeouts or restarts log a warning and preserve existing active VPN tunnels instead of causing mass disconnects.
- **Guardrails & Self-Healing:** Auto-selects the domain on initial setup when a single NS8 user domain exists, displays prominent inline warnings on **Status**, **Users & Devices**, and **Settings** if no user domain is assigned yet, and polls asynchronous `ns8-ldapproxy` port allocation cleanly.

### Networking, Routing & NS8 Cluster Safety
- **Zero Collision with NS8 Cluster VPN (`wg0`):** Provisions dedicated per-instance interfaces (`wg-<module_id>` on default `51820/udp`, `10.199.0.0/24` and `tun-<module_id>` on default `1194/tcp`, `10.199.1.0/24`) and actively validates against NS8's internal cluster WireGuard (`wg0`, `55820/udp`, `10.5.4.0/24`), `ns8-traefik` (`80/tcp`, `443/tcp`), host routes, and bound ports.
- **Server-Side Split-Tunnel vs. Full-Tunnel Enforcement:** Atomic per-instance `nftables` rules (`table inet ns8_vpn_<module_id>`) enforce allowed destination CIDRs on the server so client-side edits to `AllowedIPs` cannot reach unauthorized LAN subnets, `wg0`, or host-local control ports (`6379/tcp` Redis).
- **PPPoE / VDSL / NAT Ready:** Built-in TCP MSS clamping (`1380` default MTU for PPPoE/DSL/mobile links) and optional SNAT masquerading (`oifname != "<iface>"`) so internal LAN servers behind consumer routers reply without configuring static return routes.
- **Automatic IPAM & Optional Static Admin IPs:** Automatic `/32` pool allocation for self-service devices, plus optional static tunnel IP assignment (`assigned_ip`, e.g. `10.199.0.10`) for administrators or jump hosts requiring fixed firewall rules.

### End-User Self-Service Portal & Two-Factor Authentication
- **Strict Privilege Separation:** NS8 Cockpit actions communicate exclusively over a root-only (`0600`) Unix Domain Socket (`state/run/admin.sock`). The Traefik-facing HTTP server (`127.0.0.1:${TCP_PORT}`) serves **only** the end-user portal and never mounts `/api/v1/admin/*`.
- **Hardened Web Security:** Strict `Content-Security-Policy` (zero external CDNs, zero `innerHTML` sinks), `HttpOnly; SameSite=Lax` HMAC-SHA256 session cookies, `X-Requested-With: NS8VPNPortal` CSRF enforcement, and sliding-window login rate limiting (`5` failed attempts per `300s` per IP and per username).
- **Flexible TOTP 2FA Policies:** Configurable per instance as `disabled`, `optional` (user self-enrollment), or `required` (mandatory 2FA enrollment gate before creating or downloading any VPN profile), plus one-click helpdesk 2FA reset in NS8 Cockpit.
- **Interactive OS Setup Guides:** Built-in 4-step instructions and official client links for **Windows, macOS, iOS (iPhone/iPad), Android, and Linux**.

### OpenVPN Dual-Stack Fallback & Site-to-Site Coupling
- **Three-Layer OpenVPN Authentication:** Combines a 2048-bit `tls-crypt` pre-shared key, mutual TLS (`ECDSA P-256` CA/server/client PKI encrypted at rest in SQLite), and live AD/LDAP password (+ optional 6-digit TOTP suffix) verification via `--auth-user-pass-verify ... via-file`.
- **IPv6 / DS-Lite Dual-Stack:** Automatically detects Dual-Stack Linux hosts and binds `proto tcp6-server` / `proto udp6` (gracefully falling back to `tcp-server` / `udp` on IPv4-only nodes).
- **External Router Port Remapping (`ovpn_public_port`):** Run OpenVPN locally on `1194/tcp` (coexisting cleanly with `ns8-traefik` on `443/tcp`) while exporting `.ovpn` client files targeting external WAN port `443/tcp` forwarded on an upstream router.
- **WireGuard Site-to-Site Tunnels:** Couple branch office gateways (FRITZ!Box FRITZ!OS 7.50+ WireGuard LAN-LAN, OPNsense, Linux routers) with automatic kernel route management and ready-to-import router `.conf` files.
- **Compliance Audit Log:** Tamper-evident, bounded (`10,000` entries) SQLite audit log in NS8 Cockpit with category filters (`Security & Auth`, `Devices & 2FA`, `AD/LDAP Sync`, `Config & Site-to-Site`) and RFC-4180 UTF-8 CSV export.

---

## Screenshots

| Cockpit — Status Overview | Cockpit — Users & Devices |
|---|---|
| ![Cockpit Status Overview](docs/screenshots/screen1.png)<br>*Live KPI counters, WireGuard & OpenVPN Dual-Stack status, Self-Service Portal badge, and AD/LDAP sync* | ![Cockpit Users and Devices](docs/screenshots/screen2.png)<br>*AD-synced users, WireGuard devices, static admin IP (`10.199.0.10`), TOTP 2FA status, and QR/config actions* |
| **Cockpit — Settings** | **End-User Self-Service Portal** |
| ![Cockpit Settings](docs/screenshots/screen3.png)<br>*NS8 AD/LDAP domain & group binding, public WireGuard endpoint, and automatic router port-forwarding hints* | ![End-User Self-Service Portal](docs/screenshots/screen4.png)<br>*Employee dashboard with mandatory TOTP 2FA, WireGuard QR/config profiles, OpenVPN `.ovpn` fallback download, and OS setup guides* |

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph Clients["Remote Users & Branch Offices"]
        WG_CLIENT["WireGuard Client (UDP 51820)"]
        OVPN_CLIENT["OpenVPN Client (Dual-Stack TCP/UDP, e.g. WAN 443)"]
        PORTAL_USER["Web Browser (HTTPS Self-Service Portal)"]
        BRANCH_GW["Branch Router (Site-to-Site WireGuard)"]
    end

    subgraph Host["NethServer 8 Node (Rootful Module: /var/lib/nethserver/vpnportal1)"]
        TRAEFIK["ns8-traefik (HTTPS + Let's Encrypt)"]
        FIREWALLD["firewalld (node:fwadm + isolated zone ns8vpn-vpnpo1)"]
        LDAPPROXY["ns8-ldapproxy (Samba AD / OpenLDAP)"]
        WG_CLUSTER["NS8 Cluster wg0 (55820/udp, 10.5.4.0/24 - Strictly Isolated)"]

        subgraph Container["vpnportal1 Container (--network=host, CAP_NET_ADMIN, CAP_NET_RAW)"]
            WG_IF["wg-vpnportal1 (WireGuard Roadwarrior & S2S)"]
            TUN_IF["tun-vpnportal1 (OpenVPN 2.6 Dual-Stack Server)"]
            NFT["nftables: table inet ns8_vpn_vpnportal1"]
            PORTAL_API["portal_api.py (127.0.0.1:TCP_PORT - Portal Only)"]
            ADMIN_API["admin_api.py (Unix Socket state/run/admin.sock 0600)"]
            SQLITE[("SQLite WAL: vpn.db + AES-256-GCM Secrets")]
        end

        COCKPIT["NS8 Cockpit Admin UI (Vue 2 + Carbon, EN/DE)"]
    end

    WG_CLIENT --> FIREWALLD --> WG_IF
    BRANCH_GW --> FIREWALLD --> WG_IF
    OVPN_CLIENT --> FIREWALLD --> TUN_IF
    PORTAL_USER --> TRAEFIK --> PORTAL_API
    COCKPIT --> ADMIN_API
    PORTAL_API --> LDAPPROXY
    TUN_IF --> ADMIN_API --> LDAPPROXY
    ADMIN_API --> SQLITE
    WG_IF --> NFT
    TUN_IF --> NFT
```

---

## Installation & Updates

### Option A: NS8 Software Center (Recommended)

1. In the **NethServer 8 Cluster Admin UI**, navigate to **Settings → Software repositories → Add repository**:
   - **Name:** `bls-isp`
   - **URL:** `https://raw.githubusercontent.com/BLS-ISP/ns8-nethforge/repomd/ns8/updates/`
2. Open **Software Center**, search for **VPN Portal**, and click **Install**.
3. Future releases can be applied with one click directly from **Software Center → Updates**.

### Option B: NS8 Command Line (`add-module` / `update-module`)

Connect to the NethServer 8 leader node as `root`.

> **Debian 12 PATH Note:** Always switch to `root` with `su -` (including the hyphen) rather than plain `su` so `/usr/local/sbin` (`add-module`, `remove-module`, `redis-cli`) and `/usr/local/bin` (`api-cli`) are included in `PATH`.

```bash
su -

# Install VPN Portal on node 1
add-module ghcr.io/bls-isp/vpnportal:1.0.6 1

# Update an existing instance (e.g. vpnportal1) to a new release
api-cli run update-module --data '{
  "module_url": "ghcr.io/bls-isp/vpnportal:1.0.6",
  "instances": ["vpnportal1"],
  "force": true
}'

# Remove an instance completely (only when decommissioning)
remove-module --no-preserve vpnportal1
```

---

## Quick-Start Configuration & Router Port Forwarding

After installation, open **Applications → VPN Portal → Settings** in NS8 Cockpit:

1. **User Management (NS8 AD / OpenLDAP):**
   - Select your NS8 **User Domain** (automatically pre-selected if your cluster has a single domain).
   - Optionally select an **Authorized VPN Group** (e.g. `vpn-users`). Leaving the group empty authorizes all active non-system users in the selected domain.
2. **Public VPN Endpoint:**
   - Enter your external FQDN, DDNS hostname, or static WAN IP (e.g. `vpn.company.example`) and the WireGuard UDP port (default `51820`).
3. **Network, Tunnel Mode & DNS:**
   - Select **Split-Tunnel** (routes only specified internal CIDRs such as `192.168.178.0/24` through the VPN) or **Full-Tunnel** (`0.0.0.0/0`).
   - Add your internal DNS server IP (for example your NS8 Samba AD Domain Controller IP) and DNS search domain so internal hostnames resolve over the tunnel.
4. **End-User Self-Service Portal (Optional):**
   - Enable the portal, enter a dedicated FQDN (e.g. `vpn-portal.company.example`), optionally enable **Let's Encrypt**, and choose your **TOTP 2FA policy** (`optional`, `required`, or `disabled`).
5. **OpenVPN Fallback Server (Optional):**
   - Enable OpenVPN (`TCP` recommended, local port `1194`) when employees connect from networks that block UDP.
6. Click **Save configuration** — `configure-module` binds the user domain, opens node firewall ports via `node:fwadm`, configures the Traefik route, reconciles WireGuard/OpenVPN/`nftables`, and runs the initial AD/LDAP sync.

### Upstream Router Port Forwarding Summary

If your NethServer 8 node sits behind a NAT router (e.g. FRITZ!Box), forward the required ports to your NS8 node's LAN IP:

| Service | External WAN Port | NS8 Node Target Port | When Needed |
|---|---|---|---|
| **WireGuard VPN** | `51820/udp` *(or configured `wg_port`)* | `<NS8-LAN-IP>:51820/udp` | Always (WireGuard roadwarrior & Site-to-Site) |
| **Self-Service Portal & Let's Encrypt** | `80/tcp`, `443/tcp` | `<NS8-LAN-IP>:80/tcp`, `443/tcp` | When publishing the Traefik Self-Service Portal externally |
| **OpenVPN Fallback (Same Port)** | `1194/tcp` *(or `udp`)* | `<NS8-LAN-IP>:1194/tcp` | Standard OpenVPN fallback |
| **OpenVPN Fallback via WAN TCP 443** | `443/tcp` *(dedicated WAN IP or router port mapping)* | `<NS8-LAN-IP>:1194/tcp` | Set `ovpn_port = 1194` and `ovpn_public_port = 443` when `ns8-traefik` is not using WAN `443/tcp` |

> **OpenVPN + 2FA Login Format:** When *Require 6-digit TOTP code on connect* (`ovpn_totp_required`) is enabled, users enter their corporate AD/LDAP password immediately followed by their current 6-digit Authenticator code without spaces: `<Password><6-digit-TOTP>`.

---

## Multi-Language Support (`EN` / `DE`)

Both user interfaces include full bilingual localization (**English** and **German**):

- **Cockpit Admin UI (`ui/`):** Powered by `vue-i18n` with **509 matching translation keys** in `ui/public/i18n/en/translation.json` and `ui/public/i18n/de/translation.json` (verified in CI by `tests/verify_ns8_rules.py`). Defaults to **English (`EN`)** and provides a persistent **`EN | DE`** toggle in the top-right instance header. Additional NS8 locale files (`ui/public/i18n/<lang>/translation.json`) are dynamically loaded if added.
- **End-User Self-Service Portal (`container/app/portal_static/`):** Defaults to **English (`EN`)** (`<html lang="en">`) with an **`EN | DE`** toggle in the top navigation bar, translating all views, error messages, 2FA wizards, and OS setup guides live without reloading.

---

## NS8 Action & CLI Reference (`api-cli`)

All 22 NS8 module actions validate inputs and outputs against Draft-07 JSON Schemas (`imageroot/actions/*/validate-*.json`):

| Action | Description |
|---|---|
| `get-configuration` | Return active VPN configuration, live connection counters, detected host LAN CIDR, and cluster `wg0` info |
| `configure-module` | Validate settings, persist environment, bind NS8 user domain, configure firewalld/Traefik, and reconcile services |
| `list-user-domains` | List NS8 user domains registered in `ns8-ldapproxy` with schema (`ad`/`rfc2307`) and suggested DNS search domain |
| `list-domain-groups` | Query security/POSIX groups from the selected AD/LDAP domain |
| `sync-users` | Self-heal `ldap.json` if needed and trigger an immediate AD/LDAP user & group lifecycle sync |
| `list-peers` | List synchronized directory users, WireGuard devices, live handshakes, and transfer counters |
| `create-peer` | Provision a WireGuard device for a user (supports optional static `assigned_ip`) |
| `get-peer-config` | Retrieve `.conf` profile text and SVG QR code data URI for a WireGuard device |
| `toggle-peer` | Lock or unlock an individual WireGuard device immediately |
| `revoke-peer` | Permanently revoke a WireGuard device and release its tunnel IP |
| `reset-user-totp` | Reset a user's TOTP 2FA secret (IT helpdesk phone-loss recovery) |
| `get-user-ovpn` | Generate or retrieve a user's `.ovpn` client profile |
| `list-s2s-tunnels` | List configured WireGuard Site-to-Site branch office tunnels and live status |
| `create-s2s-tunnel` | Create a Site-to-Site tunnel (auto-generated or external public key) and export router `.conf` |
| `get-s2s-config` | Retrieve the router `.conf` bundle for an existing Site-to-Site tunnel |
| `toggle-s2s-tunnel` | Enable or disable a Site-to-Site tunnel and its kernel routes |
| `delete-s2s-tunnel` | Delete a Site-to-Site tunnel, WireGuard peer, and kernel routes |
| `list-audit-logs` | Query compliance & security audit log entries (filterable by `limit`, `event_type`, `username`) |
| `create-module` / `destroy-module` / `restore-module` / `clone-module` | Standard NS8 instance lifecycle actions |

### Common `api-cli` Examples

```bash
# Read current configuration & live connection summary
api-cli run module/vpnportal1/get-configuration --data '{}'

# Trigger an immediate AD/LDAP user & group synchronization
api-cli run module/vpnportal1/sync-users --data '{}'

# Provision a WireGuard device with a static VPN IP
api-cli run module/vpnportal1/create-peer --data '{
  "username": "jdoe",
  "device_name": "Admin-Laptop",
  "assigned_ip": "10.199.0.10"
}'

# Reset a user's TOTP 2FA secret (helpdesk recovery)
api-cli run module/vpnportal1/reset-user-totp --data '{"username": "jdoe"}'

# Create a Site-to-Site WireGuard branch tunnel (e.g. FRITZ!Box LAN-LAN)
api-cli run module/vpnportal1/create-s2s-tunnel --data '{
  "name": "Branch-Munich",
  "remote_cidrs": ["192.168.20.0/24"],
  "remote_endpoint": "munich-gw.company.example:51820"
}'

# Query the latest 100 audit log events
api-cli run module/vpnportal1/list-audit-logs --data '{"limit": 100}'
```

---

## Backup, Restore & Clone

`ns8-vpnportal` integrates natively with NethServer 8's Restic backup engine:

- **Pre-Backup Hook (`imageroot/bin/module-dump-state`):** Runs an online transactional SQLite `.backup` snapshot into `state/backup/vpn.db.bak` without interrupting active VPN tunnels.
- **Included State (`imageroot/etc/state-include.conf`):** Archives `environment`, `backup/vpn.db.bak`, and `secrets` (`master.key`, `desired_config.json`, `ldap.json`).
- **Restore (`restore-module`):** Restores all encrypted server keys, client WireGuard peers, TOTP 2FA secrets, OpenVPN X.509 PKI certificates, and Site-to-Site tunnels, re-binds the NS8 user domain, and re-applies firewall/Traefik rules — **no employee or branch router needs to re-import VPN profiles** after a node migration.
- **Clone (`clone-module`):** Intentionally wipes cloned cryptographic keys and peer records, allocates collision-free ports and subnets, and disables the portal vhost until reconfigured so cloned instances never collide with production.

---

## Building Images & Running Tests

### Build Container Images Locally

```bash
REPOBASE=ghcr.io/bls-isp IMAGETAG=1.0.6 ./build-images.sh
```

Produces both OCI images required by NS8:
1. `ghcr.io/bls-isp/vpn-controller:<tag>` (`container/Containerfile` — Python 3.12 runtime with `wireguard-tools`, `openvpn`, `iproute2`, `nftables`)
2. `ghcr.io/bls-isp/vpnportal:<tag>` (`Containerfile` — NS8 module image containing `/imageroot` and compiled `/ui`)

### Run Automated Test & Audit Suite

```bash
# 1. Python unit & integration suite (55 tests: Crypto, IPAM, WG, nftables, LDAP, Portal, TOTP, OVPN, S2S, 30 JSON Schemas)
pytest -v

# 2. NS8 architecture, RBAC labels, systemd, zero-CRLF, and de/en i18n key parity audit (509 keys)
python tests/verify_ns8_rules.py

# 3. Self-Service Portal JavaScript syntax check
node --check container/app/portal_static/app.js

# 4. Cockpit UI ESLint & production build (Vue 2 + Carbon)
cd ui && npm ci && npm run lint && npm run build
```

### Live NethServer 8 VM Smoke Test

On a dedicated **NethServer 8 (Rocky Linux 9 / Debian 12)** test VM, run as `root` (`su -`):

```bash
# Full end-to-end build, install, configure, static-IP peer, nftables/wg0 verification, backup check & teardown
bash tests/ns8_smoke_test.sh --cleanup
```

---

## Troubleshooting

| Symptom | Cause | Solution |
|---|---|---|
| `bash: add-module: command not found` or `remove-module: command not found` on Debian 12 | Logged in with `su` instead of `su -`, omitting `/usr/local/sbin` from `PATH`. | Run `su -` (with hyphen) or invoke `/usr/local/sbin/add-module` / `/usr/local/sbin/remove-module`. |
| Warning banner: *"No AD/LDAP user domain configured"* / Sync skipped | No NS8 user domain (Samba AD / OpenLDAP) has been selected and saved in **Settings** yet. | Ensure Samba AD or OpenLDAP is configured under NS8 **Domains and users**, then select the domain in **VPN Portal → Settings → User Management** and click **Save configuration**. |
| `403 Forbidden` on `bind_user_domains` *(instances installed prior to `v1.0.4`)* | Older image lacked `cluster:accountconsumer` in `org.nethserver.authorizations`. | Update the instance to `>= 1.0.4` via Software Center or `api-cli run update-module` (`update-module` refreshes Redis RBAC grants automatically). |
| Clients connect to WireGuard (`handshake` visible) but cannot reach internal LAN hosts | Upstream LAN router lacks a return route when NAT is disabled, or internal CIDR is missing in Split-Tunnel list. | Keep **Enable NAT / Masquerading toward internal LAN** enabled in **Settings → Advanced**, and ensure the target LAN CIDR (e.g. `192.168.178.0/24`) is listed under **Allowed internal networks**. |

---

## Architecture & Design Decisions

Detailed architectural rationales, security boundaries, and NS8 platform constraints (including why the module image is named `vpnportal` to avoid NS8 Core's `node/*/vpn` Redis `WRONGTYPE` scan collision, RBAC role requirements, `admin.sock` isolation, and `nftables` hook rules) are documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and release history is tracked in [CHANGELOG.md](CHANGELOG.md).

---

## Data Privacy & Terms

**VPN Portal** (`ns8-vpnportal`) runs 100% self-hosted on your own NethServer 8 infrastructure with zero external telemetry, zero cloud dependencies, and zero third-party CDN requests. All WireGuard private keys, preshared keys, OpenVPN X.509 PKI keys, and TOTP secrets are encrypted at rest (`AES-256-GCM`) on your server under your control. Provided "as is" without warranty under the `GPL-3.0-or-later` license.

---

## License

Copyright (C) 2026 BLS-ISP and contributors.

This program is free software: you can redistribute it and/or modify it under the terms of the [GNU General Public License as published by the Free Software Foundation](LICENSE), either version 3 of the License, or (at your option) any later version (`GPL-3.0-or-later`).
