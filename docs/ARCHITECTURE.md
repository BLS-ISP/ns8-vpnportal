# Architecture & Design Decisions (`ns8-vpnportal`)

This document records the core architectural decisions, security boundaries, and NethServer 8 platform constraints behind **VPN Portal (`ns8-vpnportal`)** so maintainers and automated agents understand *why* specific patterns are enforced.

---

## ADR-001: Module Image Naming (`vpnportal`, Never Bare `vpn`)

- **Status:** Accepted (`v1.0.1`, enforced by `[NS8-RULE-6]` in `tests/verify_ns8_rules.py`)
- **Context:** During initial testing on NethServer 8, naming the module container image `ghcr.io/bls-isp/vpn` caused NS8's `get-cluster-status` action (`/var/lib/nethserver/cluster/actions/get-cluster-status/50read`) to crash with `redis.exceptions.ResponseError: WRONGTYPE`.
- **Root Cause in `ns8-core`:**
  1. When installing the first instance of `<image_id>` on node `<N>`, `add-module` writes a Redis **STRING** key `node/<N>/default_instance/<image_id>`.
  2. `get-cluster-status/50read` scans cluster WireGuard hashes via `rdb.scan_iter('node/*/vpn')` and executes `rdb.hgetall(key)` on every match.
  3. Because Redis `SCAN` glob `*` matches `/` characters, `node/1/default_instance/vpn` matches `node/*/vpn` and triggers `WRONGTYPE` on `HGETALL`.
- **Decision:** Name the module image **`vpnportal`** (`ghcr.io/bls-isp/vpnportal`, creating instances `vpnportal1`, `vpnportal2`, ...) while keeping the runtime controller image named `ghcr.io/bls-isp/vpn-controller`.

---

## ADR-002: Rootful Host-Network Container & NS8 RBAC Authorizations

- **Status:** Accepted (`v1.0.4`, enforced by `[NS8-RULE-3]` and `[NS8-RULE-4]`)
- **Context:** Creating and managing Linux kernel WireGuard (`wg-<id>`), OpenVPN TUN (`tun-<id>`), Site-to-Site kernel routes, and per-instance `nftables` forwarding/NAT chains requires `CAP_NET_ADMIN` and `CAP_NET_RAW` in the host network namespace.
- **Decision:**
  - Package the module with `org.nethserver.rootfull=1` and `org.nethserver.max-per-node=1`, supervised by `/etc/systemd/system/${MODULE_ID}.service` (`--network=host --cap-add=NET_ADMIN,NET_RAW --pull=missing`).
  - Declare exact least-privilege NS8 RBAC authorizations in `Containerfile`:
    - `traefik@node:routeadm` — register/remove the Self-Service Portal HTTPS route on the local node's `ns8-traefik` instance.
    - `cluster:accountconsumer` — invoke `agent.bind_user_domains(...)` (`cluster/bind-user-domains` on `cluster-leader`). *(Note: `ldapproxy@node:accountconsumer` does not exist in NS8 RBAC and results in `403 Forbidden`.)*
    - `node:fwadm` — open/close WireGuard and OpenVPN public ports on the host firewall via `agent.add_public_service` / `remove_public_service`.

---

## ADR-003: Dual-Listener Privilege Separation (`admin.sock` vs. `127.0.0.1:${TCP_PORT}`)

- **Status:** Accepted
- **Context:** The `vpn-controller` process serves both privileged NS8 administrative actions (triggered from Cockpit via root action scripts) and the public Traefik-proxied End-User Self-Service Portal. Mounting administrative endpoints on the TCP web server — even behind authentication — would expose cluster VPN management to potential HTTP routing or header-spoofing mistakes.
- **Decision:** Run two physically separate FastAPI/Uvicorn applications inside `container/app/main.py`:
  1. **Admin API (`admin_api.py`):** Bound exclusively to Unix Domain Socket `/var/lib/nethserver/${MODULE_ID}/state/run/admin.sock` with file mode `0600` (`root:root`). Reachable only by root NS8 action scripts and the root OpenVPN `--auth-user-pass-verify` hook.
  2. **Portal API (`portal_api.py`):** Bound to `127.0.0.1:${TCP_PORT}` for `ns8-traefik`. Exposes only `/api/v1/portal/*` and static portal assets; administrative routes are never registered on this router.

---

## ADR-004: Atomic Per-Instance `nftables` Isolation & Linux Hook Constraints

- **Status:** Accepted (`v1.0.2`)
- **Context:**
  - Roadwarrior clients control their own WireGuard/OpenVPN client configs and can locally alter `AllowedIPs = 0.0.0.0/0` to attempt reaching unauthorized subnets, NS8's internal cluster mesh (`wg0`, `55820/udp`, `10.5.4.0/24`), or host-local services such as NS8 Redis (`6379/tcp`).
  - Furthermore, Linux kernel `net/netfilter/nft_meta.c` rejects `iifname` expressions inside `type nat hook postrouting` chains with `EOPNOTSUPP` (`Operation not supported`).
- **Decision:**
  - Manage a dedicated atomic `table inet ns8_vpn_<safe_id>` via `nft -f -` (`add table` -> `flush table` -> populate chains in a single transaction), leaving `firewalld`'s own tables untouched and never placing VPN interfaces in `firewalld`'s `trusted` zone.
  - Explicitly drop traffic from VPN interfaces to `wg0`, `10.5.4.0/24` (or detected cluster CIDR), and TCP port `6379` in `input` and `forward` chains before any accept rules.
  - Enforce `split` vs. `full` tunnel destination CIDRs server-side in `chain forward`.
  - In `chain postrouting` (`type nat hook postrouting priority srcnat`), match VPN pool source CIDRs (`ip saddr <pool_cidr>`) combined with `oifname != "<vpn_iface>" oifname != "lo" masquerade` (never `iifname`), validated in CI with `sudo nft -c -f -`.

---

## ADR-005: `ns8-ldapproxy` Async Port-Binding & Fail-Safe Sync

- **Status:** Accepted (`v1.0.3`)
- **Context:**
  - When `agent.bind_user_domains([domain])` binds a domain for the first time on a node, NS8 publishes an asynchronous Redis event (`module-domain-changed`). Until `ns8-ldapproxy` finishes allocating `listen_port` in Redis, `Ldapproxy().get_domain(domain)` catches `KeyError: 'listen_port'` and returns `None`.
  - During production operation, Samba AD or OpenLDAP containers may briefly restart during backups or updates.
- **Decision:**
  - `vpn_helpers.build_ldap_config()` polls fresh `Ldapproxy()` instances for up to 6 seconds when `get_domain()` initially returns `None`, and `sync-users` self-heals `secrets/ldap.json` if `USER_DOMAIN` is set in the environment.
  - `LDAPSyncService.sync_now()` treats any socket/bind/protocol error against `ldapproxy` as a fail-safe `ldap_error`: active WireGuard peers and OpenVPN sessions remain untouched until directory connectivity returns, whereas explicit directory states (account disabled, expired, deleted, or removed from `vpn_group`) trigger immediate kernel/session eviction.

---

## ADR-006: At-Rest Secret Encryption & Online Restic Backup/Restore

- **Status:** Accepted
- **Context:** Storing WireGuard private keys, preshared keys, OpenVPN CA/server/client private keys, or user TOTP secrets in plaintext inside SQLite would expose sensitive cryptographic material if database files are inspected outside the module. Copying a live SQLite WAL database directly during Restic backups also risks inconsistent snapshots.
- **Decision:**
  - Generate a 32-byte key in `state/secrets/master.key` (`0600`) and encrypt all private keys, PSKs, PKI keys, and TOTP secrets with `AES-256-GCM` (unique 96-bit nonce per secret) before writing to `state/data/vpn.db`.
  - Run Python's `sqlite3.Connection.backup()` API in `imageroot/bin/module-dump-state` to create a consistent atomic snapshot (`state/backup/vpn.db.bak`) prior to Restic archiving, while `clone-module` wipes copied keys/DB so cloned instances always generate fresh identities.
