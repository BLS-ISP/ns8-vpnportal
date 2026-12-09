#!/usr/bin/env python3
"""Automated NethServer 8 (NS8) architectural & security rule audit for ns8-vpn."""

from __future__ import annotations

import ast
import json
import re
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

STANDARD_CATEGORIES = {
    "core",
    "development",
    "collaboration",
    "system_administration",
    "office",
    "documentation",
    "database",
    "storage",
    "monitoring",
    "web",
    "communication",
    "security",
    "multimedia",
}

REQUIRED_NS8_I18N_KEYS = {
    "action.list-installed-modules",
    "task.cannot_create_task",
    "error.cannot_retrieve_installed_modules",
    "error.cannot_retrieve_module_info",
}

BINARY_SUFFIXES = {
    ".pyc",
    ".pyo",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".db",
    ".sqlite",
}


def flatten_json_keys(obj: Any, prefix: str = "") -> set[str]:
    """Flatten nested JSON dictionary keys into dot-separated leaf paths."""
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            full_key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict) and v:
                keys.update(flatten_json_keys(v, full_key))
            else:
                keys.add(full_key)
    return keys


def iter_clean_files(base: Path) -> list[Path]:
    """Yield non-bytecode, non-cache files under `base`."""
    if not base.exists():
        return []
    files: list[Path] = []
    for p in sorted(base.rglob("*")):
        if not p.is_file():
            continue
        if (
            ".venv" in p.parts
            or ".git" in p.parts
            or "__pycache__" in p.parts
            or ".pytest_cache" in p.parts
            or "node_modules" in p.parts
            or "dist" in p.parts
        ):
            continue
        if p.suffix.lower() in BINARY_SUFFIXES:
            continue
        files.append(p)
    return files


def check_no_custom_get_status(errors: list[str]) -> None:
    get_status_path = REPO_ROOT / "imageroot" / "actions" / "get-status"
    if get_status_path.exists():
        errors.append(
            f"[NS8-RULE-1] Forbidden custom action exists: {get_status_path.relative_to(REPO_ROOT)} "
            "(NS8 core provides /usr/local/agent/actions/get-status/20read)."
        )


def check_dump_env_after_set_env(errors: list[str]) -> None:
    imageroot = REPO_ROOT / "imageroot"
    checked = 0
    for file_path in iter_clean_files(imageroot):
        text = file_path.read_text(encoding="utf-8", errors="replace")
        if "set_env" not in text:
            continue
        checked += 1
        rel = file_path.relative_to(REPO_ROOT)
        try:
            tree = ast.parse(text, filename=str(rel))
        except SyntaxError as exc:
            errors.append(f"[NS8-RULE-2] Python syntax error in {rel}: {exc}")
            continue

        set_env_lines: list[int] = []
        dump_env_lines: list[int] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == "set_env":
                    set_env_lines.append(node.lineno)
                elif node.func.attr == "dump_env":
                    dump_env_lines.append(node.lineno)

        if set_env_lines:
            if not dump_env_lines:
                errors.append(f"[NS8-RULE-2] {rel} calls agent.set_env() without calling agent.dump_env()!")
            elif max(dump_env_lines) < max(set_env_lines):
                errors.append(
                    f"[NS8-RULE-2] {rel} has agent.set_env() at line {max(set_env_lines)} "
                    f"after last agent.dump_env() at line {max(dump_env_lines)}!"
                )
    if checked == 0:
        errors.append("[NS8-RULE-2] Expected at least one imageroot action calling agent.set_env() + agent.dump_env().")


def check_systemd_units(errors: list[str]) -> None:
    imageroot = REPO_ROOT / "imageroot"
    service_files = [p for p in iter_clean_files(imageroot) if p.suffix == ".service"]
    if not service_files:
        errors.append("[NS8-RULE-3] Missing systemd unit file in imageroot/ (expected imageroot/vpn-controller.service).")
        return

    for svc in service_files:
        rel = svc.relative_to(REPO_ROOT)
        content = svc.read_text(encoding="utf-8", errors="replace")
        if "--pull=always" in content:
            errors.append(f"[NS8-RULE-3] Forbidden '--pull=always' found in {rel} (must use '--pull=missing').")
        if "--pull=missing" not in content:
            errors.append(f"[NS8-RULE-3] Missing '--pull=missing' in {rel}.")
        if "EnvironmentFile=/var/lib/nethserver/%N/state/environment" not in content:
            errors.append(f"[NS8-RULE-3] Missing rootful EnvironmentFile=/var/lib/nethserver/%N/state/environment in {rel}.")


def check_containerfile_and_lifecycle(errors: list[str]) -> None:
    cfile = REPO_ROOT / "Containerfile"
    if not cfile.is_file():
        errors.append("[NS8-RULE-4] Missing root Containerfile.")
    else:
        content = cfile.read_text(encoding="utf-8", errors="replace")
        required_tokens = [
            "org.nethserver.rootfull=1",
            "org.nethserver.max-per-node=1",
            "org.nethserver.tcp-ports-demand=1",
            "traefik@node:routeadm",
            "cluster:accountconsumer",
            "node:fwadm",
            "org.nethserver.min-core",
            "/imageroot/actions/*/[0-9]*",
        ]
        for token in required_tokens:
            if token not in content:
                errors.append(f"[NS8-RULE-4] Root Containerfile missing required label/token: {token}")
        if "ldapproxy@node:accountconsumer" in content:
            errors.append(
                "[NS8-RULE-4] Invalid authorization 'ldapproxy@node:accountconsumer' in Containerfile "
                "(must be 'cluster:accountconsumer' so agent.bind_user_domains is permitted on cluster-leader)."
            )
        _, _, scratch_stage = content.rpartition("FROM scratch")
        if "ENTRYPOINT" not in scratch_stage:
            errors.append(
                "[NS8-RULE-4] Root Containerfile final 'FROM scratch' stage missing ENTRYPOINT "
                "(required by NS8 'podman create' during extract-image)."
            )

    required_paths = [
        "imageroot/vpn-controller.service",
        "imageroot/update-module.d/10setup",
        "imageroot/etc/state-include.conf",
        "imageroot/bin/module-dump-state",
        "imageroot/bin/module-cleanup-state",
        "imageroot/actions/create-module/10setup",
        "imageroot/actions/create-module/20initialize",
        "imageroot/actions/configure-module/01hostname-validation",
        "imageroot/actions/configure-module/10validate",
        "imageroot/actions/configure-module/20configure",
        "imageroot/actions/configure-module/80start_services",
        "imageroot/actions/get-configuration/10get",
        "imageroot/actions/list-user-domains/10list",
        "imageroot/actions/list-domain-groups/10list",
        "imageroot/actions/list-peers/10list",
        "imageroot/actions/create-peer/20create",
        "imageroot/actions/get-peer-config/10get",
        "imageroot/actions/toggle-peer/20toggle",
        "imageroot/actions/revoke-peer/20revoke",
        "imageroot/actions/sync-users/20sync",
        "imageroot/actions/reset-user-totp/20reset",
        "imageroot/actions/get-user-ovpn/10get",
        "imageroot/actions/list-s2s-tunnels/10list",
        "imageroot/actions/create-s2s-tunnel/20create",
        "imageroot/actions/get-s2s-config/10get",
        "imageroot/actions/toggle-s2s-tunnel/20toggle",
        "imageroot/actions/delete-s2s-tunnel/20delete",
        "imageroot/actions/list-audit-logs/10list",
        "imageroot/actions/list-audit-logs/validate-input.json",
        "imageroot/actions/list-audit-logs/validate-output.json",
        "tests/ns8_smoke_test.sh",
        "imageroot/actions/restore-module/06copyenv",
        "imageroot/actions/restore-module/10setup",
        "imageroot/actions/restore-module/50configure",
        "imageroot/actions/clone-module/50configure",
        "imageroot/actions/destroy-module/20destroy",
        "imageroot/actions/destroy-module/90systemd",
        "imageroot/events/service-ldap-changed/10reload",
        "imageroot/events/user-domain-changed/10reload",
    ]
    for rel_str in required_paths:
        if not (REPO_ROOT / rel_str).is_file():
            errors.append(f"[NS8-RULE-4] Missing required NS8 module file: {rel_str}")

    for file_path in iter_clean_files(REPO_ROOT / "imageroot"):
        rel = file_path.relative_to(REPO_ROOT)
        text = file_path.read_text(encoding="utf-8", errors="replace")
        if "LdapProxy" in text:
            errors.append(f"[NS8-RULE-4] Invalid casing 'LdapProxy' in {rel} (must be 'Ldapproxy' with lowercase p).")
        if re.search(r"--zone=trusted[^\n]*--add-interface|--add-interface[^\n]*--zone=trusted", text):
            errors.append(f"[NS8-RULE-4] Forbidden addition of VPN interface to NS8 'trusted' zone in {rel}.")
        if file_path.suffix == ".json":
            try:
                json.loads(text)
            except ValueError as exc:
                errors.append(f"[NS8-RULE-4] Invalid JSON in {rel}: {exc}")


def check_lf_line_endings(errors: list[str]) -> None:
    gitattributes = REPO_ROOT / ".gitattributes"
    if not gitattributes.is_file():
        errors.append("[NS8-RULE-5] Missing .gitattributes.")
    else:
        ga_text = gitattributes.read_text(encoding="utf-8", errors="replace")
        for pattern in ("imageroot/**", "container/**", "*.sh", "Containerfile"):
            if pattern not in ga_text or "eol=lf" not in ga_text:
                errors.append(f"[NS8-RULE-5] .gitattributes must enforce eol=lf for '{pattern}'.")

    targets: list[Path] = []
    targets.extend(iter_clean_files(REPO_ROOT / "imageroot"))
    if (REPO_ROOT / "container").exists():
        targets.extend(iter_clean_files(REPO_ROOT / "container"))
    if (REPO_ROOT / "tests").exists():
        targets.extend(iter_clean_files(REPO_ROOT / "tests"))
    if (REPO_ROOT / "ui").exists():
        targets.extend(iter_clean_files(REPO_ROOT / "ui"))
    if (REPO_ROOT / ".github").exists():
        targets.extend(iter_clean_files(REPO_ROOT / ".github"))
    smoke_script = REPO_ROOT / "tests" / "ns8_smoke_test.sh"
    if smoke_script.is_file():
        targets.append(smoke_script)
        smoke_head = smoke_script.read_bytes()[:64]
        if not smoke_head.startswith(b"#!/usr/bin/env bash\n"):
            errors.append(
                "[NS8-RULE-5] tests/ns8_smoke_test.sh must start with LF shebang '#!/usr/bin/env bash\\n'."
            )
    for root_file in REPO_ROOT.glob("*.sh"):
        if root_file.is_file():
            targets.append(root_file)
    for extra in (
        REPO_ROOT / "Containerfile",
        REPO_ROOT / ".gitattributes",
        REPO_ROOT / ".gitignore",
        REPO_ROOT / "README.md",
        REPO_ROOT / "LICENSE",
        REPO_ROOT / "CHANGELOG.md",
    ):
        if extra.is_file():
            targets.append(extra)

    seen: set[Path] = set()
    for path in targets:
        if path in seen:
            continue
        seen.add(path)
        raw = path.read_bytes()
        if b"\r" in raw:
            errors.append(f"[NS8-RULE-5] CRLF / CR byte detected in {path.relative_to(REPO_ROOT)} (must be strict LF).")


def check_ui_rules(errors: list[str], notices: list[str]) -> None:
    ui_dir = REPO_ROOT / "ui"
    if not ui_dir.exists():
        notices.append("[SKIP] ui/ directory not created yet; skipping UI i18n and TaskService checks.")
        return

    ui_src = ui_dir / "src"
    if ui_src.exists():
        for src_file in iter_clean_files(ui_src):
            if src_file.suffix.lower() in {".vue", ".js", ".ts"}:
                text = src_file.read_text(encoding="utf-8", errors="replace")
                if "createSuccessNotificationForApp" in text:
                    errors.append(
                        f"[NS8-UI-RULE-1] Forbidden non-existent API 'createSuccessNotificationForApp' "
                        f"used in {src_file.relative_to(REPO_ROOT)}."
                    )

    de_path = ui_dir / "public" / "i18n" / "de" / "translation.json"
    en_path = ui_dir / "public" / "i18n" / "en" / "translation.json"

    if not de_path.is_file() or not en_path.is_file():
        notices.append("[SKIP] ui/public/i18n/{de,en}/translation.json not both present yet; skipping i18n parity check.")
        return

    try:
        de_data = json.loads(de_path.read_text(encoding="utf-8"))
        en_data = json.loads(en_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        errors.append(f"[NS8-UI-RULE-3] Invalid JSON in translation files: {exc}")
        return

    de_keys = flatten_json_keys(de_data)
    en_keys = flatten_json_keys(en_data)

    only_de = sorted(de_keys - en_keys)
    only_en = sorted(en_keys - de_keys)
    if only_de:
        errors.append(f"[NS8-UI-RULE-3] Keys in de/translation.json missing from en/translation.json: {only_de[:10]}")
    if only_en:
        errors.append(f"[NS8-UI-RULE-3] Keys in en/translation.json missing from de/translation.json: {only_en[:10]}")

    for req_key in sorted(REQUIRED_NS8_I18N_KEYS):
        if req_key not in en_keys:
            errors.append(f"[NS8-UI-RULE-3] Mandatory NS8 i18n key '{req_key}' missing from en/translation.json.")
        if req_key not in de_keys:
            errors.append(f"[NS8-UI-RULE-3] Mandatory NS8 i18n key '{req_key}' missing from de/translation.json.")

    notices.append(f"[OK] Verified {len(en_keys)} matching i18n keys across de & en translations.")


def check_no_reserved_vpn_image_id(errors: list[str]) -> None:
    """Forbid bare `/vpn` module image basename.

    In ns8-core, `add-module` sets Redis STRING `node/<id>/default_instance/<image_id>`.
    Meanwhile, `get-cluster-status/50read` runs `rdb.scan_iter('node/*/vpn')` and calls
    `rdb.hgetall(...)`, which crashes with `WRONGTYPE` if `<image_id>` is `vpn`!
    """
    meta_path = REPO_ROOT / "ui" / "public" / "metadata.json"
    if meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        source = str(meta.get("source") or "").strip().rstrip("/")
        if source.endswith("/vpn") or source == "vpn":
            errors.append(
                f"[NS8-RULE-6] metadata.json 'source' ({source}) must NOT use reserved basename 'vpn' "
                "(collides with ns8-core rdb.scan_iter('node/*/vpn') -> Redis WRONGTYPE)."
            )

    build_sh = REPO_ROOT / "build-images.sh"
    if build_sh.is_file():
        btext = build_sh.read_text(encoding="utf-8", errors="replace")
        if re.search(r'module_image="\$\{repobase\}/vpn"', btext):
            errors.append(
                "[NS8-RULE-6] build-images.sh module_image must NOT be '${repobase}/vpn' "
                "(collides with ns8-core rdb.scan_iter('node/*/vpn') -> Redis WRONGTYPE)."
            )


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _inspect_png_rgba(png_path: Path) -> tuple[int, int, int, int, bool | None]:
    """Parse PNG IHDR and detect alpha transparency using Python stdlib only."""
    data = png_path.read_bytes()
    if len(data) < 33 or data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("missing PNG signature")
    ihdr_len, ihdr_type = struct.unpack(">I4s", data[8:16])
    if ihdr_type != b"IHDR" or ihdr_len != 13:
        raise ValueError("missing or malformed IHDR chunk")

    width, height, bit_depth, color_type = struct.unpack(">IIBB", data[16:26])
    interlace = data[28]

    if color_type != 6:
        return width, height, bit_depth, color_type, None

    idat_chunks: list[bytes] = []
    offset = 8
    while offset + 8 <= len(data):
        chunk_len, chunk_type = struct.unpack(">I4s", data[offset : offset + 8])
        chunk_end = offset + 8 + chunk_len
        if chunk_end + 4 > len(data):
            raise ValueError("truncated PNG chunk")
        if chunk_type == b"IDAT":
            idat_chunks.append(data[offset + 8 : chunk_end])
        elif chunk_type == b"IEND":
            break
        offset = chunk_end + 4

    if not idat_chunks:
        raise ValueError("missing IDAT image data")

    try:
        raw = zlib.decompress(b"".join(idat_chunks))
    except zlib.error as exc:
        raise ValueError(f"failed to decompress IDAT stream: {exc}") from exc

    if interlace != 0 or bit_depth not in (8, 16):
        return width, height, bit_depth, color_type, None

    bytes_per_channel = bit_depth // 8
    bpp = 4 * bytes_per_channel
    stride = width * bpp
    expected_len = height * (1 + stride)
    if len(raw) < expected_len:
        raise ValueError(f"decompressed scanline data too short ({len(raw)} < {expected_len})")

    prev = bytearray(stride)
    has_transparency = False
    for y in range(height):
        row_start = y * (1 + stride)
        filter_type = raw[row_start]
        filt = raw[row_start + 1 : row_start + 1 + stride]
        recon = bytearray(stride)

        if filter_type == 0:
            recon[:] = filt
        elif filter_type == 1:
            for i in range(stride):
                left = recon[i - bpp] if i >= bpp else 0
                recon[i] = (filt[i] + left) & 0xFF
        elif filter_type == 2:
            for i in range(stride):
                recon[i] = (filt[i] + prev[i]) & 0xFF
        elif filter_type == 3:
            for i in range(stride):
                left = recon[i - bpp] if i >= bpp else 0
                recon[i] = (filt[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif filter_type == 4:
            for i in range(stride):
                left = recon[i - bpp] if i >= bpp else 0
                up = prev[i]
                up_left = prev[i - bpp] if i >= bpp else 0
                recon[i] = (filt[i] + _paeth_predictor(left, up, up_left)) & 0xFF
        else:
            raise ValueError(f"unsupported PNG filter type {filter_type}")

        if bit_depth == 8:
            if any(a < 255 for a in recon[3::4]):
                has_transparency = True
                break
        else:
            if any(
                recon[i] < 255 or recon[i + 1] < 255
                for i in range(6, stride, 8)
            ):
                has_transparency = True
                break
        prev = recon

    return width, height, bit_depth, color_type, has_transparency


def check_catalog_metadata(errors: list[str], notices: list[str]) -> None:
    """[NS8-CATALOG-1] Validate ui/public/metadata.json against NS8 Software Center schema."""
    before = len(errors)
    meta_path = REPO_ROOT / "ui" / "public" / "metadata.json"
    if not meta_path.is_file():
        errors.append("[NS8-CATALOG-1] Missing ui/public/metadata.json.")
        return

    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        errors.append(f"[NS8-CATALOG-1] Invalid JSON in ui/public/metadata.json: {exc}")
        return

    if not isinstance(meta, dict):
        errors.append("[NS8-CATALOG-1] ui/public/metadata.json must be a JSON object.")
        return

    categories = meta.get("categories")
    if not isinstance(categories, list) or not categories:
        errors.append("[NS8-CATALOG-1] ui/public/metadata.json 'categories' must be a non-empty list.")
    else:
        invalid_cats = [c for c in categories if not isinstance(c, str) or c not in STANDARD_CATEGORIES]
        if invalid_cats:
            errors.append(
                f"[NS8-CATALOG-1] Invalid NS8 catalog categories in ui/public/metadata.json: {invalid_cats} "
                f"(allowed: {sorted(STANDARD_CATEGORIES)})."
            )

    description = meta.get("description")
    if not isinstance(description, dict):
        errors.append("[NS8-CATALOG-1] ui/public/metadata.json 'description' must be a dictionary of language codes.")
    else:
        valid_langs = [k for k, v in description.items() if isinstance(k, str) and isinstance(v, str) and v.strip()]
        if len(valid_langs) < 2:
            errors.append(
                f"[NS8-CATALOG-1] ui/public/metadata.json 'description' must contain at least 2 languages (found {len(valid_langs)})."
            )
        en_desc = description.get("en")
        if not isinstance(en_desc, str) or len(en_desc.strip()) < 60:
            en_len = len(en_desc.strip()) if isinstance(en_desc, str) else 0
            errors.append(
                f"[NS8-CATALOG-1] ui/public/metadata.json 'description.en' must be at least 60 characters (found {en_len})."
            )

    docs = meta.get("docs")
    if not isinstance(docs, dict):
        errors.append("[NS8-CATALOG-1] ui/public/metadata.json 'docs' must be an object.")
    else:
        for req_key in ("documentation_url", "bug_url"):
            val = docs.get(req_key)
            if not isinstance(val, str) or not val.strip():
                errors.append(
                    f"[NS8-CATALOG-1] ui/public/metadata.json 'docs.{req_key}' must be a non-empty string."
                )

    if len(errors) == before:
        notices.append("[OK] Verified ui/public/metadata.json catalog schema.")


def check_catalog_shortcuts(errors: list[str], notices: list[str]) -> None:
    """[NS8-CATALOG-2] Validate ui/public/shortcuts.json against NS8 Global Search schema."""
    before = len(errors)
    shortcuts_path = REPO_ROOT / "ui" / "public" / "shortcuts.json"
    if not shortcuts_path.is_file():
        errors.append("[NS8-CATALOG-2] Missing ui/public/shortcuts.json.")
        return

    try:
        shortcuts = json.loads(shortcuts_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        errors.append(f"[NS8-CATALOG-2] Invalid JSON in ui/public/shortcuts.json: {exc}")
        return

    if not isinstance(shortcuts, list) or not shortcuts:
        errors.append("[NS8-CATALOG-2] ui/public/shortcuts.json must be a non-empty JSON list.")
        return

    for idx, entry in enumerate(shortcuts):
        if not isinstance(entry, dict):
            errors.append(f"[NS8-CATALOG-2] shortcuts.json[{idx}] must be a JSON object.")
            continue

        for forbidden_key in ("i18nKey", "keywords"):
            if forbidden_key in entry:
                errors.append(
                    f"[NS8-CATALOG-2] shortcuts.json[{idx}] contains forbidden legacy key '{forbidden_key}'."
                )

        path_val = entry.get("path")
        if not isinstance(path_val, str) or path_val.startswith("/"):
            errors.append(
                f"[NS8-CATALOG-2] shortcuts.json[{idx}].path must be a string not starting with '/' (got {path_val!r})."
            )

        for field in ("name", "description"):
            val = entry.get(field)
            if not isinstance(val, dict) or not isinstance(val.get("en"), str) or not val["en"].strip():
                errors.append(
                    f"[NS8-CATALOG-2] shortcuts.json[{idx}].{field} must be a dict containing a non-empty string 'en'."
                )

        tags = entry.get("tags")
        if not isinstance(tags, dict) or "en" not in tags:
            errors.append(f"[NS8-CATALOG-2] shortcuts.json[{idx}].tags must be a dict containing 'en'.")
        else:
            en_tags = tags["en"]
            if (
                not isinstance(en_tags, list)
                or not en_tags
                or not all(isinstance(t, str) and t.strip() for t in en_tags)
            ):
                errors.append(
                    f"[NS8-CATALOG-2] shortcuts.json[{idx}].tags['en'] must be a non-empty list of strings."
                )

    if len(errors) == before:
        notices.append(f"[OK] Verified {len(shortcuts)} entries in ui/public/shortcuts.json.")


def check_app_icon_and_webpack_guard(errors: list[str], notices: list[str]) -> None:
    """[NS8-CATALOG-3] Validate RGBA app icons, favicon.ico, and Webpack anti-inline guard."""
    before = len(errors)
    icon_paths = [
        REPO_ROOT / "ui" / "public" / "logo.png",
        REPO_ROOT / "ui" / "src" / "assets" / "module_default_logo.png",
    ]
    for icon_path in icon_paths:
        rel = icon_path.relative_to(REPO_ROOT)
        if not icon_path.is_file():
            errors.append(f"[NS8-CATALOG-3] Missing required app icon: {rel}")
            continue
        try:
            width, height, _bit_depth, color_type, has_transparency = _inspect_png_rgba(icon_path)
        except ValueError as exc:
            errors.append(f"[NS8-CATALOG-3] Invalid PNG in {rel}: {exc}")
            continue

        if width < 256 or height < 256:
            errors.append(f"[NS8-CATALOG-3] {rel} must be at least 256x256 (got {width}x{height}).")
        if color_type != 6:
            errors.append(f"[NS8-CATALOG-3] {rel} must be RGBA color_type=6 (got {color_type}).")
        elif has_transparency is False:
            errors.append(
                f"[NS8-CATALOG-3] {rel} is RGBA (color_type=6) but contains no transparent pixels (alpha < 255)."
            )

    favicon_path = REPO_ROOT / "ui" / "public" / "favicon.ico"
    if not favicon_path.is_file() or favicon_path.stat().st_size == 0:
        errors.append("[NS8-CATALOG-3] Missing or empty ui/public/favicon.ico.")
    elif favicon_path.read_bytes()[:4] != b"\x00\x00\x01\x00":
        errors.append("[NS8-CATALOG-3] ui/public/favicon.ico must have a valid ICO header (00 00 01 00).")

    vue_config = REPO_ROOT / "ui" / "vue.config.js"
    if not vue_config.is_file():
        errors.append("[NS8-CATALOG-3] Missing ui/vue.config.js.")
    else:
        vc_text = vue_config.read_text(encoding="utf-8", errors="replace")
        if "asset/resource" not in vc_text:
            errors.append(
                "[NS8-CATALOG-3] ui/vue.config.js must contain 'asset/resource' to prevent Webpack base64 inlining of logo PNGs."
            )

    if len(errors) == before:
        notices.append("[OK] Verified RGBA app icons, favicon.ico, and Webpack asset/resource guard.")


def check_license_file(errors: list[str]) -> None:
    """[NS8-CATALOG-4] Validate full verbatim GNU GPL v3.0 LICENSE file."""
    license_path = REPO_ROOT / "LICENSE"
    if not license_path.is_file():
        errors.append("[NS8-CATALOG-4] Missing repository LICENSE file.")
        return
    text = license_path.read_text(encoding="utf-8", errors="replace")
    line_count = len(text.splitlines())
    if line_count < 600:
        errors.append(
            f"[NS8-CATALOG-4] LICENSE appears truncated ({line_count} lines; expected >= 600 lines for full GNU GPL v3.0)."
        )
    if "GNU GENERAL PUBLIC LICENSE" not in text:
        errors.append("[NS8-CATALOG-4] LICENSE missing 'GNU GENERAL PUBLIC LICENSE' header.")
    if "END OF TERMS AND CONDITIONS" not in text:
        errors.append("[NS8-CATALOG-4] LICENSE missing 'END OF TERMS AND CONDITIONS' footer marker.")


def main() -> int:
    errors: list[str] = []
    notices: list[str] = []

    check_no_custom_get_status(errors)
    check_dump_env_after_set_env(errors)
    check_systemd_units(errors)
    check_containerfile_and_lifecycle(errors)
    check_lf_line_endings(errors)
    check_ui_rules(errors, notices)
    check_no_reserved_vpn_image_id(errors)
    check_catalog_metadata(errors, notices)
    check_catalog_shortcuts(errors, notices)
    check_app_icon_and_webpack_guard(errors, notices)
    check_license_file(errors)

    for note in notices:
        print(note)

    if errors:
        print("\nNS8 Rule Audit FAILED with the following issues:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("NS8 Rule Audit PASSED: all rootful module, systemd, env, LF, UI, catalog, icon, and license rules verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
