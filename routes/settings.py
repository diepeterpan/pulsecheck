from __future__ import annotations

import io
import json
import os
import re
import socket
import sys
import threading
import time

from flask import (
    Blueprint,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from core.config import (
    APP_VERSION,
    get_status_url,
    DEFAULT_COMMON_PORTS,
    DEFAULT_HTTPS_PORTS,
    DEFAULT_SCAN_INTERVAL_MINUTES,
    DEFAULT_SCAN_WORKERS,
    DEFAULT_HISTORY_RETENTION_DAYS,
    DEFAULT_DANGEROUS_REMOTE_COMMAND_PATTERNS,
    get_common_ports,
    get_https_ports,
    get_scan_interval_minutes,
    get_history_retention_days,
    get_scan_workers,
    get_maclookup_api_key,
    DEFAULT_MAC_ARP_PRIMING_ENABLED,
    DEFAULT_MAC_NETBIOS_ENABLED,
    DEFAULT_MAC_SNMP_ENABLED,
    DEFAULT_MAC_SNMP_COMMUNITY,
    DEFAULT_REPLACE_LOOPBACK_IP_ENABLED,
    DEFAULT_SERVER_LAN_IP_OVERRIDE,
    get_mac_arp_priming_enabled,
    get_mac_netbios_enabled,
    get_mac_snmp_enabled,
    get_mac_snmp_community,
    get_replace_loopback_ip_enabled,
    get_server_lan_ip_override,
)
from core.database import (
    get_db_connection,
    get_settings,
    save_settings,
    get_current_local_time_str,
    get_authorized_users,
    get_authorized_user_by_id,
    get_authorized_user_by_identifier,
    add_authorized_user,
    update_authorized_user,
    delete_authorized_user,
    get_apprise_channels,
    save_apprise_channels,
    add_apprise_channel,
    delete_apprise_channel,
    toggle_apprise_channel,
    normalize_apprise_url,
    detect_apprise_service,
)
from routes.auth import login_required, is_oidc_active, get_active_match_claim
from services.backup import (
    export_settings_encrypted,
    import_settings_encrypted,
    trigger_server_restart,
)
from services.notifications import send_email, send_apprise_notification
from services.icons import (
    get_manufacturer_icons_dir,
    get_service_icons_dir,
    DEFAULT_KNOWN_MANUFACTURER_DOMAINS,
    DEFAULT_KNOWN_SERVICE_DOMAINS,
    DEFAULT_HTML_CONTENT_ICON_MAPPINGS,
    DEFAULT_REGIONAL_PREFIXES,
    DEFAULT_MANUFACTURER_NAME_ALIASES,
    DEFAULT_CORPORATE_SUFFIXES,
    DEFAULT_IGNORED_ICON_HASHES,
    get_manufacturer_name_aliases,
    get_manufacturer_icon_url,
    get_service_icon_url,
    get_known_manufacturer_domains,
    get_regional_prefixes,
    resolve_and_cache_manufacturer_icon,
    get_known_service_domains,
    get_html_content_icon_mappings,
    resolve_and_cache_service_icon,
    get_corporate_suffixes,
    get_ignored_icon_hashes,
)
from services.scheduler import reschedule_scan_job, _get_host_primary_lan_ip

settings_bp = Blueprint("settings_bp", __name__)


def _get_app_attr(name: str, default=None):
    app_mod = sys.modules.get("app") or sys.modules.get("__main__")
    if app_mod and hasattr(app_mod, name):
        return getattr(app_mod, name)
    return default


# ── Remote Service Source Execution (SSH / Telnet) ───────────────────────────
_DANGEROUS_REMOTE_COMMAND_PATTERNS = DEFAULT_DANGEROUS_REMOTE_COMMAND_PATTERNS


def get_dangerous_remote_patterns() -> list[str]:
    """Retrieve list of dangerous remote command patterns (defaults + custom)."""
    custom = []
    try:
        conn = get_db_connection()
        row = conn.execute("SELECT value FROM settings WHERE key = 'dangerous_remote_patterns'").fetchone()
        conn.close()
        if row and row["value"]:
            parsed = json.loads(row["value"])
            if isinstance(parsed, list):
                custom = [str(x).strip() for x in parsed if str(x).strip()]
    except Exception:
        pass
    seen = set()
    combined = []
    for p in DEFAULT_DANGEROUS_REMOTE_COMMAND_PATTERNS + custom:
        if p not in seen:
            seen.add(p)
            combined.append(p)
    return combined


def is_safe_remote_command(command: str) -> tuple[bool, str]:
    """Validate that the remote command does not match dangerous system disruption or wipe patterns."""
    if not command or not command.strip():
        return False, "Command cannot be empty."
    cmd = command.strip()
    patterns = get_dangerous_remote_patterns()
    for pattern in patterns:
        try:
            if re.search(pattern, cmd, re.I):
                return False, f"Command contains restricted pattern for safety: {pattern}"
        except re.error:
            pass
    return True, ""


def parse_remote_service_names(raw_output: str) -> list[str]:
    """Parse remote command output into a clean list of unique service hostnames."""
    if not raw_output:
        return []
    services: list[str] = []
    seen = set()
    for line in raw_output.splitlines():
        cleaned = line.strip()
        # Remove common shell prompt artifacts, quotes, or table headers
        cleaned = re.sub(r"^https?://", "", cleaned, flags=re.I)
        cleaned = cleaned.split("/")[0].strip()
        cleaned = cleaned.strip("\"' \t\r\n")
        if not cleaned or cleaned.startswith(("#", "//", ";", "NAME", "CONTAINER ID")):
            continue
        # Split on whitespace if multiple hostnames were output on a single line
        tokens = cleaned.split()
        for tok in tokens:
            tok_clean = tok.strip("\"' \t\r\n")
            if tok_clean and tok_clean not in seen:
                seen.add(tok_clean)
                services.append(tok_clean)
    return services


def execute_remote_ssh(
    host: str,
    port: int,
    username: str,
    auth_type: str,
    password: str = "",
    key_content: str = "",
    command: str = "",
    timeout: int = 10,
) -> tuple[bool, str, list[str]]:
    """Execute a command on a remote server using Paramiko SSH."""
    import paramiko

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        connect_kwargs: dict = {
            "hostname": host,
            "port": port,
            "username": username or None,
            "timeout": timeout,
            "banner_timeout": timeout,
            "auth_timeout": timeout,
        }

        if auth_type == "key" and key_content:
            pkey = None
            key_errs = []
            for pkey_cls in (paramiko.RSAKey, paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.DSSKey):
                try:
                    pkey = pkey_cls.from_private_key(io.StringIO(key_content.strip()))
                    break
                except Exception as ex:
                    key_errs.append(str(ex))
            if not pkey:
                return False, f"Could not parse private key: {key_errs[0] if key_errs else 'Unknown key format'}", []
            connect_kwargs["pkey"] = pkey
        else:
            connect_kwargs["password"] = password

        client.connect(**connect_kwargs)
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        out_bytes = stdout.read()
        err_bytes = stderr.read()
        out_text = out_bytes.decode("utf-8", errors="replace")
        err_text = err_bytes.decode("utf-8", errors="replace")

        full_output = out_text
        if err_text:
            full_output += ("\n" if full_output else "") + err_text

        services = parse_remote_service_names(out_text or full_output)
        return True, full_output, services
    except Exception as exc:
        return False, f"SSH Error: {exc}", []
    finally:
        try:
            client.close()
        except Exception:
            pass


def execute_remote_telnet(
    host: str,
    port: int,
    username: str = "",
    password: str = "",
    command: str = "",
    timeout: int = 10,
) -> tuple[bool, str, list[str]]:
    """Execute a command on a remote server using a Telnet RFC 854 socket client."""
    try:
        s = socket.create_connection((host, int(port)), timeout=timeout)
        s.settimeout(timeout)
    except Exception as exc:
        return False, f"Telnet Connection Error: {exc}", []

    try:
        def read_until(targets: list[str], max_wait: float = 3.0) -> str:
            start = time.time()
            collected = bytearray()
            while time.time() - start < max_wait:
                try:
                    chunk = s.recv(1024)
                    if not chunk:
                        break
                    i = 0
                    while i < len(chunk):
                        if chunk[i] == 255 and i + 2 < len(chunk):  # IAC negotiation
                            cmd = chunk[i + 1]
                            opt = chunk[i + 2]
                            if cmd in (251, 252):  # WILL / WONT -> Respond DONT
                                s.sendall(bytes([255, 254, opt]))
                            elif cmd in (253, 254):  # DO / DONT -> Respond WONT
                                s.sendall(bytes([255, 252, opt]))
                            i += 3
                        else:
                            collected.append(chunk[i])
                            i += 1
                        text = collected.decode("utf-8", errors="ignore")
                        for t in targets:
                            if t.lower() in text.lower():
                                return text
                except socket.timeout:
                    break
            return collected.decode("utf-8", errors="ignore")

        # Handle login prompt if required
        prompt = read_until(["login:", "username:", "password:", "#", "$", ">"], max_wait=2.5)
        if any(p in prompt.lower() for p in ("login:", "username:")) and username:
            s.sendall((username + "\n").encode("utf-8"))
            prompt = read_until(["password:", "#", "$", ">"], max_wait=2.5)
        if "password:" in prompt.lower() and password:
            s.sendall((password + "\n").encode("utf-8"))
            prompt = read_until(["#", "$", ">", "%"], max_wait=2.5)

        # Issue remote command
        s.sendall((command + "\n").encode("utf-8"))
        time.sleep(0.5)
        s.sendall(b"exit\n")

        raw_output = read_until([], max_wait=timeout)
        services = parse_remote_service_names(raw_output)
        return True, raw_output, services
    except Exception as exc:
        return False, f"Telnet Execution Error: {exc}", []
    finally:
        try:
            s.close()
        except Exception:
            pass


def execute_remote_source(params: dict[str, str]) -> tuple[bool, str, list[str]]:
    """Execute configured remote source command via SSH or Telnet with safety validation."""
    conn_type = (params.get("remote_source_type") or "ssh").lower().strip()
    host = (params.get("remote_source_host") or "").strip()
    port_raw = (params.get("remote_source_port") or ("22" if conn_type == "ssh" else "23")).strip()
    username = (params.get("remote_source_username") or "").strip()
    auth_type = (params.get("remote_source_auth_type") or "password").lower().strip()
    password = params.get("remote_source_password") or ""
    key_content = params.get("remote_source_key") or ""
    command = (params.get("remote_source_command") or "").strip()
    timeout_raw = (params.get("remote_source_timeout") or "10").strip()

    if not host:
        return False, "Remote hostname / IP address is required.", []
    try:
        port = int(port_raw)
    except ValueError:
        return False, f"Invalid port: {port_raw}", []
    try:
        timeout = int(timeout_raw)
    except ValueError:
        timeout = 10

    safe, err_msg = is_safe_remote_command(command)
    if not safe:
        return False, err_msg, []

    if conn_type == "telnet":
        return execute_remote_telnet(
            host=host,
            port=port,
            username=username,
            password=password,
            command=command,
            timeout=timeout,
        )
    else:
        return execute_remote_ssh(
            host=host,
            port=port,
            username=username,
            auth_type=auth_type,
            password=password,
            key_content=key_content,
            command=command,
            timeout=timeout,
        )


# ── Icon Management & Background Job State ──────────────────────────────────
ICON_JOB_STATUS = {
    "manufacturer": {
        "running": False,
        "queued": False,
        "total": 0,
        "processed": 0,
        "success": 0,
        "current_item": "",
        "status_text": "Idle",
    },
    "service": {
        "running": False,
        "queued": False,
        "total": 0,
        "processed": 0,
        "success": 0,
        "current_item": "",
        "status_text": "Idle",
    },
}
ICON_JOB_LOCK = threading.Lock()


def _run_icon_regeneration_worker(category: str, force: bool = False, exclude_paused: bool = False):
    """Background worker to regenerate cached icons for existing database services/manufacturers."""
    while True:
        with ICON_JOB_LOCK:
            st = ICON_JOB_STATUS[category]
            st["running"] = True
            st["processed"] = 0
            st["success"] = 0
            st["current_item"] = "Gathering records..."
            st["status_text"] = "Gathering database records..."

        items = []
        try:
            conn = get_db_connection()
            if category == "manufacturer":
                rows = conn.execute(
                    "SELECT DISTINCT discovered_manufacturer AS name FROM services "
                    "WHERE discovered_manufacturer IS NOT NULL "
                    "  AND trim(discovered_manufacturer) != '' "
                    "  AND upper(trim(discovered_manufacturer)) != 'NONE' "
                    "ORDER BY discovered_manufacturer ASC"
                ).fetchall()
                items = [r["name"].strip() for r in rows if r["name"] and r["name"].strip()]
            else:
                query = (
                    "SELECT DISTINCT name FROM services "
                    "WHERE name IS NOT NULL AND trim(name) != '' "
                )
                if exclude_paused:
                    query += " AND (paused IS NULL OR paused = 0) "
                query += "ORDER BY name ASC"
                rows = conn.execute(query).fetchall()
                items = [r["name"].strip() for r in rows if r["name"] and r["name"].strip()]
            conn.close()
        except Exception as exc:
            with ICON_JOB_LOCK:
                st = ICON_JOB_STATUS[category]
                st["running"] = False
                st["queued"] = False
                st["status_text"] = f"Error reading database: {exc}"
            return

        target_items = []
        fn_get_mfg_url = _get_app_attr("get_manufacturer_icon_url", get_manufacturer_icon_url)
        fn_get_svc_url = _get_app_attr("get_service_icon_url", get_service_icon_url)
        fn_resolve_mfg = _get_app_attr("resolve_and_cache_manufacturer_icon", resolve_and_cache_manufacturer_icon)
        fn_resolve_svc = _get_app_attr("resolve_and_cache_service_icon", resolve_and_cache_service_icon)

        for item in items:
            if force:
                target_items.append(item)
            elif category == "manufacturer":
                if not fn_get_mfg_url(item):
                    target_items.append(item)
            else:
                if not fn_get_svc_url(item):
                    target_items.append(item)

        if not target_items:
            with ICON_JOB_LOCK:
                st = ICON_JOB_STATUS[category]
                if st["queued"]:
                    st["queued"] = False
                    continue
                else:
                    st["running"] = False
                    st["total"] = 0
                    st["processed"] = 0
                    st["success"] = 0
                    st["current_item"] = ""
                    st["status_text"] = "All icons already cached (0 to process)"
                    break

        with ICON_JOB_LOCK:
            st = ICON_JOB_STATUS[category]
            st["total"] = len(target_items)
            st["status_text"] = f"Generating 0/{len(target_items)} icons..."

        for item in target_items:
            with ICON_JOB_LOCK:
                ICON_JOB_STATUS[category]["current_item"] = item
                ICON_JOB_STATUS[category]["status_text"] = (
                    f"Processing {ICON_JOB_STATUS[category]['processed']}/{len(target_items)}: {item}..."
                )

            try:
                if category == "manufacturer":
                    res = fn_resolve_mfg(item, force_refresh=True)
                else:
                    res = fn_resolve_svc(item, force_refresh=True)

                with ICON_JOB_LOCK:
                    ICON_JOB_STATUS[category]["processed"] += 1
                    if res:
                        ICON_JOB_STATUS[category]["success"] += 1
            except Exception:
                with ICON_JOB_LOCK:
                    ICON_JOB_STATUS[category]["processed"] += 1

        with ICON_JOB_LOCK:
            st = ICON_JOB_STATUS[category]
            if st["queued"]:
                st["queued"] = False
                continue
            else:
                st["running"] = False
                st["current_item"] = ""
                st["status_text"] = f"Completed ({st['success']}/{st['total']} icons resolved)"
                break


@settings_bp.route("/settings", methods=["GET", "POST"], endpoint="settings_route")
@login_required
def settings_route():
    current_settings = get_settings()
    if request.method == "POST":
        action = request.form.get("action", "save")
        updated = {
            "smtp_host": request.form.get("smtp_host", "").strip(),
            "smtp_port": request.form.get("smtp_port", "587").strip(),
            "smtp_security": request.form.get("smtp_security", "tls").strip(),
            "smtp_username": request.form.get("smtp_username", "").strip(),
            "smtp_password": request.form.get("smtp_password", ""),
            "from_email": request.form.get("from_email", "").strip(),
            "recipient_email": request.form.get("recipient_email", "").strip(),
            "proxy_host": request.form.get("proxy_host", "").strip(),
            "proxy_port": request.form.get("proxy_port", "8080").strip(),
            "proxy_username": request.form.get("proxy_username", "").strip(),
            "proxy_password": request.form.get("proxy_password", ""),
            "remote_source_type": request.form.get("remote_source_type", "ssh").strip().lower(),
            "remote_source_host": request.form.get("remote_source_host", "").strip(),
            "remote_source_port": request.form.get("remote_source_port", "").strip(),
            "remote_source_username": request.form.get("remote_source_username", "").strip(),
            "remote_source_auth_type": request.form.get("remote_source_auth_type", "password").strip().lower(),
            "remote_source_password": request.form.get("remote_source_password", ""),
            "remote_source_key": request.form.get("remote_source_key", ""),
            "remote_source_command": request.form.get("remote_source_command", "").strip(),
            "remote_source_timeout": request.form.get("remote_source_timeout", "10").strip(),
            "oidc_match_claim": request.form.get("oidc_match_claim", current_settings.get("oidc_match_claim", "email")).strip() or "email",
        }
        if not updated["remote_source_port"]:
            updated["remote_source_port"] = "22" if updated["remote_source_type"] == "ssh" else "23"

        if not updated["smtp_password"] and current_settings.get("smtp_password"):
            updated["smtp_password"] = current_settings["smtp_password"]
        if not updated["proxy_password"] and current_settings.get("proxy_password"):
            updated["proxy_password"] = current_settings["proxy_password"]
        if not updated["remote_source_password"] and current_settings.get("remote_source_password"):
            updated["remote_source_password"] = current_settings["remote_source_password"]
        if not updated["remote_source_key"] and current_settings.get("remote_source_key"):
            updated["remote_source_key"] = current_settings["remote_source_key"]

        if "scan_interval_minutes" in request.form:
            updated["scan_interval_minutes"] = request.form.get("scan_interval_minutes", "").strip() or current_settings.get("scan_interval_minutes", "10")
        if "history_retention_days" in request.form:
            updated["history_retention_days"] = request.form.get("history_retention_days", "").strip() or current_settings.get("history_retention_days", "1")
        if "scan_workers" in request.form:
            updated["scan_workers"] = request.form.get("scan_workers", "").strip() or current_settings.get("scan_workers", "5")
        if "maclookup_api_key" in request.form:
            m_key = request.form.get("maclookup_api_key", "").strip()
            if m_key or not current_settings.get("maclookup_api_key"):
                updated["maclookup_api_key"] = m_key
            else:
                updated["maclookup_api_key"] = current_settings.get("maclookup_api_key", "")

        if "notification_smtp_enabled" in request.form:
            updated["notification_smtp_enabled"] = "1" if request.form.get("notification_smtp_enabled") in ("1", "true", "on") else "0"
        elif "notification_settings_submitted" in request.form:
            updated["notification_smtp_enabled"] = "0"

        if "notification_apprise_enabled" in request.form:
            updated["notification_apprise_enabled"] = "1" if request.form.get("notification_apprise_enabled") in ("1", "true", "on") else "0"
        elif "notification_settings_submitted" in request.form:
            updated["notification_apprise_enabled"] = "0"

        # Dedicated Apprise Channel Management Actions
        if action == "add_apprise_channel":
            ch_name = request.form.get("channel_name", "").strip()
            ch_url = request.form.get("channel_url", "").strip()
            ch_enabled = request.form.get("channel_enabled") in ("1", "true", "on", None)
            success, msg, _ = add_apprise_channel(name=ch_name, url=ch_url, enabled=ch_enabled)
            flash(msg, "success" if success else "error")

        elif action == "delete_apprise_channel":
            target_id = request.form.get("channel_id", "").strip()
            success = delete_apprise_channel(target_id)
            flash("Notification channel removed successfully." if success else "Channel not found.", "success" if success else "error")

        elif action == "toggle_apprise_channel":
            target_id = request.form.get("channel_id", "").strip()
            success = toggle_apprise_channel(target_id)
            flash("Notification channel status updated." if success else "Channel not found.", "success" if success else "error")

        elif action == "test_apprise_all":
            save_settings(updated)
            channels = [c for c in get_apprise_channels() if c.get("enabled", True)]
            if not channels:
                flash("No active Apprise notification channels configured to test.", "error")
            else:
                now_str = get_current_local_time_str()
                test_title = f"[PulseCheck v{APP_VERSION}] Test Notification"
                test_body = (
                    f"**Hello from PulseCheck v{APP_VERSION}!**\n\n"
                    f"This is a test notification confirming your Apprise notification delivery path is working properly.\n\n"
                    f"• **Timestamp:** {now_str}\n"
                    f"• **Status:** All systems normal\n\n"
                    f"🔗 [View Live Status]({get_status_url()})"
                )
                fn_send_ap = _get_app_attr("send_apprise_notification", send_apprise_notification)
                success, msg, _ = fn_send_ap(test_title, test_body, notify_type="info", channels=channels)
                flash(msg, "success" if success else "error")

        elif action == "test_apprise_channel":
            target_id = request.form.get("channel_id", "").strip()
            all_ch = get_apprise_channels()
            target_ch = [c for c in all_ch if str(c.get("id")) == target_id]
            if not target_ch:
                flash("Specified notification channel not found.", "error")
            else:
                now_str = get_current_local_time_str()
                test_title = f"[PulseCheck v{APP_VERSION}] Test Notification"
                test_body = (
                    f"**Hello from PulseCheck v{APP_VERSION}!**\n\n"
                    f"This is a test notification confirming delivery to channel: **{target_ch[0]['name']}**.\n\n"
                    f"• **Timestamp:** {now_str}\n"
                    f"• **Service Type:** `{target_ch[0].get('service', 'custom')}`\n\n"
                    f"🔗 [View Live Status]({get_status_url()})"
                )
                fn_send_ap = _get_app_attr("send_apprise_notification", send_apprise_notification)
                success, msg, _ = fn_send_ap(test_title, test_body, notify_type="info", channels=target_ch)
                flash(f"{target_ch[0]['name']}: {msg}", "success" if success else "error")

        elif action == "test":
            save_settings(updated)
            dest = updated["recipient_email"]
            if not dest:
                flash("Destination email address is required to send a test message.", "error")
            else:
                now_str = get_current_local_time_str()
                test_body = (
                    f"Hello from PulseCheck v{APP_VERSION}!\n\n"
                    "This is a test notification confirming that your SMTP settings and destination "
                    "email address are configured properly.\n\n"
                    f"Timestamp: {now_str}\n"
                    f"SMTP Host: {updated['smtp_host']}:{updated['smtp_port']} ({updated['smtp_security'].upper()})\n"
                    f"Sender: {updated['from_email']}\n"
                    f"Recipient: {dest}\n"
                )
                fn_send = _get_app_attr("send_email", send_email)
                success, msg = fn_send(
                    dest,
                    "[PulseCheck] SMTP Test Message",
                    test_body,
                    settings=updated,
                )
                flash(msg, "success" if success else "error")

        else:
            save_settings(updated)
            # If scan interval changed, reschedule background scan job
            old_interval = str(current_settings.get("scan_interval_minutes", "10")).strip()
            new_interval = str(updated.get("scan_interval_minutes", "10")).strip()
            if old_interval != new_interval and new_interval.isdigit():
                fn_resched = _get_app_attr("reschedule_scan_job", reschedule_scan_job)
                if callable(fn_resched):
                    fn_resched(int(new_interval))
            flash("Settings saved successfully.", "success")

        # Redirect back to tab if specified
        active_tab = request.form.get("active_tab", "")
        redirect_url = url_for("settings_route")
        if active_tab in ("smtp", "proxy", "source", "scanner", "icons", "backup", "users"):
            redirect_url += f"#{active_tab}"
        return redirect(redirect_url)

    authorized_users = get_authorized_users()
    from core.config import OIDC_ISSUER, get_oidc_callback_url
    issuer_url = os.getenv("PULSECHECK_OIDC_ISSUER") or OIDC_ISSUER or ""
    return render_template(
        "settings.html",
        settings=current_settings,
        authorized_users=authorized_users,
        apprise_channels=get_apprise_channels(),
        oidc_active=is_oidc_active(),
        oidc_issuer=issuer_url,
        oidc_callback_url=get_oidc_callback_url(),
        match_claim=get_active_match_claim(),
        common_ports=get_common_ports(),
        https_ports=sorted(list(get_https_ports())),
        scan_interval_minutes=get_scan_interval_minutes(),
        history_retention_days=get_history_retention_days(),
        scan_workers=get_scan_workers(),
        maclookup_api_key=get_maclookup_api_key(),
        dangerous_remote_patterns=get_dangerous_remote_patterns(),
        default_dangerous_patterns=DEFAULT_DANGEROUS_REMOTE_COMMAND_PATTERNS,
        mac_arp_priming_enabled=get_mac_arp_priming_enabled(),
        mac_netbios_enabled=get_mac_netbios_enabled(),
        mac_snmp_enabled=get_mac_snmp_enabled(),
        mac_snmp_community=get_mac_snmp_community(),
        replace_loopback_ip_enabled=get_replace_loopback_ip_enabled(),
        server_lan_ip_override=get_server_lan_ip_override(),
        detected_host_lan_ip=_get_host_primary_lan_ip(),
    )


@settings_bp.route("/api/settings/notifications/test-url", methods=["POST"], endpoint="api_test_notification_url")
@login_required
def api_test_notification_url():
    """Test a raw Apprise URL before adding it to channels."""
    data = request.get_json(silent=True) or request.form.to_dict()
    raw_url = (data.get("url") or "").strip()
    if not raw_url:
        return jsonify({"success": False, "message": "Target notification URL is required."}), 400
    norm_url = normalize_apprise_url(raw_url)
    now_str = get_current_local_time_str()
    test_title = f"[PulseCheck v{APP_VERSION}] Test Notification"
    test_body = (
        f"**Hello from PulseCheck v{APP_VERSION}!**\n\n"
        f"This is a test notification confirming your webhook/service URL is working properly.\n\n"
        f"• **Timestamp:** {now_str}\n"
        f"• **Status:** Everything is configured properly!\n\n"
        f"🔗 [View Live Status]({get_status_url()})"
    )
    temp_channel = [{
        "id": "test",
        "name": (data.get("name") or "Test Endpoint").strip(),
        "url": norm_url,
        "enabled": True,
    }]
    fn_send_ap = _get_app_attr("send_apprise_notification", send_apprise_notification)
    success, msg, results = fn_send_ap(test_title, test_body, notify_type="info", channels=temp_channel)
    return jsonify({"success": success, "message": msg, "details": results})


@settings_bp.route("/api/settings/remote-source/test", methods=["POST"], endpoint="api_test_remote_source")
def api_test_remote_source():
    """Test connection to remote source and execute command, returning stdout and parsed services."""
    stored = get_settings()
    data = request.get_json(silent=True) or request.form.to_dict()

    params = {
        "remote_source_type": (data.get("remote_source_type") or stored.get("remote_source_type") or "ssh").strip().lower(),
        "remote_source_host": (data.get("remote_source_host") if "remote_source_host" in data else stored.get("remote_source_host") or "").strip(),
        "remote_source_port": (data.get("remote_source_port") if "remote_source_port" in data else stored.get("remote_source_port") or "").strip(),
        "remote_source_username": (data.get("remote_source_username") if "remote_source_username" in data else stored.get("remote_source_username") or "").strip(),
        "remote_source_auth_type": (data.get("remote_source_auth_type") or stored.get("remote_source_auth_type") or "password").strip().lower(),
        "remote_source_password": data.get("remote_source_password") or stored.get("remote_source_password") or "",
        "remote_source_key": data.get("remote_source_key") or stored.get("remote_source_key") or "",
        "remote_source_command": (data.get("remote_source_command") if "remote_source_command" in data else stored.get("remote_source_command") or "").strip(),
        "remote_source_timeout": (data.get("remote_source_timeout") or stored.get("remote_source_timeout") or "10").strip(),
    }

    if not params["remote_source_port"]:
        params["remote_source_port"] = "22" if params["remote_source_type"] == "ssh" else "23"

    success, output, services = execute_remote_source(params)
    return jsonify({
        "success": success,
        "output": output,
        "services": services,
        "count": len(services),
        "error": "" if success else output,
    })


@settings_bp.route("/api/services/remote-fetch", methods=["POST", "GET"], endpoint="api_fetch_remote_services")
def api_fetch_remote_services():
    """Execute configured remote source command and return services for Quick Text Import."""
    stored = get_settings()
    if not stored.get("remote_source_host"):
        return jsonify({
            "success": False,
            "error": "No remote source host configured. Please configure it in Settings -> Service source.",
            "services": [],
            "count": 0,
        }), 400
    if not stored.get("remote_source_command"):
        return jsonify({
            "success": False,
            "error": "No remote command configured. Please configure it in Settings -> Service source.",
            "services": [],
            "count": 0,
        }), 400

    success, output, services = execute_remote_source(stored)
    if not success:
        return jsonify({
            "success": False,
            "error": output,
            "services": [],
            "count": 0,
        }), 400

    return jsonify({
        "success": True,
        "output": output,
        "services": services,
        "count": len(services),
    })


@settings_bp.route("/api/settings/icons/status", methods=["GET"], endpoint="api_get_icons_status")
def api_get_icons_status():
    """Return live status of icon regeneration background jobs."""
    with ICON_JOB_LOCK:
        return jsonify({
            "manufacturer": dict(ICON_JOB_STATUS["manufacturer"]),
            "service": dict(ICON_JOB_STATUS["service"]),
        })


@settings_bp.route("/api/settings/icons/regenerate", methods=["POST"], endpoint="api_regenerate_icons")
def api_regenerate_icons():
    """Trigger background icon regeneration for either manufacturer or service category."""
    data = request.get_json(silent=True) or request.form.to_dict()
    category = (data.get("category") or "manufacturer").strip().lower()
    force = bool(data.get("force", False))
    exclude_paused = bool(data.get("exclude_paused", False))
    if category not in ("manufacturer", "service"):
        return jsonify({"success": False, "error": "Invalid category. Must be 'manufacturer' or 'service'."}), 400

    with ICON_JOB_LOCK:
        st = ICON_JOB_STATUS[category]
        if st["running"]:
            st["queued"] = True
            return jsonify({
                "success": True,
                "queued": True,
                "message": f"A regeneration job for {category} icons is already running. Your request has been queued.",
            })

        st["running"] = True
        st["queued"] = False
        st["total"] = 0
        st["processed"] = 0
        st["success"] = 0
        st["status_text"] = "Starting..."

    t = threading.Thread(
        target=_run_icon_regeneration_worker,
        args=(category, force, exclude_paused),
        name=f"IconRegenWorker-{category}",
        daemon=True,
    )
    t.start()

    return jsonify({
        "success": True,
        "queued": False,
        "message": f"Icon regeneration for {category} icons started in background.",
    })


@settings_bp.route("/api/settings/icons/list", methods=["GET"], endpoint="api_list_cached_icons")
def api_list_cached_icons():
    """Return all cached icon files for the given category with metadata."""
    category = request.args.get("category", "manufacturer").strip().lower()
    target_dir = get_manufacturer_icons_dir() if category == "manufacturer" else get_service_icons_dir()
    url_prefix = "/static/manufacturer-icons/" if category == "manufacturer" else "/static/service-icons/"

    icons = []
    if target_dir.is_dir():
        for f in sorted(target_dir.iterdir(), key=lambda p: p.name.lower()):
            if f.is_file() and f.suffix.lower() in (".png", ".ico", ".jpg", ".svg", ".webp", ".gif"):
                try:
                    size = f.stat().st_size
                    icons.append({
                        "filename": f.name,
                        "name": f.stem.replace("_", " "),
                        "url": f"{url_prefix}{f.name}",
                        "size_bytes": size,
                        "size_display": f"{size / 1024:.1f} KB" if size >= 1024 else f"{size} B",
                    })
                except Exception:
                    pass

    return jsonify({"success": True, "category": category, "icons": icons, "count": len(icons)})


@settings_bp.route("/api/settings/icons/delete-one", methods=["POST"], endpoint="api_delete_one_icon")
def api_delete_one_icon():
    """Delete a single cached icon file."""
    data = request.get_json(silent=True) or request.form.to_dict()
    category = (data.get("category") or "manufacturer").strip().lower()
    filename = (data.get("filename") or "").strip()

    if category not in ("manufacturer", "service"):
        return jsonify({"success": False, "error": "Invalid category."}), 400
    if not filename:
        return jsonify({"success": False, "error": "Filename is required."}), 400

    clean_filename = os.path.basename(filename)
    if not clean_filename or clean_filename != filename:
        return jsonify({"success": False, "error": "Invalid filename format."}), 400

    target_dir = get_manufacturer_icons_dir() if category == "manufacturer" else get_service_icons_dir()
    target_path = target_dir / clean_filename

    if target_path.is_file():
        try:
            target_path.unlink()
            from services.icons import invalidate_icon_dir_cache
            invalidate_icon_dir_cache(target_dir)
            return jsonify({"success": True, "message": f"Icon '{clean_filename}' deleted successfully."})
        except Exception as exc:
            return jsonify({"success": False, "error": f"Failed to delete file: {exc}"}), 500

    return jsonify({"success": False, "error": f"Icon '{clean_filename}' not found."}), 404


@settings_bp.route("/api/settings/icons/delete-all", methods=["POST"], endpoint="api_delete_all_icons")
def api_delete_all_icons():
    """Delete all cached icons for the specified category."""
    data = request.get_json(silent=True) or request.form.to_dict()
    category = (data.get("category") or "manufacturer").strip().lower()

    if category not in ("manufacturer", "service"):
        return jsonify({"success": False, "error": "Invalid category."}), 400

    target_dir = get_manufacturer_icons_dir() if category == "manufacturer" else get_service_icons_dir()
    deleted_count = 0

    if target_dir.is_dir():
        for f in list(target_dir.iterdir()):
            if f.is_file() and f.suffix.lower() in (".png", ".ico", ".jpg", ".svg", ".webp", ".gif"):
                try:
                    f.unlink()
                    deleted_count += 1
                except Exception:
                    pass

    if deleted_count > 0:
        from services.icons import invalidate_icon_dir_cache
        invalidate_icon_dir_cache(target_dir)

    return jsonify({
        "success": True,
        "deleted_count": deleted_count,
        "message": f"Successfully deleted {deleted_count} cached {category} icon(s).",
    })


@settings_bp.route("/api/settings/icons/mappings", methods=["GET"], endpoint="api_get_icon_mappings")
def api_get_icon_mappings():
    """Return all icon mapping dictionaries and lists."""
    return jsonify({
        "success": True,
        "known_manufacturer_domains": get_known_manufacturer_domains(),
        "manufacturer_name_aliases": get_manufacturer_name_aliases(),
        "regional_prefixes": get_regional_prefixes(),
        "known_service_domains": get_known_service_domains(),
        "html_content_icon_mappings": get_html_content_icon_mappings(),
        "ignored_icon_hashes": sorted(list(get_ignored_icon_hashes())),
        "corporate_suffixes": get_corporate_suffixes(),
    })


@settings_bp.route("/api/settings/icons/mappings/save", methods=["POST"], endpoint="api_save_icon_mappings")
def api_save_icon_mappings():
    """Save an updated icon mapping structure to DB settings."""
    payload = request.get_json(silent=True) or {}
    mapping_type = payload.get("type", "").strip()
    data = payload.get("data")

    allowed_types = (
        "known_manufacturer_domains",
        "manufacturer_name_aliases",
        "regional_prefixes",
        "known_service_domains",
        "html_content_icon_mappings",
        "ignored_icon_hashes",
        "corporate_suffixes",
    )
    if mapping_type not in allowed_types:
        return jsonify({"success": False, "error": f"Invalid mapping type: '{mapping_type}'."}), 400

    if mapping_type in ("known_manufacturer_domains", "manufacturer_name_aliases", "known_service_domains"):
        if not isinstance(data, dict):
            return jsonify({"success": False, "error": "Data must be a key-value object."}), 400
        cleaned = {str(k).strip().lower(): str(v).strip() for k, v in data.items() if str(k).strip() and str(v).strip()}
        serialized = json.dumps(cleaned)
    elif mapping_type == "regional_prefixes":
        if not isinstance(data, list):
            return jsonify({"success": False, "error": "Data must be a list of prefix strings."}), 400
        cleaned = [str(x).strip().lower() for x in data if str(x).strip()]
        serialized = json.dumps(cleaned)
    elif mapping_type == "corporate_suffixes":
        if not isinstance(data, list):
            return jsonify({"success": False, "error": "Data must be a list of corporate suffix strings."}), 400
        cleaned = [str(x).strip().lower() for x in data if str(x).strip()]
        serialized = json.dumps(cleaned)
    elif mapping_type == "ignored_icon_hashes":
        if not isinstance(data, list):
            return jsonify({"success": False, "error": "Data must be a list of MD5 hash strings."}), 400
        cleaned = []
        for h in data:
            h_str = str(h).strip().lower()
            if h_str and len(h_str) == 32 and re.match(r"^[0-9a-f]{32}$", h_str):
                cleaned.append(h_str)
        serialized = json.dumps(sorted(list(set(cleaned))))
    elif mapping_type == "html_content_icon_mappings":
        if not isinstance(data, list):
            return jsonify({"success": False, "error": "Data must be a list of [pattern, target] pairs."}), 400
        cleaned = []
        for item in data:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                p, t = str(item[0]).strip(), str(item[1]).strip()
                if p and t:
                    cleaned.append([p, t])
        serialized = json.dumps(cleaned)

    try:
        conn = get_db_connection()
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
            (mapping_type, serialized),
        )
        conn.commit()
        conn.close()
        from core.database import invalidate_settings_cache
        invalidate_settings_cache()
        return jsonify({"success": True, "message": f"Mapping '{mapping_type}' saved successfully."})
    except Exception as exc:
        return jsonify({"success": False, "error": f"Database error saving mapping: {exc}"}), 500


@settings_bp.route("/api/settings/icons/mappings/reset", methods=["POST"], endpoint="api_reset_icon_mappings")
def api_reset_icon_mappings():
    """Reset a specific icon mapping structure or all mappings to default."""
    payload = request.get_json(silent=True) or {}
    mapping_type = payload.get("type", "").strip()

    defaults = {
        "known_manufacturer_domains": json.dumps(DEFAULT_KNOWN_MANUFACTURER_DOMAINS),
        "manufacturer_name_aliases": json.dumps(DEFAULT_MANUFACTURER_NAME_ALIASES),
        "regional_prefixes": json.dumps(DEFAULT_REGIONAL_PREFIXES),
        "known_service_domains": json.dumps(DEFAULT_KNOWN_SERVICE_DOMAINS),
        "html_content_icon_mappings": json.dumps(DEFAULT_HTML_CONTENT_ICON_MAPPINGS),
        "ignored_icon_hashes": json.dumps(DEFAULT_IGNORED_ICON_HASHES),
        "corporate_suffixes": json.dumps(DEFAULT_CORPORATE_SUFFIXES),
    }

    if mapping_type not in defaults:
        return jsonify({"success": False, "error": f"Invalid mapping type: '{mapping_type}'."}), 400

    try:
        conn = get_db_connection()
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
            (mapping_type, defaults[mapping_type]),
        )
        conn.commit()
        conn.close()
        from core.database import invalidate_settings_cache
        invalidate_settings_cache()
        return jsonify({
            "success": True,
            "message": f"Reset '{mapping_type}' to defaults successfully.",
            "data": json.loads(defaults[mapping_type]),
        })
    except Exception as exc:
        return jsonify({"success": False, "error": f"Database error resetting mapping: {exc}"}), 500


# ── Scanner & Probing Settings APIs ──────────────────────────────────────────

@settings_bp.route("/api/settings/scanner", methods=["GET"], endpoint="api_get_scanner_settings")
def api_get_scanner_settings():
    """Return all scanner configuration and port lists."""
    return jsonify({
        "success": True,
        "common_ports": get_common_ports(),
        "https_ports": sorted(list(get_https_ports())),
        "scan_interval_minutes": get_scan_interval_minutes(),
        "history_retention_days": get_history_retention_days(),
        "scan_workers": get_scan_workers(),
        "maclookup_api_key": get_maclookup_api_key(),
        "mac_arp_priming_enabled": get_mac_arp_priming_enabled(),
        "mac_netbios_enabled": get_mac_netbios_enabled(),
        "mac_snmp_enabled": get_mac_snmp_enabled(),
        "mac_snmp_community": get_mac_snmp_community(),
        "replace_loopback_ip_enabled": get_replace_loopback_ip_enabled(),
        "server_lan_ip_override": get_server_lan_ip_override(),
        "detected_host_lan_ip": _get_host_primary_lan_ip(),
    })


@settings_bp.route("/api/settings/scanner/save", methods=["POST"], endpoint="api_save_scanner_settings")
def api_save_scanner_settings():
    """Save updated scanner settings and port lists."""
    payload = request.get_json(silent=True) or {}
    conn = get_db_connection()
    try:
        # Common Ports
        if "common_ports" in payload:
            raw_ports = payload["common_ports"]
            if not isinstance(raw_ports, list):
                return jsonify({"success": False, "error": "common_ports must be a list of port numbers."}), 400
            cleaned_ports = []
            for p in raw_ports:
                try:
                    p_int = int(p)
                    if 1 <= p_int <= 65535 and p_int not in cleaned_ports:
                        cleaned_ports.append(p_int)
                except (ValueError, TypeError):
                    continue
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('common_ports', ?)", (json.dumps(cleaned_ports),))

        # HTTPS Ports
        if "https_ports" in payload:
            raw_https = payload["https_ports"]
            if not isinstance(raw_https, (list, set)):
                return jsonify({"success": False, "error": "https_ports must be a list of port numbers."}), 400
            cleaned_https = []
            for p in raw_https:
                try:
                    p_int = int(p)
                    if 1 <= p_int <= 65535 and p_int not in cleaned_https:
                        cleaned_https.append(p_int)
                except (ValueError, TypeError):
                    continue
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('https_ports', ?)", (json.dumps(cleaned_https),))

        # Scan Interval
        old_interval = get_scan_interval_minutes()
        new_interval = old_interval
        if "scan_interval_minutes" in payload and payload["scan_interval_minutes"] is not None:
            try:
                new_interval = max(1, int(payload["scan_interval_minutes"]))
                conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('scan_interval_minutes', ?)", (str(new_interval),))
            except (ValueError, TypeError):
                pass

        # History Retention Days
        if "history_retention_days" in payload and payload["history_retention_days"] is not None:
            try:
                retention = max(1, int(payload["history_retention_days"]))
                conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('history_retention_days', ?)", (str(retention),))
            except (ValueError, TypeError):
                pass

        # Scan Workers
        if "scan_workers" in payload and payload["scan_workers"] is not None:
            try:
                workers = max(1, min(50, int(payload["scan_workers"])))
                conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('scan_workers', ?)", (str(workers),))
            except (ValueError, TypeError):
                pass

        # MACLookup API Key
        if "maclookup_api_key" in payload and payload["maclookup_api_key"] is not None:
            key_val = str(payload["maclookup_api_key"]).strip()
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('maclookup_api_key', ?)", (key_val,))

        # MAC Discovery Settings
        if "mac_arp_priming_enabled" in payload and payload["mac_arp_priming_enabled"] is not None:
            val = "1" if bool(payload["mac_arp_priming_enabled"]) and str(payload["mac_arp_priming_enabled"]).lower() not in ("0", "false") else "0"
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('mac_arp_priming_enabled', ?)", (val,))

        if "mac_netbios_enabled" in payload and payload["mac_netbios_enabled"] is not None:
            val = "1" if bool(payload["mac_netbios_enabled"]) and str(payload["mac_netbios_enabled"]).lower() not in ("0", "false") else "0"
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('mac_netbios_enabled', ?)", (val,))

        if "mac_snmp_enabled" in payload and payload["mac_snmp_enabled"] is not None:
            val = "1" if bool(payload["mac_snmp_enabled"]) and str(payload["mac_snmp_enabled"]).lower() not in ("0", "false") else "0"
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('mac_snmp_enabled', ?)", (val,))

        if "mac_snmp_community" in payload and payload["mac_snmp_community"] is not None:
            comm = str(payload["mac_snmp_community"]).strip() or "public"
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('mac_snmp_community', ?)", (comm,))

        # Loopback & Server LAN IP Settings
        if "replace_loopback_ip_enabled" in payload and payload["replace_loopback_ip_enabled"] is not None:
            val = "1" if bool(payload["replace_loopback_ip_enabled"]) and str(payload["replace_loopback_ip_enabled"]).lower() not in ("0", "false") else "0"
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('replace_loopback_ip_enabled', ?)", (val,))

        if "server_lan_ip_override" in payload and payload["server_lan_ip_override"] is not None:
            ip_val = str(payload["server_lan_ip_override"]).strip()
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('server_lan_ip_override', ?)", (ip_val,))

        conn.commit()
        conn.close()

        if new_interval != old_interval:
            fn_resched = _get_app_attr("reschedule_scan_job", reschedule_scan_job)
            if callable(fn_resched):
                fn_resched(new_interval)

        return jsonify({"success": True, "message": "Scanner settings saved successfully."})
    except Exception as exc:
        conn.close()
        return jsonify({"success": False, "error": f"Database error saving scanner settings: {exc}"}), 500


@settings_bp.route("/api/settings/scanner/reset", methods=["POST"], endpoint="api_reset_scanner_settings")
def api_reset_scanner_settings():
    """Reset scanner settings or ports to default values."""
    payload = request.get_json(silent=True) or {}
    reset_target = (payload.get("target") or "all").strip().lower()

    conn = get_db_connection()
    try:
        if reset_target in ("common_ports", "all"):
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('common_ports', ?)", (json.dumps(DEFAULT_COMMON_PORTS),))
        if reset_target in ("https_ports", "all"):
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('https_ports', ?)", (json.dumps(sorted(list(DEFAULT_HTTPS_PORTS))),))
        if reset_target in ("timing", "all"):
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('scan_interval_minutes', ?)", (str(DEFAULT_SCAN_INTERVAL_MINUTES),))
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('history_retention_days', ?)", (str(DEFAULT_HISTORY_RETENTION_DAYS),))
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('scan_workers', ?)", (str(DEFAULT_SCAN_WORKERS),))
            fn_resched = _get_app_attr("reschedule_scan_job", reschedule_scan_job)
            if callable(fn_resched):
                fn_resched(DEFAULT_SCAN_INTERVAL_MINUTES)
        if reset_target in ("mac_discovery", "loopback_ip", "all"):
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('mac_arp_priming_enabled', ?)", ("1" if DEFAULT_MAC_ARP_PRIMING_ENABLED else "0",))
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('mac_netbios_enabled', ?)", ("1" if DEFAULT_MAC_NETBIOS_ENABLED else "0",))
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('mac_snmp_enabled', ?)", ("1" if DEFAULT_MAC_SNMP_ENABLED else "0",))
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('mac_snmp_community', ?)", (DEFAULT_MAC_SNMP_COMMUNITY,))
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('replace_loopback_ip_enabled', ?)", ("1" if DEFAULT_REPLACE_LOOPBACK_IP_ENABLED else "0",))
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('server_lan_ip_override', ?)", (DEFAULT_SERVER_LAN_IP_OVERRIDE,))
        conn.commit()
        conn.close()

        return jsonify({
            "success": True,
            "message": f"Reset '{reset_target}' to defaults successfully.",
            "common_ports": get_common_ports(),
            "https_ports": sorted(list(get_https_ports())),
            "scan_interval_minutes": get_scan_interval_minutes(),
            "history_retention_days": get_history_retention_days(),
            "scan_workers": get_scan_workers(),
            "mac_arp_priming_enabled": get_mac_arp_priming_enabled(),
            "mac_netbios_enabled": get_mac_netbios_enabled(),
            "mac_snmp_enabled": get_mac_snmp_enabled(),
            "mac_snmp_community": get_mac_snmp_community(),
            "replace_loopback_ip_enabled": get_replace_loopback_ip_enabled(),
            "server_lan_ip_override": get_server_lan_ip_override(),
            "detected_host_lan_ip": _get_host_primary_lan_ip(),
        })
    except Exception as exc:
        conn.close()
        return jsonify({"success": False, "error": f"Database error resetting scanner settings: {exc}"}), 500


# ── Remote Source Safety Pattern APIs ─────────────────────────────────────────

@settings_bp.route("/api/settings/remote-source/safety", methods=["GET"], endpoint="api_get_remote_safety_patterns")
def api_get_remote_safety_patterns():
    """Return default and effective dangerous remote command patterns."""
    return jsonify({
        "success": True,
        "default_patterns": DEFAULT_DANGEROUS_REMOTE_COMMAND_PATTERNS,
        "effective_patterns": get_dangerous_remote_patterns(),
    })


@settings_bp.route("/api/settings/remote-source/safety/save", methods=["POST"], endpoint="api_save_remote_safety_patterns")
def api_save_remote_safety_patterns():
    """Save custom dangerous remote command patterns."""
    payload = request.get_json(silent=True) or {}
    patterns = payload.get("patterns")
    if not isinstance(patterns, list):
        return jsonify({"success": False, "error": "Patterns must be a list of regex strings."}), 400
    cleaned = []
    for p in patterns:
        p_str = str(p).strip()
        if p_str:
            try:
                re.compile(p_str)
                if p_str not in cleaned:
                    cleaned.append(p_str)
            except re.error as ex:
                return jsonify({"success": False, "error": f"Invalid regular expression '{p_str}': {ex}"}), 400
    try:
        conn = get_db_connection()
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('dangerous_remote_patterns', ?)", (json.dumps(cleaned),))
        conn.commit()
        conn.close()
        return jsonify({"success": True, "message": "Remote safety patterns saved successfully."})
    except Exception as exc:
        return jsonify({"success": False, "error": f"Database error: {exc}"}), 500


@settings_bp.route("/api/settings/remote-source/safety/reset", methods=["POST"], endpoint="api_reset_remote_safety_patterns")
def api_reset_remote_safety_patterns():
    """Reset custom dangerous remote command patterns to factory defaults."""
    try:
        conn = get_db_connection()
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('dangerous_remote_patterns', '[]')")
        conn.commit()
        conn.close()
        return jsonify({
            "success": True,
            "message": "Reset safety patterns to defaults successfully.",
            "patterns": DEFAULT_DANGEROUS_REMOTE_COMMAND_PATTERNS,
        })
    except Exception as exc:
        return jsonify({"success": False, "error": f"Database error: {exc}"}), 500


@settings_bp.route("/api/settings/backup/export", methods=["POST"], endpoint="api_backup_export")
@login_required
def api_backup_export():
    """Export encrypted settings package as a downloadable attachment."""
    from flask import Response
    from datetime import datetime

    password = request.form.get("password") or ""
    if not password.strip():
        # Also check JSON body if posted as application/json
        data = request.get_json(silent=True) or {}
        password = data.get("password", "")

    if not password or not str(password).strip():
        return jsonify({"success": False, "error": "Password is required to export settings."}), 400

    try:
        encrypted_bytes = export_settings_encrypted(password.strip())
        now_tag = datetime.now().strftime("%Y%m%d-%H%M%S")
        filename = f"pulsecheck-settings-{now_tag}.pulsecheck-settings"

        return Response(
            encrypted_bytes,
            mimetype="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Content-Type": "application/octet-stream",
            },
        )
    except Exception as exc:
        return jsonify({"success": False, "error": f"Failed to export settings: {exc}"}), 500


@settings_bp.route("/api/settings/backup/import", methods=["POST"], endpoint="api_backup_import")
@login_required
def api_backup_import():
    """Import encrypted settings package and trigger graceful server restart."""
    password = request.form.get("password") or ""
    if not password.strip():
        return jsonify({"success": False, "error": "Decryption password is required."}), 400

    uploaded_file = request.files.get("file")
    if not uploaded_file:
        return jsonify({"success": False, "error": "No settings backup file was uploaded."}), 400

    try:
        content_bytes = uploaded_file.read()
    except Exception as exc:
        return jsonify({"success": False, "error": f"Could not read uploaded file: {exc}"}), 400

    if not content_bytes:
        return jsonify({"success": False, "error": "Uploaded file is empty."}), 400

    success, message, count = import_settings_encrypted(content_bytes, password.strip())
    if not success:
        return jsonify({"success": False, "error": message}), 400

    # Trigger graceful restart after 1.0 second delay to allow response delivery
    trigger_server_restart(delay_seconds=1.0)

    return jsonify({
        "success": True,
        "message": f"{message} PulseCheck is restarting to apply changes...",
        "count": count,
        "restarting": True,
    })


# ── Authorized Users CRUD Endpoints ─────────────────────────────────────────

@settings_bp.route("/api/settings/users", methods=["GET"], endpoint="api_list_users")
@login_required
def api_list_users():
    users = get_authorized_users()
    return jsonify({
        "success": True,
        "users": [
            {
                "id": u["id"],
                "identifier": u["identifier"],
                "display_name": u["display_name"] or "",
                "created_at": u["created_at"],
                "updated_at": u["updated_at"],
            }
            for u in users
        ],
    })


@settings_bp.route("/api/settings/users/add", methods=["POST"], endpoint="api_add_user")
@login_required
def api_add_user():
    data = request.get_json(silent=True) or request.form
    identifier = (data.get("identifier") or "").strip()
    display_name = (data.get("display_name") or "").strip()

    if not identifier:
        return jsonify({"success": False, "error": "User identifier (e.g. email or username) is required."}), 400

    if get_authorized_user_by_identifier(identifier) is not None:
        return jsonify({"success": False, "error": f"A user with identifier '{identifier}' already exists."}), 400

    try:
        user_id = add_authorized_user(identifier, display_name)
        return jsonify({
            "success": True,
            "message": f"User '{identifier}' added successfully.",
            "user": {
                "id": user_id,
                "identifier": identifier,
                "display_name": display_name,
            },
        })
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 500


@settings_bp.route("/api/settings/users/<int:user_id>/update", methods=["POST"], endpoint="api_update_user")
@login_required
def api_update_user(user_id):
    existing = get_authorized_user_by_id(user_id)
    if not existing:
        return jsonify({"success": False, "error": "User not found."}), 404

    data = request.get_json(silent=True) or request.form
    identifier = (data.get("identifier") or "").strip()
    display_name = (data.get("display_name") or "").strip()

    if not identifier:
        return jsonify({"success": False, "error": "User identifier cannot be empty."}), 400

    conflict = get_authorized_user_by_identifier(identifier)
    if conflict and conflict["id"] != user_id:
        return jsonify({"success": False, "error": f"Another user already has identifier '{identifier}'."}), 400

    try:
        updated = update_authorized_user(user_id, identifier, display_name)
        if not updated:
            return jsonify({"success": False, "error": "Failed to update user."}), 500
        return jsonify({
            "success": True,
            "message": f"User '{identifier}' updated successfully.",
            "user": {
                "id": user_id,
                "identifier": identifier,
                "display_name": display_name,
            },
        })
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 500


@settings_bp.route("/api/settings/users/<int:user_id>/delete", methods=["POST"], endpoint="api_delete_user")
@login_required
def api_delete_user(user_id):
    existing = get_authorized_user_by_id(user_id)
    if not existing:
        return jsonify({"success": False, "error": "User not found."}), 404

    identifier = existing["identifier"]
    try:
        deleted = delete_authorized_user(user_id)
        if not deleted:
            return jsonify({"success": False, "error": "Could not delete user."}), 500
        return jsonify({
            "success": True,
            "message": f"User '{identifier}' deleted successfully.",
        })
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 500

