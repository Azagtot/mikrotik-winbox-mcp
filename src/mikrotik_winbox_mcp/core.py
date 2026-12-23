from __future__ import annotations

import os
import re
from contextlib import ExitStack
from contextvars import ContextVar
from functools import wraps
from inspect import Parameter, signature
from typing import Any, Iterable

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from .session import WinboxError, WinboxSession
from .routers import manager
from . import safe_mode as safety

_request = ContextVar('router_request', default=None)

_IMMUTABLE_TABLES = (
    "/ip/firewall/filter",
    "/ip/firewall/nat",
    "/ip/firewall/mangle",
    "/ip/firewall/raw",
    "/ipv6/firewall/filter",
    "/ipv6/firewall/nat",
    "/ipv6/firewall/mangle",
    "/ipv6/firewall/raw",
)


def immutable_core_enabled() -> bool:
    value = os.getenv("MIKROTIK_IMMUTABLE_CORE", "false").strip().lower()
    if value not in ("true", "false", "1", "0"):
        raise ValueError("MIKROTIK_IMMUTABLE_CORE must be true or false")
    return value in ("true", "1")


def check_immutable_core(name: str, options: dict[str, Any]) -> None:
    """Block mutations to firewall filter/nat/mangle/raw when MIKROTIK_IMMUTABLE_CORE=true."""
    if not immutable_core_enabled():
        return
    if name.startswith("port_forward_") and name != "port_forward_list":
        raise ToolError("MIKROTIK_IMMUTABLE_CORE: NAT port-forward mutations are blocked.")
    if name in ("run_command", "vulnerability_fix"):
        raise ToolError(f"MIKROTIK_IMMUTABLE_CORE: {name} is blocked while Immutable Core is active.")
    if name.startswith("menu_"):
        raw_path = str(options.get("path", "")).strip().rstrip("/")
        path = raw_path if raw_path.startswith("/") else "/" + raw_path
        if any(path == t or path.startswith(t + "/") for t in _IMMUTABLE_TABLES):
            raise ToolError(
                f"MIKROTIK_IMMUTABLE_CORE: mutations to {path} are blocked (use /ip/firewall/address-list)."
            )

# Unknown exports require confirmation by default. run_command has its own CLI policy.
_READ_ONLY = frozenset('''
client_details client_stats logs ping netwatch_list discover_devices file_list file_download
kid_control_overview lte_overview lte_monitor lte_esim_list menu_print menu_get menu_export
detect_internet_status list_interfaces interface_stats interface_monitor_traffic interface_lists
ethernet_ports ethernet_monitor bridge_info vlan_info ip_addresses routes routing_rules routing_tables
arp_entries ip_neighbors ip_services ip_pools ip_cloud upnp_info dhcp_leases dhcp_server_networks
dhcp_clients dns_info wireguard_info queues_info ppp_info firewall_rules firewall_address_list
firewall_connections active_clients internet_detect port_forward_list quick_setup_summary system_info
system_health system_clock system_license system_packages system_logging system_update_status
system_update_check vulnerability_scan wireless_overview wifi_overview capsman_overview wifi_clients
'''.split())


class RouterServer(MCPServer):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.handlers = []

    def register_groups(self):
        from .catalog import Catalog, read_only_setting
        self._catalog = Catalog(self.handlers, _READ_ONLY, read_only_setting())
        from mcp.server.mcpserver.tools.tool_manager import ToolManager
        self._tool_manager = ToolManager(tools=list(self._catalog.tools.values()))

    async def catalog(self):
        return self._catalog

    def tool(self, *, local=False):
        from mcp.server.mcpserver.tools.base import Tool

        def register(fn):
            self.handlers.append(Tool.from_function(fn))
            return fn
        if local:
            return register

        def decorate(fn):
            name = fn.__name__
            if name == 'discover_devices':
                return register(fn)
            sig = signature(fn, eval_str=True)
            inject = name not in _READ_ONLY and name != 'run_command' and 'confirm' not in sig.parameters

            @wraps(fn)
            def guarded(*pos, router=None, safe_mode=False, **options):
                preview = name in ('menu_add', 'menu_set') and options.get('dry_run') is True
                if inject:
                    confirmed = options.pop('confirm', False)
                    if not preview:
                        require_confirm(confirmed, f'execute {name}')
                write = name not in _READ_ONLY and not preview
                if name == 'run_command':
                    write = options.get('allow_changes', False)
                if write:
                    check_immutable_core(name, options)
                if _request.get() is not None:
                    return fn(*pos, **options)
                # Acquire a lease lazily: validation and dry runs need no connection.
                with ExitStack() as stack:
                    token = _request.set((stack, router, write, name, safe_mode, options))
                    try:
                        result = fn(*pos, **options)
                        current = manager.current.get()
                        if write and current and current.safe.state == 'active':
                            return result + '\nSafe Mode active; changes not committed.'
                        return result
                    finally:
                        _request.reset(token)

            params = [Parameter('router', Parameter.KEYWORD_ONLY, default=None, annotation=str | None)]
            if name in safety.COMPATIBLE:
                params.append(Parameter('safe_mode', Parameter.KEYWORD_ONLY, default=False, annotation=bool))
            if inject:
                params.append(Parameter('confirm', Parameter.KEYWORD_ONLY, default=False, annotation=bool))
            guarded.__signature__ = sig.replace(parameters=[*sig.parameters.values(), *params])
            guarded.__annotations__ = {**fn.__annotations__, **{p.name: p.annotation for p in params}}
            guarded.__doc__ = (fn.__doc__ or '') + '\nrouter: connected alias; mandatory for writes with multiple routers.'
            if inject:
                guarded.__doc__ += '\nRequires confirm=true unless previewing a dry run.'
            return register(guarded)

        return decorate


server = RouterServer(
    "mikrotik-winbox",
    version="0.5.0",
    instructions=(
        "safe_mode=true starts or reuses native Safe Mode. Do not commit without explicit approval. "
        "Use router safe_mode_status; timeout is in seconds. Verify rollback before acknowledging recovery. "
        "MikroTik RouterOS management over the native WinBox protocol on TCP (MIKROTIK_PORT, default 8291). "
        "Pass action and its arguments as top-level fields. Use discovery action mac_interfaces for MAC WinBox (UDP 20561). "
        "Use router actions list and connect. Never request a login password in chat. "
        "Use the local password dialog or OS credential store. Specify router aliases explicitly for writes. "
        "Uses EC-SRP5 authentication and an encrypted M2 terminal session; no SSH, API, "
        "or REST service is required on the router. Covers system, interfaces, IP/DHCP/DNS, "
        "routing, firewall, NAT port forwarding, WireGuard/PPP, wireless/WiFi/CAPsMAN, "
        "LTE/eSIM, Kid Control, files, diagnostics, vulnerability checks, and a generic "
        "Advanced Menu CRUD interface for any RouterOS menu. Read-only tools are safe to "
        "call directly; destructive tools require confirm=true or allow_changes=true."
    ),
)

def get_session() -> WinboxSession:
    current = manager.current.get()
    if current is not None:
        return current
    request = _request.get()
    if request is None:
        raise ToolError('Router operation requires an MCP request.')
    stack, alias, write, name, requested, options = request
    session = stack.enter_context(manager.use(alias, write))
    # Pin the terminal for the whole operation, including multi-command writes.
    stack.enter_context(session._lock)
    safe = session.safe
    if name == 'run_command' and safe.state != 'inactive':
        raise ToolError('Raw CLI is unavailable until Safe Mode is resolved.')
    if write:
        if safe.state not in ('active', 'inactive'):
            raise ToolError(safe.summary())
        if requested or safety.required() or safe.state == 'active':
            if not safety.compatible(name, options):
                raise ToolError(f'{name} is not supported in Safe Mode.')
            safe.enable()
    return session


def close_session() -> None:
    manager.disconnect(shutdown=True)


_CLI_ERROR = re.compile(
    r'^[ \t]*(?:failure:|error:|bad command name\b|syntax error\b|expected (?:end of command|command name|argument)\b|'
    r'no such (?:item|command|interface)\b|input does not match\b|invalid value\b|not enough permissions\b|'
    r'permission denied\b|bad parameter\b|ambiguous value\b|incomplete command\b)[^\r\n]*', re.I | re.M,
)


def run(command: str, timeout: float | None = None) -> str:
    from .redact import redact_secrets

    try:
        output = get_session().run(command, timeout=timeout)
        error = _CLI_ERROR.search(output)
        if error:
            raise ToolError('RouterOS: ' + redact_secrets(error.group().strip()[:240]))
        return redact_secrets(output)
    except WinboxError as exc:
        raise ToolError(redact_secrets(str(exc))) from exc


def multi(commands: Iterable[tuple[str, str]], timeout: float = 30.0) -> str:
    parts: list[str] = []
    for title, command in commands:
        try:
            output = run(command, timeout=timeout)
        except ToolError as exc:
            raise ToolError(f'{title}: {exc}') from exc
        parts.append(f"## {title}\n{output}".rstrip())
    return "\n\n".join(parts)


def multi_optional(
    commands: Iterable[tuple[str, str]],
    timeout: float = 30.0,
    *,
    skip_empty: bool = True,
) -> str:
    """Run optional menu reads, skipping menus/packages that are absent or empty."""
    parts: list[str] = []
    for title, command in commands:
        try:
            output = run(command, timeout=timeout)
        except ToolError as exc:
            message = str(exc).lower()
            if message.startswith((
                'routeros: bad command name',
                'routeros: no such command',
                'routeros: expected command name',
            )):
                continue
            raise ToolError(f'{title}: {exc}') from exc
        if not skip_empty or output.strip():
            parts.append(f"## {title}\n{output}".rstrip())
    return "\n\n".join(parts) if parts else "(no entries)"


_SAFE_VALUE_RE = re.compile(r"[A-Za-z0-9_.:/@+\-]+")


def _value_text(value: Any) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if value is None:
        return ""
    if isinstance(value, (int, float)):
        return str(value)
    return str(value)


def ros_value(value: Any) -> str:
    """Format a scalar value for a RouterOS command argument."""
    if isinstance(value, (list, tuple)):
        return ",".join(ros_value_item(item) for item in value)
    if isinstance(value, bool):
        return "yes" if value else "no"
    if value is None:
        return '""'
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if text and _SAFE_VALUE_RE.fullmatch(text):
        return text
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def ros_value_item(value: Any) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if text and _SAFE_VALUE_RE.fullmatch(text):
        return text
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


_ATTR_KEY_RE = re.compile(r"[A-Za-z0-9_.\-]+")


def attrs_to_args(attributes: dict[str, Any]) -> str:
    parts: list[str] = []
    for key, value in attributes.items():
        if not isinstance(key, str) or not _ATTR_KEY_RE.fullmatch(key):
            raise ToolError(f"Invalid attribute name: {key!r}")
        if value is None:
            continue
        parts.append(f"{key}={ros_value(value)}")
    return " ".join(parts)


_MENU_PATH_RE = re.compile(r"/[A-Za-z0-9_\-]+(?:/[A-Za-z0-9_\-]+)*")


def validate_menu_path(path: str) -> str:
    path = path.strip().rstrip("/")
    if not path.startswith("/"):
        path = "/" + path
    if not _MENU_PATH_RE.fullmatch(path):
        raise ToolError(
            "path must look like /ip/route or /system/script (letters, digits, _ and - only)"
        )
    return path


def validate_selector(where: str) -> str:
    where = where.strip()
    if where.lower().startswith("where "):
        where = where[6:].strip()
    if not where:
        raise ToolError("where selector must not be empty")
    if not where.isprintable() or any(ch in where for ch in ';[]$\\{}'):
        raise ToolError('Invalid control or scripting character in selector')
    return where


def find_where(where: str) -> str:
    return f"[find where {validate_selector(where)}]"


def name_where(name: str) -> str:
    return f"name={ros_value(name)}"


def require_confirm(confirm: bool, action: str) -> None:
    if not confirm:
        raise ToolError(
            f"This will {action}. Re-run with confirm=true to proceed."
        )
