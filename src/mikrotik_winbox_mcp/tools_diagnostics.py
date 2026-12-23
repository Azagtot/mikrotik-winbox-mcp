from __future__ import annotations

import ipaddress
import re
import socket
import struct
import time

from mcp.server.mcpserver.exceptions import ToolError

from .core import run, server


@server.tool()
def logs(limit: int = 50) -> str:
    """Return the most recent log entries. limit is clamped to 1..500."""
    limit = max(1, min(int(limit), 500))
    output = run("/log/print without-paging", timeout=45.0)
    lines = output.splitlines()
    if not lines:
        return "No log entries returned."
    return "\n".join(lines[-limit:])


@server.tool()
def ping(address: str, count: int = 4) -> str:
    """Ping a host/IP from the router using RouterOS /ping. count is 1..20."""
    address = address.strip()
    if '%' in address and not re.fullmatch(r'[0-9A-Fa-f:]+%[A-Za-z0-9_.-]+', address):
        raise ToolError('Invalid IPv6 address scope')
    try:
        ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", address):
            raise ToolError("address must be an IP address or hostname")
    count = max(1, min(int(count), 20))
    timeout = max(15.0, count * 3.0 + 2.0)
    return run(f"/ping {address} count={count}", timeout=timeout)


@server.tool()
def netwatch_list() -> str:
    """Show Netwatch probe entries and their status."""
    return run("/tool/netwatch/print detail without-paging") or "(no Netwatch entries)"


_MNDP_TYPES = {
    1: "mac",
    5: "identity",
    7: "version",
    8: "platform",
    10: "uptime",
    11: "software_id",
    12: "board",
    15: "ipv6",
    16: "interface",
    17: "ipv4",
}


def _format_mac(data: bytes) -> str:
    return ":".join(f"{b:02X}" for b in data)


def _parse_mndp(data: bytes) -> dict[str, str]:
    info: dict[str, str] = {}
    pos = 4
    while pos + 4 <= len(data):
        t, ln = struct.unpack(">HH", data[pos : pos + 4])
        pos += 4
        if pos + ln > len(data):
            break
        val = data[pos : pos + ln]
        pos += ln
        name = _MNDP_TYPES.get(t)
        if not name:
            continue
        if name in ("mac",):
            info[name] = _format_mac(val)
        elif name == "ipv4" and len(val) == 4:
            info[name] = ".".join(str(b) for b in val)
        elif name in ("ipv6",) and len(val) == 16:
            addr = str(ipaddress.IPv6Address(val))
            info[name] = f"{info[name]}, {addr}" if name in info else addr
        elif name == "uptime" and len(val) == 4:
            seconds = struct.unpack("<I", val)[0]
            info[name] = f"{seconds // 86400}d{(seconds % 86400) // 3600}h{(seconds % 3600) // 60}m"
        else:
            try:
                text = val.rstrip(b"\x00").decode("utf-8", errors="replace")
                info[name] = f"{info[name]}, {text}" if name in info else text
            except Exception:
                pass
    return info


@server.tool()
def discover_devices(timeout: int = 5) -> str:
    """Discover MikroTik devices on the local network using MNDP (UDP 5678)."""
    timeout = max(1, min(int(timeout), 30))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(("", 5678))
        sock.settimeout(0.5)
        try:
            sock.sendto(b"\x00\x00\x00\x00", ("255.255.255.255", 5678))
        except OSError:
            pass
        devices: dict[str, dict[str, str]] = {}
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            info = _parse_mndp(data)
            if not info:
                continue
            key = info.get("mac") or addr[0]
            info["address"] = addr[0]
            devices[key] = info
    except OSError as exc:
        raise ToolError(f"MNDP discovery failed: {exc}") from exc
    finally:
        sock.close()
    if not devices:
        return f"No MNDP devices discovered within {timeout}s."
    lines = [f"Discovered MikroTik devices ({len(devices)}):"]
    for info in devices.values():
        parts = [
            info.get("identity", "(unknown)"),
            f"ip={info.get('ipv4') or info.get('address')}",
        ]
        for key in ("board", "platform", "version", "mac", "uptime", "interface", "software_id"):
            if info.get(key):
                parts.append(f"{key}={info[key]}")
        lines.append("- " + " | ".join(parts))
    return "\n".join(lines)
