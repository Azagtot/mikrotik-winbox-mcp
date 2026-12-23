from __future__ import annotations

import ipaddress
import re
from typing import Literal

from mcp.server.mcpserver.exceptions import ToolError

from . import core
from .core import multi, multi_optional, require_confirm, ros_value, run, server


@server.tool()
def detect_internet_status() -> str:
    """Read native RouterOS Detect Internet settings and interface states, not a ping test."""
    return multi_optional([('Settings', '/interface/detect-internet/print'),
                           ('States', '/interface/detect-internet/state/print without-paging')])


@server.tool()
def set_detect_internet(interface_list: str, confirm: bool = False) -> str:
    """Set Detect Internet's interface list (none disables). May create DHCP clients and routes."""
    require_confirm(confirm, 'change RouterOS Detect Internet and potentially affect routing')
    if not re.fullmatch(r'[A-Za-z0-9_. -]+', interface_list) or not interface_list.strip():
        raise ToolError('Expected an interface list name')
    return run('/interface/detect-internet/set detect-interface-list=' + ros_value(interface_list.strip())) or 'Detect Internet updated.'


@server.tool()
def set_upnp(enabled: bool, confirm: bool = False) -> str:
    """Toggle UPnP using existing interface roles. Enabling permits dynamic port forwards."""
    require_confirm(confirm, 'change UPnP port mapping availability')
    return run(f'/ip/upnp/set enabled={ros_value(enabled)}') or 'UPnP updated.'


def _arg(value: str, field: str) -> str:
    value = value.strip()
    if not value:
        raise ToolError(f"{field} must not be empty")
    if not value.isprintable() or any(ch in value for ch in ';$[]'):
        raise ToolError(f'Invalid control or scripting character in {field}')
    return ros_value(value)


@server.tool()
def list_interfaces() -> str:
    """List all router interfaces with status, type, and MAC addresses."""
    return run("/interface/print without-paging")


@server.tool()
def interface_stats() -> str:
    """List interfaces with traffic counters (rx/tx bytes and packets)."""
    return run("/interface/print stats without-paging")


@server.tool()
def interface_monitor_traffic(interface: str) -> str:
    """Show a one-shot live traffic sample (rx/tx rate) for an interface."""
    return run(f"/interface/monitor-traffic {_arg(interface, 'interface')} once", timeout=15.0)


@server.tool()
def interface_lists() -> str:
    """Show interface lists (LAN/WAN/custom) and their member interfaces."""
    return multi(
        [
            ("Lists", "/interface/list/print without-paging"),
            ("Members", "/interface/list/member/print without-paging"),
        ]
    )


@server.tool()
def ethernet_ports() -> str:
    """List physical ethernet ports and their configuration."""
    return run("/interface/ethernet/print without-paging")


@server.tool()
def ethernet_monitor(interface: str) -> str:
    """Show link status and negotiation details for an ethernet port."""
    return run(f"/interface/ethernet/monitor {_arg(interface, 'interface')} once", timeout=15.0)


@server.tool()
def bridge_info() -> str:
    """Show bridges, bridge ports, and bridge VLAN configuration."""
    return multi_optional(
        [
            ("Bridges", "/interface/bridge/print detail without-paging"),
            ("Ports", "/interface/bridge/port/print detail without-paging"),
            ("VLANs", "/interface/bridge/vlan/print detail without-paging"),
        ]
    )


@server.tool()
def vlan_info() -> str:
    """List VLAN interfaces."""
    return run("/interface/vlan/print detail without-paging")


@server.tool()
def ip_addresses() -> str:
    """List configured and dynamic IPv4 addresses."""
    return run("/ip/address/print without-paging")


@server.tool()
def routes() -> str:
    """Show the IPv4 routing table with details (gateway, distance, flags)."""
    return run("/ip/route/print detail without-paging")


@server.tool()
def routing_rules() -> str:
    """Show routing rules (policy routing)."""
    if getattr(core.get_session(), "ros_major", None) == 6:
        return run("/ip route rule print detail without-paging")
    try:
        return run("/routing/rule/print detail without-paging")
    except ToolError as exc:
        msg = str(exc).lower()
        if any(k in msg for k in ("bad command name rule", "no such command", "expected command name")):
            return run("/ip route rule print detail without-paging")
        raise


@server.tool()
def routing_tables() -> str:
    """Show routing tables."""
    if getattr(core.get_session(), "ros_major", None) == 6:
        return "(not supported on RouterOS 6; routing tables use routing-mark in /ip route)"
    try:
        return run("/routing/table/print detail without-paging")
    except ToolError as exc:
        msg = str(exc).lower()
        if any(k in msg for k in ("bad command name table", "no such command", "expected command name")):
            return "(not supported on RouterOS 6; routing tables use routing-mark in /ip route)"
        raise


@server.tool()
def arp_entries() -> str:
    """List ARP table entries."""
    return run("/ip/arp/print without-paging")


@server.tool()
def ip_neighbors() -> str:
    """Show discovered neighbors (MNDP/CDP/LLDP) and neighbor discovery settings."""
    return multi_optional(
        [
            ("Neighbors", "/ip/neighbor/print detail without-paging"),
            ("Discovery settings", "/ip/neighbor/discovery-settings/print without-paging"),
        ]
    )


@server.tool()
def ip_services() -> str:
    """Show enabled RouterOS IP services (ssh, api, winbox, www, etc.)."""
    return run("/ip/service/print without-paging")


@server.tool()
def ip_pools() -> str:
    """Show IP address pools."""
    return multi_optional(
        [
            ("Pools", "/ip/pool/print detail without-paging"),
            ("Used addresses", "/ip/pool/used/print without-paging"),
        ]
    )


@server.tool()
def ip_cloud() -> str:
    """Show MikroTik IP Cloud / DDNS status."""
    return run("/ip/cloud/print without-paging")


@server.tool()
def upnp_info() -> str:
    """Show UPnP settings and active UPnP interfaces."""
    return multi_optional(
        [
            ("UPnP", "/ip/upnp/print without-paging"),
            ("Interfaces", "/ip/upnp/interfaces/print without-paging"),
        ]
    )


@server.tool()
def dhcp_leases() -> str:
    """List DHCP server leases (active and static)."""
    return run("/ip/dhcp-server/lease/print without-paging")


@server.tool()
def dhcp_server_networks() -> str:
    """Show DHCP server networks, gateways, and DNS servers."""
    return run("/ip/dhcp-server/network/print without-paging")


@server.tool()
def dhcp_clients() -> str:
    """Show DHCP client configurations and lease details."""
    return run("/ip/dhcp-client/print detail without-paging")


@server.tool()
def dns_info() -> str:
    """Show DNS resolver settings and static DNS entries."""
    return multi(
        [
            ("DNS settings", "/ip/dns/print without-paging"),
            ("Static entries", "/ip/dns/static/print without-paging"),
        ]
    )


@server.tool()
def set_dns_servers(
    servers: list[str],
    allow_remote_requests: bool | None = None,
) -> str:
    """Set the router's DNS servers (comma-separated list is sent to /ip/dns)."""
    cleaned = [s.strip() for s in servers if s.strip()]
    if not cleaned:
        raise ToolError("servers must contain at least one DNS server")
    for s in cleaned:
        try:
            ipaddress.ip_address(s)
        except ValueError:
            raise ToolError(f"Invalid DNS server IP address: {s!r}") from None
    command = f"/ip/dns/set servers={','.join(cleaned)}"
    if allow_remote_requests is not None:
        command += f" allow-remote-requests={'yes' if allow_remote_requests else 'no'}"
    return run(command) or f"DNS servers set to {', '.join(cleaned)}."


@server.tool()
def wireguard_info() -> str:
    """Show WireGuard interfaces and peers with details."""
    return multi_optional(
        [
            ("Interfaces", "/interface/wireguard/print detail without-paging"),
            ("Peers", "/interface/wireguard/peers/print detail without-paging"),
        ]
    )


@server.tool()
def queues_info() -> str:
    """Show simple queues, queue trees, and queue types."""
    return multi_optional(
        [
            ("Simple queues", "/queue/simple/print detail without-paging"),
            ("Queue trees", "/queue/tree/print detail without-paging"),
            ("Queue types", "/queue/type/print detail without-paging"),
        ]
    )


@server.tool()
def ppp_info() -> str:
    """Show PPP secrets, active sessions, profiles, and PPPoE clients."""
    return multi_optional(
        [
            ("Secrets", "/ppp/secret/print without-paging"),
            ("Active", "/ppp/active/print without-paging"),
            ("Profiles", "/ppp/profile/print without-paging"),
            ("PPPoE clients", "/interface/pppoe-client/print detail without-paging"),
        ]
    )


@server.tool()
def firewall_rules(
    table: Literal["filter", "nat", "mangle", "raw"] = "filter",
) -> str:
    """List firewall rules from the selected table: filter, nat, mangle, or raw."""
    return run(f"/ip/firewall/{table}/print without-paging")


@server.tool()
def firewall_address_list() -> str:
    """Show firewall address-list entries."""
    return run("/ip/firewall/address-list/print without-paging")


@server.tool()
def firewall_connections() -> str:
    """Show active tracked connections (may be large)."""
    return run("/ip/firewall/connection/print without-paging", timeout=45.0)


@server.tool()
def active_clients() -> str:
    """Show connected clients: DHCP leases, ARP, bridge hosts, and wireless registrations."""
    return multi_optional(
        [
            ("DHCP leases", "/ip/dhcp-server/lease/print without-paging"),
            ("ARP entries", "/ip/arp/print without-paging"),
            ("Bridge hosts", "/interface/bridge/host/print without-paging"),
            ("Wireless registrations", "/interface/wireless/registration-table/print without-paging"),
            ("WiFi registrations", "/interface/wifi/registration-table/print without-paging"),
            ("CAPsMAN registrations", "/caps-man/registration-table/print without-paging"),
        ],
        timeout=35.0,
    )


def _parse_ping_summary(output: str) -> tuple[int | None, float | None]:
    loss_match = re.search(r"packet-loss=(\d+)%", output)
    loss = int(loss_match.group(1)) if loss_match else None
    avg_match = re.search(r"avg-rtt=([\d.]+)(us|ms|s)", output)
    avg_ms: float | None = None
    if avg_match:
        value = float(avg_match.group(1))
        unit = avg_match.group(2)
        if unit == "us":
            avg_ms = value / 1000.0
        elif unit == "s":
            avg_ms = value * 1000.0
        else:
            avg_ms = value
    return loss, avg_ms


@server.tool()
def internet_detect() -> str:
    """Check whether the router has internet connectivity by pinging public anchors."""
    targets = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
    lines: list[str] = []
    online = 0
    for target in targets:
        out = run(f"/ping {target} count=2", timeout=12.0)
        loss, avg_ms = _parse_ping_summary(out)
        received = re.search(r"received=(\d+)", out)
        got = int(received.group(1)) if received else 0
        if got > 0 and (loss is None or loss < 100):
            online += 1
            latency = f", avg {avg_ms:.1f} ms" if avg_ms is not None else ""
            lines.append(f"{target}: reachable, loss {loss if loss is not None else '?'}%{latency}")
        else:
            lines.append(f"{target}: unreachable (loss {loss if loss is not None else 100}%)")
    status = "online" if online == len(targets) else ("partial" if online else "offline")
    if online == len(targets):
        quality = "good"
    elif online:
        quality = "limited"
    else:
        quality = "none"
    return f"Internet detect: {status} ({quality})\n" + "\n".join(lines)
