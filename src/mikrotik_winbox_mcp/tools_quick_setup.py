from __future__ import annotations

import ipaddress

from mcp.server.mcpserver.exceptions import ToolError

from .core import attrs_to_args, find_where, multi_optional, ros_value, run, server


@server.tool()
def quick_setup_summary() -> str:
    """Show current WAN, LAN, DNS, DHCP, and wireless settings (Quick Setup overview)."""
    return multi_optional(
        [
            ("DHCP clients (WAN)", "/ip/dhcp-client/print detail without-paging"),
            ("PPPoE clients", "/interface/pppoe-client/print detail without-paging"),
            ("Default routes", '/ip/route/print detail without-paging where dst-address=0.0.0.0/0'),
            ("IP addresses", "/ip/address/print without-paging"),
            ("DNS", "/ip/dns/print"),
            ("Address pools", "/ip/pool/print without-paging"),
            ("UPnP", "/ip/upnp/print"),
            ("Source NAT", "/ip/firewall/nat/print without-paging where chain=srcnat"),
            ("Firewall", "/ip/firewall/filter/print without-paging"),
            ("DHCP servers", "/ip/dhcp-server/print without-paging"),
            ("DHCP networks", "/ip/dhcp-server/network/print without-paging"),
            ("Bridges", "/interface/bridge/print detail without-paging"),
            ("CAPsMAN configurations", "/caps-man/configuration/print detail without-paging"),
            ("Wireless interfaces", "/interface/wireless/print detail without-paging"),
            ("WiFi interfaces", "/interface/wifi/print detail without-paging"),
        ],
        timeout=35.0,
    )


@server.tool()
def set_wan_dhcp(
    interface: str,
    add_default_route: bool = True,
    use_peer_dns: bool = True,
    default_route_distance: int | None = None,
    disabled: bool = False,
) -> str:
    """Configure DHCP client on a WAN interface (creates or updates it)."""
    interface = interface.strip()
    if not interface:
        raise ToolError("interface must not be empty")
    selector = f"interface={ros_value(interface)}"
    existing = run(f"/ip/dhcp-client/print detail without-paging where {selector}")
    has_existing = any(
        line.strip() and not line.lstrip().startswith(("Flags:", "Columns:"))
        for line in existing.splitlines()
    )
    attrs = {
        "interface": interface,
        "add-default-route": add_default_route,
        "use-peer-dns": use_peer_dns,
        "disabled": disabled,
    }
    if default_route_distance is not None:
        attrs["default-route-distance"] = int(default_route_distance)
    args = attrs_to_args(attrs)
    if has_existing:
        return run(f"/ip/dhcp-client/set {find_where(selector)} {args}") or "DHCP client updated."
    return run(f"/ip/dhcp-client/add {args}") or "DHCP client added."


@server.tool()
def set_wan_static(
    interface: str,
    address: str,
    gateway: str,
    dns_servers: list[str] | None = None,
    distance: int = 1,
) -> str:
    """Add a static WAN IP address and default route (Quick Setup Static mode)."""
    interface = interface.strip()
    address = address.strip()
    gateway = gateway.strip()
    if not interface or not address or not gateway:
        raise ToolError("interface, address, and gateway are required")
    results: list[str] = []
    results.append(
        run(f"/ip/address/add address={ros_value(address)} interface={ros_value(interface)}")
        or f"Address {address} added on {interface}."
    )
    results.append(
        run(
            f"/ip/route/add dst-address=0.0.0.0/0 gateway={ros_value(gateway)} "
            f"distance={int(distance)}"
        )
        or f"Default route via {gateway} added."
    )
    if dns_servers:
        cleaned = [s.strip() for s in dns_servers if s.strip()]
        if cleaned:
            results.append(set_dns_servers(cleaned))
    return "\n".join(results)


@server.tool()
def add_pppoe_client(
    name: str,
    interface: str,
    username: str,
    password: str,
    service: str | None = None,
    add_default_route: bool = True,
    use_peer_dns: bool = True,
    disabled: bool = False,
) -> str:
    """Create a PPPoE client on an interface (Quick Setup PPPoE mode)."""
    if not name.strip() or not interface.strip() or not username.strip():
        raise ToolError("name, interface, and username are required")
    attrs = {
        "name": name.strip(),
        "interface": interface.strip(),
        "user": username.strip(),
        "password": password,
        "add-default-route": add_default_route,
        "use-peer-dns": use_peer_dns,
        "disabled": disabled,
    }
    if service is not None and service.strip():
        attrs["service"] = service.strip()
    return (
        run(f"/interface/pppoe-client/add {attrs_to_args(attrs)}")
        or f"PPPoE client '{name}' added."
    )


def set_dns_servers(servers: list[str]) -> str:
    cleaned = [s.strip() for s in servers if s.strip()]
    if not cleaned:
        return "No DNS servers provided."
    for s in cleaned:
        try:
            ipaddress.ip_address(s)
        except ValueError:
            raise ToolError(f"Invalid DNS server IP address: {s!r}") from None
    return run(f"/ip/dns/set servers={','.join(cleaned)}") or f"DNS servers set to {', '.join(cleaned)}."
