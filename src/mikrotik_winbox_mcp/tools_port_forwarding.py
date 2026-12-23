from __future__ import annotations

from typing import Any

from mcp.server.mcpserver.exceptions import ToolError

from .core import attrs_to_args, find_where, require_confirm, run, server, validate_selector


def _dstnat_find(where: str) -> str:
    return find_where(f'chain="dstnat" and ({validate_selector(where)})')


@server.tool()
def port_forward_list(stats: bool = False) -> str:
    """List destination NAT rules, or their packet and byte counters with stats=true."""
    mode = 'stats' if stats else 'detail'
    return run(f'/ip/firewall/nat/print {mode} without-paging where chain="dstnat"')


@server.tool()
def port_forward_add(
    dst_port: str,
    to_addresses: str,
    protocol: str = "tcp",
    to_ports: str | None = None,
    in_interface: str | None = None,
    dst_address: str | None = None,
    src_address: str | None = None,
    comment: str | None = None,
    disabled: bool = False,
) -> str:
    """Create a dst-nat port forwarding rule.

    dst_port/to_ports may be a port or range/list (e.g. 80, 8000-8010).
    """
    dst_port = str(dst_port).strip()
    to_addresses = to_addresses.strip()
    if not dst_port:
        raise ToolError("dst_port must not be empty")
    if not to_addresses:
        raise ToolError("to_addresses must not be empty")
    attrs: dict[str, Any] = {
        "chain": "dstnat",
        "action": "dst-nat",
        "protocol": protocol.strip(),
        "dst-port": dst_port,
        "to-addresses": to_addresses,
    }
    if to_ports is not None and str(to_ports).strip():
        attrs["to-ports"] = str(to_ports).strip()
    for key, value in (
        ("in-interface", in_interface),
        ("dst-address", dst_address),
        ("src-address", src_address),
        ("comment", comment),
    ):
        if value is not None and str(value).strip():
            attrs[key] = value
    if disabled:
        attrs["disabled"] = True
    return run(f"/ip/firewall/nat/add {attrs_to_args(attrs)}") or "Port forwarding rule added."


@server.tool()
def port_forward_set(where: str, attributes: dict[str, Any]) -> str:
    """Update a dstnat port forwarding rule matched by where (e.g. comment='my rule')."""
    if not attributes:
        raise ToolError("attributes must not be empty")
    out = run(f"/ip/firewall/nat/set {_dstnat_find(where)} {attrs_to_args(attributes)}")
    return out or "Port forwarding rule updated."


@server.tool()
def port_forward_remove(where: str, confirm: bool = False) -> str:
    """Remove a dstnat port forwarding rule matched by where. Requires confirm=true."""
    require_confirm(confirm, f"remove port forwarding rule(s) matching {where}")
    return run(f"/ip/firewall/nat/remove {_dstnat_find(where)}") or "Port forwarding rule removed."


@server.tool()
def port_forward_enable(where: str) -> str:
    """Enable a dstnat port forwarding rule matched by where."""
    return run(f"/ip/firewall/nat/enable {_dstnat_find(where)}") or "Port forwarding rule enabled."


@server.tool()
def port_forward_disable(where: str) -> str:
    """Disable a dstnat port forwarding rule matched by where."""
    return run(f"/ip/firewall/nat/disable {_dstnat_find(where)}") or "Port forwarding rule disabled."


@server.tool()
def port_forward_reset_counters(where: str) -> str:
    """Reset counters for a dstnat port forwarding rule matched by where."""
    return (
        run(f"/ip/firewall/nat/reset-counters {_dstnat_find(where)}")
        or "Port forwarding rule counters reset."
    )
