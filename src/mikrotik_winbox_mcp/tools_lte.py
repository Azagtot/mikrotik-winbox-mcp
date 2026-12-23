from __future__ import annotations

from typing import Any

from mcp.server.mcpserver.exceptions import ToolError

from .core import attrs_to_args, find_where, multi_optional, name_where, require_confirm, ros_value, run, server


@server.tool()
def lte_esim_provision(
    interface: str, activation_code: str, confirmation_code: str | None = None,
    activate: bool = False, confirm: bool = False,
) -> str:
    """Provision an LPA:1$... eSIM on RouterOS 7.25+. Can consume a one-use code; requires confirm=true."""
    require_confirm(confirm, 'provision a carrier eSIM profile')
    if not interface.strip() or not activation_code.startswith('LPA:1$') or activation_code.count('$') < 2:
        raise ToolError('Expected an LTE interface and LPA activation URI')
    attrs = {'interface': interface, 'activation-code': activation_code, 'confirmation-code': confirmation_code}
    if any(not v.isprintable() for v in attrs.values() if v is not None):
        raise ToolError('Invalid control character in eSIM input')
    # RouterOS interpolates dollar signs inside double-quoted LPA strings.
    args = attrs_to_args(attrs).replace('$', r'\$')
    try:
        result = run(f'/interface/lte/esim/provision {args} activate={ros_value(activate)}', timeout=120.0)
    except ToolError:
        raise ToolError('Provisioning status unknown. Use lte action esim_list before retrying.') from None
    for value in (activation_code, confirmation_code):
        if value:
            result = result.replace(value.replace('$', r'\$'), '[redacted]').replace(value, '[redacted]')
    return result or 'Provisioning submitted. Verify with lte action esim_list.'


@server.tool()
def lte_overview() -> str:
    """Show LTE interfaces, settings, monitoring details, and eSIM profiles."""
    return multi_optional(
        [
            ("LTE interfaces", "/interface/lte/print detail without-paging"),
            ("eSIM profiles", "/interface/lte/esim/print detail without-paging"),
        ]
    )


@server.tool()
def lte_monitor(interface: str) -> str:
    """Show one-shot LTE status, signal, and registration details for an interface."""
    interface = interface.strip()
    if not interface or not interface.isprintable() or '$' in interface:
        raise ToolError('Expected a nonempty printable LTE interface name')
    return run(f"/interface/lte/monitor {ros_value(interface)} once", timeout=20.0)


@server.tool()
def lte_set(interface: str, attributes: dict[str, Any]) -> str:
    """Update LTE interface properties (e.g. apn, pin, network-mode, disabled)."""
    if not attributes:
        raise ToolError("attributes must not be empty")
    return (
        run(f"/interface/lte/set {find_where(name_where(interface))} {attrs_to_args(attributes)}")
        or f"LTE interface '{interface}' updated."
    )


@server.tool()
def lte_at_chat(interface: str, command: str) -> str:
    """Send an AT command to the LTE modem (e.g. 'AT+CSQ' or 'AT+COPS?')."""
    interface = interface.strip()
    command = command.strip()
    if not interface or not command:
        raise ToolError("interface and command must not be empty")
    if not interface.isprintable() or not command.isprintable():
        raise ToolError("Control characters are not allowed in AT chat input")
    return run(
        f"/interface/lte/at-chat {ros_value(interface)} input={ros_value(command)}",
        timeout=20.0,
    )


@server.tool()
def lte_esim_list() -> str:
    """Show eSIM profiles on the LTE modem."""
    return run("/interface/lte/esim/print detail without-paging") or "(no eSIM profiles)"


@server.tool()
def lte_esim_add(
    name: str,
    activation_code: str | None = None,
    confirmation_code: str | None = None,
    attributes: dict[str, Any] | None = None,
) -> str:
    """Add an eSIM profile using an activation code, or pass custom eSIM attributes."""
    name = name.strip()
    if not name:
        raise ToolError("name must not be empty")
    attrs: dict[str, Any] = dict(attributes or {})
    attrs["name"] = name
    if activation_code is not None:
        attrs["activation-code"] = activation_code
    if confirmation_code is not None:
        attrs["confirmation-code"] = confirmation_code
    if any(not str(v).isprintable() for v in attrs.values() if v is not None):
        raise ToolError("Invalid control character in eSIM input")
    args = attrs_to_args(attrs).replace("$", r"\$")
    result = run(f"/interface/lte/esim/add {args}", timeout=60.0)
    for value in (activation_code, confirmation_code):
        if value:
            result = result.replace(value.replace("$", r"\$"), "[redacted]").replace(value, "[redacted]")
    return result or "eSIM profile added."
