from __future__ import annotations

from typing import Any

from mcp.server.mcpserver.exceptions import ToolError

from .core import attrs_to_args, find_where, multi, require_confirm, ros_value, run, server


@server.tool()
def kid_control_overview() -> str:
    """Show Kid Control users/profiles (allowed schedules) and observed devices."""
    return multi(
        [
            ("Kid Control users", "/ip/kid-control/print detail without-paging"),
            ("Kid Control devices", "/ip/kid-control/device/print detail without-paging"),
        ],
        timeout=35.0,
    )


@server.tool()
def kid_control_add(name: str, attributes: dict[str, Any] | None = None) -> str:
    """Add a Kid Control user. attributes can set schedule fields (mon..sun, rate-limit, etc.)."""
    name = name.strip()
    if not name:
        raise ToolError("name must not be empty")
    attrs: dict[str, Any] = dict(attributes or {})
    attrs["name"] = name
    return run(f"/ip/kid-control/add {attrs_to_args(attrs)}") or f"Kid Control user '{name}' added."


@server.tool()
def kid_control_set(where: str, attributes: dict[str, Any]) -> str:
    """Update a Kid Control user matched by where (e.g. name='child' or name~'child')."""
    if not attributes:
        raise ToolError("attributes must not be empty")
    out = run(f"/ip/kid-control/set {find_where(where)} {attrs_to_args(attributes)}")
    return out or "Kid Control user updated."


@server.tool()
def kid_control_remove(where: str, confirm: bool = False) -> str:
    """Remove a Kid Control user matched by where. Requires confirm=true."""
    require_confirm(confirm, f"remove Kid Control user(s) matching {where}")
    return run(f"/ip/kid-control/remove {find_where(where)}") or "Kid Control user(s) removed."


@server.tool()
def kid_control_pause(where: str) -> str:
    """Pause (block) a Kid Control user until resumed."""
    return run(f"/ip/kid-control/pause {find_where(where)}") or "Kid Control user paused."


@server.tool()
def kid_control_resume(where: str) -> str:
    """Resume a paused Kid Control user."""
    return run(f"/ip/kid-control/resume {find_where(where)}") or "Kid Control user resumed."


@server.tool()
def kid_control_set_device(where: str, attributes: dict[str, Any]) -> str:
    """Update a Kid Control device (e.g. assign user='child', rename with name=...).

    Devices are observed from connected clients; where can use mac-address=... or name=...
    """
    if not attributes:
        raise ToolError("attributes must not be empty")
    out = run(f"/ip/kid-control/device/set {find_where(where)} {attrs_to_args(attributes)}")
    return out or "Kid Control device updated."


@server.tool()
def kid_control_assign_device(where: str, user: str) -> str:
    """Assign a Kid Control device matched by where to a Kid Control user."""
    user = user.strip()
    if not user:
        raise ToolError("user must not be empty")
    return kid_control_set_device(where, {"user": user}, confirm=True)
