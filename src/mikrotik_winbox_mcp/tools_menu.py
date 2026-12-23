from __future__ import annotations

import re

from mcp.server.mcpserver.exceptions import ToolError

from . import core
from .core import (
    attrs_to_args,
    find_where,
    require_confirm,
    ros_value,
    run,
    server,
    validate_menu_path,
    validate_selector,
)


@server.tool()
def menu_print(
    path: str,
    where: str | None = None,
    detail: bool = False,
    terse: bool = False,
    stats: bool = False,
    proplist: str | None = None,
    as_value: bool = False,
) -> str:
    """Print items from any RouterOS menu path (e.g. /ip/route, /system/script).

    Uses print flags detail/terse/stats/proplist/as-value and an optional
    RouterOS where expression, e.g. where='chain="input"'.
    """
    path = validate_menu_path(path)
    flags: list[str] = []
    if detail:
        flags.append("detail")
    if terse:
        flags.append("terse")
    if stats:
        flags.append("stats")
    if as_value:
        flags.append("as-value")
    if proplist:
        if not re.fullmatch(r"[A-Za-z0-9_.,\-]+", proplist):
            raise ToolError("proplist must be a comma-separated list of property names")
        flags.append(f"proplist={proplist}")
    flags.append("without-paging")
    command = f"{path}/print {' '.join(flags)}"
    if where:
        command += f" where {validate_selector(where)}"
    return run(command)


@server.tool()
def menu_get(path: str, where: str) -> str:
    """Show detailed information for items matching a where expression."""
    return menu_print(path, where=where, detail=True)


@server.tool()
def menu_add(path: str, attributes: dict, dry_run: bool = False) -> str:
    """Add an item to any RouterOS menu. attributes is a dict of property: value.

    Example: menu_add('/ip/route', {'dst-address': '10.0.0.0/24', 'gateway': '192.168.88.1'})
    """
    path = validate_menu_path(path)
    if not isinstance(attributes, dict) or not attributes:
        raise ToolError("attributes must be a non-empty object")
    args = attrs_to_args(attributes)
    command = f"{path}/add {args}".strip()
    if dry_run:
        return f"DRY RUN: {command}"
    return run(command) or f"Added item to {path}."


@server.tool()
def menu_set(
    path: str,
    where: str,
    attributes: dict,
    dry_run: bool = False,
) -> str:
    """Update items in any RouterOS menu matched by a where expression.

    Example: menu_set('/ip/route', 'comment="ISP1-default-1"', {'distance': 1})
    """
    path = validate_menu_path(path)
    if not isinstance(attributes, dict) or not attributes:
        raise ToolError("attributes must be a non-empty object")
    args = attrs_to_args(attributes)
    command = f"{path}/set {find_where(where)} {args}".strip()
    if dry_run:
        return f"DRY RUN: {command}"
    return run(command) or f"Updated matching items in {path}."


@server.tool()
def menu_remove(path: str, where: str, confirm: bool = False) -> str:
    """Remove items from any RouterOS menu matched by a where expression. Requires confirm=true."""
    path = validate_menu_path(path)
    selector = validate_selector(where)
    require_confirm(confirm, f"remove matching items from {path} where {selector}")
    return run(f"{path}/remove {find_where(where)}") or f"Removed matching items from {path}."


@server.tool()
def menu_enable(path: str, where: str) -> str:
    """Enable items in any RouterOS menu matched by a where expression."""
    path = validate_menu_path(path)
    return run(f"{path}/enable {find_where(where)}") or f"Enabled matching items in {path}."


@server.tool()
def menu_disable(path: str, where: str) -> str:
    """Disable items in any RouterOS menu matched by a where expression."""
    path = validate_menu_path(path)
    return run(f"{path}/disable {find_where(where)}") or f"Disabled matching items in {path}."


@server.tool()
def menu_comment(path: str, where: str, comment: str) -> str:
    """Set the comment on items in any RouterOS menu matched by a where expression."""
    path = validate_menu_path(path)
    command = f"{path}/set {find_where(where)} comment={ros_value(comment)}"
    return run(command) or f"Comment updated in {path}."


@server.tool()
def menu_export(
    path: str | None = None,
    show_sensitive: bool = False,
    verbose: bool = False,
    terse: bool = False,
) -> str:
    """Export configuration for the whole router or a menu path.

    Hides sensitive values unless show_sensitive=true.
    """
    if path:
        base = validate_menu_path(path)
        command = f"{base}/export"
    else:
        command = "/export"
    ros_major = getattr(core.get_session(), "ros_major", None)
    flags: list[str] = []
    if ros_major == 6:
        # RouterOS 6 exports secrets by default; hide-sensitive is required to suppress them.
        if not show_sensitive:
            flags.append("hide-sensitive")
    elif show_sensitive:
        flags.append("show-sensitive")
    if verbose:
        flags.append("verbose")
    if terse:
        flags.append("terse")
    if flags:
        command += " " + " ".join(flags)
    return run(command, timeout=45.0)


# Permit only a single plain query without scripting, redirection or file output.
_READ_QUERY = re.compile(
    r'/(?:[\w.-]+/){0,12}(?:print(?: +(?:detail|stats|terse|without-paging|count-only|as-value))*'
    r'|export(?: +(?:terse|verbose|compact))*)', re.ASCII
)


@server.tool()
def run_command(
    command: str,
    timeout: int = 30,
    allow_changes: bool = False,
) -> str:
    """Run a RouterOS CLI command over the encrypted WinBox terminal.

    Commands that appear to modify configuration are refused unless
    allow_changes=true. Include 'without-paging' on print commands for full
    output. Returns the cleaned terminal output.
    """
    command = command.strip()
    if not command:
        raise ToolError("command must not be empty")
    if len(command) > 10000:
        raise ToolError("command is too long")
    if not allow_changes:
        # Normalize space-separated menu paths so only the final verb is executable.
        match = re.fullmatch(r'(/(?:[\w.-]+[ /]){0,12})(print|export)( .*)?', command, re.ASCII)
        if match:
            command = match[1].replace(' ', '/') + match[2] + (match[3] or '')
    if not allow_changes and not _READ_QUERY.fullmatch(command):
        raise ToolError('Only simple print/export queries are allowed without allow_changes=true. '
                        'Use menu_print for filtered queries.')
    if not allow_changes and re.search(r"\bexport\b", command) and "hide-sensitive" not in command:
        if getattr(core.get_session(), "ros_major", None) == 6:
            command += " hide-sensitive"
    timeout = max(5, min(int(timeout), 300))
    return run(command, timeout=float(timeout))
