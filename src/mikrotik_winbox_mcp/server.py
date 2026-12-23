from __future__ import annotations

from . import (  # noqa: F401  (importing registers the MCP tools)
    tools_clients,
    tools_diagnostics,
    tools_files,
    tools_kid_control,
    tools_lte,
    tools_menu,
    tools_network,
    tools_port_forwarding,
    tools_quick_setup,
    tools_routers,
    tools_system,
    tools_vulnerability,
    tools_wireless,
)
from mcp.server.mcpserver.exceptions import ToolError

from .catalog import read_only_setting
from .core import close_session, server
from .routers import manager
from .session import WinboxError

# Populate the SDK registry before any schema lookup, even when clients cache tools/list.
server.register_groups()


def main() -> None:
    try:
        from .core import immutable_core_enabled
        from .safe_mode import required
        required()
        read_only_setting()
        immutable_core_enabled()
        manager.startup()
    except (ToolError, WinboxError, ValueError) as exc:
        raise SystemExit(f'Invalid WinBox configuration: {exc}') from None
    try:
        server.run()
    finally:
        close_session()


if __name__ == "__main__":
    main()
