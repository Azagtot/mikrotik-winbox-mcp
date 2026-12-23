from __future__ import annotations

from mcp.server.mcpserver.exceptions import ToolError

from .core import find_where, multi, multi_optional, require_confirm, ros_value, run, server


@server.tool()
def system_info() -> str:
    """Show router identity, RouterOS resources, board info, and installed packages."""
    return multi(
        [
            ("Identity", "/system/identity/print without-paging"),
            ("Resources", "/system/resource/print without-paging"),
            ("Routerboard", "/system/routerboard/print without-paging"),
            ("Packages", "/system/package/print without-paging"),
        ]
    )


@server.tool()
def system_health() -> str:
    """Show hardware health readings (temperature, voltage, etc.)."""
    return multi_optional([("Health", "/system/health/print without-paging")])


@server.tool()
def system_clock() -> str:
    """Show system time and NTP client/server configuration."""
    return multi_optional(
        [
            ("Clock", "/system/clock/print without-paging"),
            ("NTP client", "/system/ntp/client/print without-paging"),
            ("NTP server", "/system/ntp/server/print without-paging"),
        ]
    )


@server.tool()
def system_license() -> str:
    """Show RouterOS license level and software ID."""
    return run("/system/license/print without-paging")


@server.tool()
def system_packages() -> str:
    """List installed RouterOS packages and versions."""
    return run("/system/package/print without-paging")


@server.tool()
def system_logging() -> str:
    """Show logging targets/topics configuration."""
    return run("/system/logging/print without-paging")


@server.tool()
def system_update_status() -> str:
    """Show RouterOS update channel, installed version, and known latest version."""
    return run("/system/package/update/print without-paging")


@server.tool()
def system_update_check(timeout: int = 120) -> str:
    """Check online for a newer RouterOS version (may take up to timeout seconds)."""
    timeout = max(30, min(int(timeout), 300))
    return run("/system/package/update/check-for-updates", timeout=float(timeout))


@server.tool()
def system_update_download(confirm: bool = False) -> str:
    """Download the available RouterOS package. Requires confirm=true."""
    require_confirm(confirm, "download the RouterOS update package")
    return run("/system/package/update/download", timeout=180.0)


@server.tool()
def system_update_install(confirm: bool = False) -> str:
    """Install the downloaded RouterOS update (router reboots). Requires confirm=true."""
    require_confirm(confirm, "install the RouterOS update and reboot the router")
    return _run_expected_disconnect(
        "/system/package/update/install",
        "RouterOS update install triggered; the router is rebooting.",
    )


@server.tool()
def routerboard_upgrade(confirm: bool = False) -> str:
    """Upgrade the RouterBOARD firmware (router reboots). Requires confirm=true."""
    require_confirm(confirm, "upgrade the RouterBOARD firmware and reboot the router")
    return _run_expected_disconnect(
        "/system/routerboard/upgrade",
        "RouterBOARD firmware upgrade triggered; the router is rebooting.",
    )


@server.tool()
def reboot_router(confirm: bool = False) -> str:
    """Reboot the router. Requires confirm=true."""
    require_confirm(confirm, "reboot the router")
    return _run_expected_disconnect(
        "/system/reboot", "Reboot command sent; the router is restarting."
    )


@server.tool()
def shutdown_router(confirm: bool = False) -> str:
    """Shut down the router. Requires confirm=true."""
    require_confirm(confirm, "shut down the router")
    return _run_expected_disconnect(
        "/system/shutdown", "Shutdown command sent; the router is powering off."
    )


@server.tool()
def reset_configuration(confirm: bool = False) -> str:
    """Reset the router configuration to defaults and reboot. Requires confirm=true."""
    require_confirm(confirm, "reset the router configuration to defaults and reboot")
    return _run_expected_disconnect(
        "/system/reset-configuration",
        "Reset-configuration command sent; the router is resetting and rebooting.",
    )


@server.tool()
def set_identity(name: str) -> str:
    """Set the router identity (system name)."""
    name = name.strip()
    if not name:
        raise ToolError("name must not be empty")
    out = run(f"/system/identity/set name={ros_value(name)}")
    return out or f"Router identity set to {name}."


@server.tool()
def set_admin_password(
    new_password: str | None = None,
    username: str = "admin",
    confirm: bool = False,
) -> str:
    """Change a RouterOS user's password. Omit new_password to prompt locally. Requires confirm=true."""
    if not username.strip():
        raise ToolError("username must not be empty")
    require_confirm(confirm, f"change the password for user '{username}'")
    if new_password is None:
        from .auth import Endpoint, prompt
        from .core import get_session

        session = get_session()
        new_password = prompt(
            Endpoint(session.host, session.port, username.strip(), session.interface),
            remember=False,
        )
    elif not new_password:
        raise ToolError("new_password must not be empty")
    out = run(
        f"/user/set {find_where(f'name={ros_value(username)}')} "
        f"password={ros_value(new_password)}"
    )
    return out or f"Password updated for user {username}."


def _run_expected_disconnect(command: str, success_message: str) -> str:
    try:
        out = run(command, timeout=8.0)
        return out or success_message
    except ToolError as exc:
        text = str(exc).lower()
        if any(
            key in text
            for key in ("timed out", "connection", "broken pipe", "reset by peer", "closed")
        ):
            raise ToolError('Connection lost; operation outcome unknown. Verify before retrying.') from exc
        raise
