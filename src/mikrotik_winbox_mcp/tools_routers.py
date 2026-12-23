from dataclasses import asdict
import json

from mcp.server.mcpserver.exceptions import ToolError

from .auth import Endpoint, credential
from .core import require_confirm, server
from .routers import Auth, alias_key, manager, probe
from . import mac


@server.tool(local=True)
def mac_interfaces() -> str:
    """List local network adapters eligible for native MAC WinBox, not router ports."""
    return json.dumps([{'interface': name, 'mac': address, 'broadcast': broadcast}
                       for name, address, broadcast in mac.adapters()])


@server.tool(local=True)
def router_connect(host: str | None = None, port: int | None = None, username: str | None = None,
                   alias: str | None = None, auth: Auth = 'auto', remember: bool = False,
                   confirm: bool = False, interface: str | None = None) -> str:
    """Connect by IP/DNS (TCP 8291), MAC in host (native UDP 20561, optional local interface), or saved alias alone. Default user admin. Auto tries the OS store then a local prompt; session always prompts; keyring never prompts for a router password. Saving a prompted password requires remember=true and confirm=true. Save metadata separately with router_save."""
    if remember:
        require_confirm(confirm, 'store the login in the OS credential store')
        if auth != 'auto':
            raise ToolError('Use auto to remember credentials, session for temporary access, or keyring for stored logins.')
    if host is None:
        if alias is None or port is not None or username is not None or interface is not None:
            raise ToolError('Provide host or a saved alias without endpoint overrides.')
        key = alias_key(alias)
        endpoint = manager.registry.load().get(key)
        if endpoint is None:
            raise ToolError('Unknown saved alias.')
    else:
        host = host.strip()
        if mac.is_mac(host):
            try:
                host = mac.normalize(host)
                interface = mac.adapter(interface)[0]
            except ValueError as exc:
                raise ToolError(str(exc)) from exc
            if port is None:
                port = mac.PORT
        endpoint = Endpoint(host, 8291 if port is None else port, 'admin' if username is None else username, interface)
        key = alias_key(endpoint.host.replace(':', '-') if alias is None else alias)
    return manager.connect(key, endpoint, auth, remember)


@server.tool(local=True)
def router_list() -> str:
    """List open session aliases and the selected read default. Use router_status for a live check."""
    with manager.lock:
        return json.dumps({k: {**asdict(c.endpoint), 'selected': manager.selected == k}
                           for k, c in manager.active.items()})


@server.tool(local=True)
def router_status(router: str | None = None) -> str:
    """Check the selected or named session and return the live RouterOS identity."""
    with manager.use(router) as session:
        return probe(session)


@server.tool(local=True)
def router_select(router: str) -> str:
    """Select the read default. Multi-router writes still require an explicit router."""
    with manager.lock:
        manager.selected = manager.resolve(router)[0]
        return f'Selected {manager.selected} for reads.'


@server.tool(local=True)
def router_disconnect(router: str, confirm: bool = False) -> str:
    """Close one connection and discard its session credentials. Requires confirm=true."""
    require_confirm(confirm, 'disconnect the router')
    manager.disconnect(router)
    return 'Disconnected.'


@server.tool(local=True)
def router_disconnect_all(confirm: bool = False) -> str:
    """Close all connections without deleting saved profiles or OS credentials."""
    require_confirm(confirm, 'disconnect all routers')
    manager.disconnect()
    return 'Disconnected all routers.'


@server.tool(local=True)
def router_reconnect(router: str, confirm: bool = False, acknowledge_recovery: bool = False) -> str:
    """Reopen an active session with its in-memory login. Requires confirm=true."""
    require_confirm(confirm, 'restart the WinBox connection')
    with manager.use(router) as session:
        if session.safe.state == 'active':
            raise ToolError('Commit or roll back Safe Mode before reconnecting.')
        if session.safe.state != 'inactive' and not acknowledge_recovery:
            raise ToolError(session.safe.summary())
        session.close()
        identity = probe(session)
        session.safe._finish('inactive')
        return identity


@server.tool(local=True)
def router_safe_mode_enable(router: str, timeout: int | None = None, confirm: bool = False) -> str:
    """Take native Safe Mode. Optional rollback timeout in seconds, 1..86400."""
    require_confirm(confirm, 'enter native Safe Mode')
    with manager.use(router) as session:
        return session.safe.enable(timeout)


@server.tool(local=True)
def router_safe_mode_status(router: str) -> str:
    """Check this session's Safe Mode ownership and rollback deadline."""
    with manager.use(router) as session:
        return session.safe.status()


@server.tool(local=True)
def router_safe_mode_commit(router: str, confirm: bool = False) -> str:
    """Release Safe Mode and keep pending changes."""
    require_confirm(confirm, 'commit all pending Safe Mode changes')
    with manager.use(router) as session:
        return session.safe.commit()


@server.tool(local=True)
def router_safe_mode_rollback(router: str, confirm: bool = False) -> str:
    """Request Ctrl+D rollback. Verify configuration before acknowledging recovery."""
    require_confirm(confirm, 'roll back pending Safe Mode changes')
    with manager.use(router) as session:
        return session.safe.rollback()


@server.tool(local=True)
def router_save(router: str, confirm: bool = False) -> str:
    """Save only alias, host, port and username to local profile storage."""
    require_confirm(confirm, 'save the router profile')
    key, connection = manager.resolve(router)
    manager.registry.update(key, connection.endpoint)
    return f'Saved {key} metadata only.'


@server.tool(local=True)
def router_saved_list() -> str:
    """List saved profiles without querying the OS credential store."""
    return json.dumps({k: asdict(v) for k, v in manager.registry.load().items()})


@server.tool(local=True)
def router_forget(router: str, delete_credentials: bool = False, confirm: bool = False) -> str:
    """Forget a profile. Optional OS login deletion affects all aliases for this endpoint/user, not active connections."""
    require_confirm(confirm, 'remove local router metadata and optionally its OS login')
    key = alias_key(router)
    endpoint = manager.registry.load().get(key)
    if endpoint is None:
        if not delete_credentials:
            raise ToolError('Unknown saved alias.')
        _, active = manager.resolve(key)
        credential(active.endpoint, 'delete')
        return 'Removed OS login for the active endpoint. Session remains open.'
    manager.registry.update(key, endpoint, remove=True, erase=delete_credentials)
    return f'Forgot {key}.'


@server.tool(local=True)
def router_credentials_update(router: str, remember: bool = False, confirm: bool = False) -> str:
    """Prompt locally and verify a replacement login for a connected or saved router. Does not change the router password. Set remember=true to replace the OS credential."""
    require_confirm(confirm, 'verify and replace the local login')
    key = alias_key(router)
    with manager.lock:
        existing = manager.active.get(key)
    endpoint = existing.endpoint if existing else manager.registry.load().get(key)
    if endpoint is None:
        raise ToolError('Unknown router.')
    return manager.connect(key, endpoint, 'session', remember, replace=existing)
