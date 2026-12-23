from __future__ import annotations

import json
import os
import re
import tempfile
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field
from pathlib import Path
from threading import RLock
from typing import Literal

from filelock import FileLock
from platformdirs import user_config_path
from mcp.server.mcpserver.exceptions import ToolError

from .auth import Endpoint, credential, prompt
from .session import WinboxSession, WinboxError, session_from_env

Auth = Literal['auto', 'session', 'keyring']


def alias_key(alias: str) -> str:
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,252}', alias):
        raise ToolError('Use letters, digits, dots, underscores or hyphens for router aliases.')
    return alias.lower()


class Registry:
    def __init__(self, path: Path | None = None):
        self.path = path or user_config_path('mikrotik-winbox-mcp', appauthor=False) / 'routers.json'

    def load(self) -> dict[str, Endpoint]:
        try:
            data = json.loads(self.path.read_text(encoding='utf-8'))
            return {alias_key(k): Endpoint(**v) for k, v in data.items()}
        except FileNotFoundError:
            return {}
        except (ValueError, TypeError, AttributeError, OSError):
            raise ToolError('Cannot read saved router metadata. Check routers.json.') from None

    def update(self, key: str, endpoint: Endpoint, remove=False, erase=False):
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with FileLock(str(self.path) + '.lock', timeout=5):
            items = self.load()
            if items.get(key, endpoint) != endpoint:
                raise ToolError('Saved alias refers to another endpoint. Choose a different alias.')
            if remove:
                if key not in items:
                    raise ToolError('Unknown saved router.')
                del items[key]
                if erase:
                    credential(endpoint, 'delete')
            else:
                items[key] = endpoint
            with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as tmp:
                name = Path(tmp.name)
            try:
                name.write_text(json.dumps({k: asdict(v) for k, v in items.items()}, indent=2), encoding='utf-8')
                os.replace(name, self.path)
            finally:
                name.unlink(missing_ok=True)


@dataclass
class Connection:
    endpoint: Endpoint
    session: WinboxSession = field(repr=False)
    lock: RLock = field(default_factory=RLock, repr=False)
    closed: bool = False

    def close(self):
        with self.lock:
            self.closed = True
            self.session.close()
            self.session.password = ''


class Manager:
    def __init__(self, registry=None):
        self.registry = registry or Registry()
        self.active: dict[str, Connection] = {}
        self.selected: str | None = None
        self.lock = RLock()
        self.current = ContextVar('router_session', default=None)

    def startup(self):
        # Validate optional legacy settings without requiring credentials or opening a socket.
        session = session_from_env(require_password=False)
        if session.password:
            endpoint = Endpoint(session.host, session.port, session.username)
            self.active['default'] = Connection(endpoint, session)

    def resolve(self, alias: str | None, write=False):
        with self.lock:
            if alias is not None:
                key = alias_key(alias)
            elif not self.active:
                raise ToolError('No connected router. Use router action connect first.')
            elif len(self.active) == 1:
                key = next(iter(self.active))
            elif write or not self.selected:
                raise ToolError('Multiple routers connected. Specify router explicitly.')
            else:
                key = self.selected
            if key not in self.active:
                raise ToolError('Unknown or disconnected router. Use router action list.')
            return key, self.active[key]

    @contextmanager
    def use(self, alias, write=False):
        _, connection = self.resolve(alias, write)
        with connection.lock:
            if connection.closed:
                raise ToolError('Router was disconnected.')
            token = self.current.set(connection.session)
            try:
                yield connection.session
            finally:
                self.current.reset(token)

    def disconnect(self, alias=None, *, shutdown=False):
        from contextlib import ExitStack
        with self.lock, ExitStack() as stack:
            keys = list(self.active) if alias is None else [self.resolve(alias)[0]]
            for key in keys:
                entry = self.active[key]
                stack.enter_context(entry.lock)
                if not shutdown and entry.session.safe.state != 'inactive':
                    raise ToolError(f'{key}: resolve Safe Mode before disconnecting.')
            removed = [self.active.pop(k) for k in keys]
            for entry in removed:
                entry.closed = True
            if self.selected in keys:
                self.selected = None
        for connection in removed:
            connection.close()

    def connect(self, key, endpoint, auth='auto', remember=False, replace=None):
        key = alias_key(key)
        with self.lock:
            if self.active.get(key) is not replace:
                raise ToolError('Alias already connected or session changed. Use router action list.')
        if self.registry.load().get(key, endpoint) != endpoint:
            raise ToolError('Saved alias belongs to a different endpoint.')
        if ':' in endpoint.host:
            from .mac import adapter
            try:
                adapter(endpoint.interface)
            except ValueError as exc:
                raise ToolError(str(exc)) from exc
        password = None
        if auth != 'session':
            try:
                password = credential(endpoint, 'get')
            except ToolError:
                if auth == 'keyring' or remember:
                    raise
        if not password:
            if auth == 'keyring':
                raise ToolError('No stored login for this host, port and username.')
            password = prompt(endpoint, remember)
        env = {**os.environ, 'MIKROTIK_PASSWORD': password, 'MIKROTIK_HOST': endpoint.host,
               'MIKROTIK_PORT': str(endpoint.port), 'MIKROTIK_USERNAME': endpoint.username}
        connection = Connection(endpoint, session_from_env(env))
        connection.session.interface = endpoint.interface
        try:
            identity = probe(connection.session)
            with self.lock, (replace.lock if replace else connection.lock):
                if replace and replace.session.safe.state != 'inactive':
                    raise ToolError('Resolve Safe Mode before replacing credentials.')
                if self.active.get(key) is not replace:
                    raise ToolError('Session changed while connecting. Use router action list.')
                if remember:
                    credential(endpoint, 'save', password)
                if replace:
                    replace.closed = True
                self.active[key] = connection
        except Exception:
            connection.close()
            raise
        if replace:
            replace.close()
        return f'{key} connected to {endpoint.host}:{endpoint.port}. {identity}'


def probe(session):
    try:
        output = session.run('/system/identity/print')
    except (WinboxError, OSError, ValueError):
        raise ToolError('WinBox connection or login failed. Verify endpoint and credentials.') from None
    match = re.search(r'^\s*name:\s*(.+)$', output, re.M)
    if not match:
        raise ToolError('Could not verify router identity. Check read permissions.')
    return match[1].strip()


manager = Manager()
