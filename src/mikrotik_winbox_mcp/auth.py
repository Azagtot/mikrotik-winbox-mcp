"""Local-only authentication. Never pass credentials in child arguments or MCP output."""
import os
import shutil
import subprocess
import sys
import threading
from dataclasses import dataclass
import re

from mcp.server.mcpserver.exceptions import ToolError


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int = 8291
    username: str = 'admin'
    interface: str | None = None

    def __post_init__(self):
        from .mac import is_mac, normalize, PORT
        host = self.host.strip().lower()
        if is_mac(host):
            try:
                host = normalize(host)
            except ValueError as exc:
                raise ToolError(str(exc)) from exc
            if self.port != PORT:
                raise ToolError('MAC WinBox uses UDP 20561, not a TCP port.')
        elif self.interface is not None:
            raise ToolError('interface is only available for MAC WinBox.')
        elif not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,252}', host):
            raise ToolError('Expected an IPv4 address or DNS hostname, without a port.')
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ToolError('Port must be between 1 and 65535.')
        if not self.username.strip() or not self.username.isprintable() or len(self.username) > 128:
            raise ToolError('Invalid username.')
        object.__setattr__(self, 'host', host)

    @property
    def service(self):
        if ':' in self.host:
            return f'mikrotik-winbox-mac://{self.host}/{self.interface or "auto"}'
        return f'mikrotik-winbox-mcp://{self.host}:{self.port}'


def _backend():
    # Never auto-select third-party, plaintext or fallback keyrings.
    if sys.platform == 'darwin':
        from keyring.backends.macOS import Keyring
        return Keyring()
    if sys.platform == 'win32':
        from keyring.backends.Windows import WinVaultKeyring
        return WinVaultKeyring()
    if sys.platform.startswith('linux'):
        from keyring.backends.SecretService import Keyring
        return Keyring()
    raise RuntimeError('Unsupported credential store')


def read_1password_ref(ref: str) -> str:
    """Resolve a 1Password secret reference (op://vault/item/field) via the op CLI."""
    ref = ref.strip()
    if not ref.startswith('op://') or any(c in ref for c in '\r\n\x00') or len(ref) > 512:
        raise ToolError('Invalid 1Password reference; expected op://vault/item/field.')
    op_bin = shutil.which('op')
    if not op_bin:
        raise ToolError('1Password CLI (op) is not installed or not in PATH.')
    env = {k: v for k, v in os.environ.items() if not k.startswith('MIKROTIK_')}
    try:
        result = subprocess.run(
            [op_bin, 'read', ref],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=15,
            check=True,
        )
        password = result.stdout.decode('utf-8').rstrip('\r\n')
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise ToolError('1Password read failed or timed out. Verify op session and reference.') from None
    if not password or any(c in password for c in '\r\n\x00'):
        raise ToolError('1Password returned an empty or invalid secret.')
    return password


def lookup_1password_ref(endpoint: Endpoint) -> str | None:
    """Find a matching op:// reference from MIKROTIK_OP_MAP (per-host) or MIKROTIK_OP_REF."""
    import json

    raw_map = os.getenv('MIKROTIK_OP_MAP', '').strip()
    if raw_map:
        try:
            mapping = json.loads(raw_map)
        except ValueError:
            raise ToolError('MIKROTIK_OP_MAP must be valid JSON mapping host or host:port to op:// reference.') from None
        if not isinstance(mapping, dict):
            raise ToolError('MIKROTIK_OP_MAP must be a JSON object.')
        lowered = {str(k).strip().lower(): v for k, v in mapping.items()}
        for key in (f'{endpoint.host}:{endpoint.port}', endpoint.host):
            if key in lowered and lowered[key]:
                return str(lowered[key]).strip()
    op_ref = os.getenv('MIKROTIK_OP_REF', '').strip()
    return op_ref or None


def credential(endpoint: Endpoint, operation: str, password: str | None = None):
    if operation == 'get':
        op_ref = lookup_1password_ref(endpoint)
        if op_ref:
            return read_1password_ref(op_ref)
    try:
        store = _backend()
        args = (endpoint.service, endpoint.username)
        if operation == 'save':
            return store.set_password(*args, password)
        value = store.get_password(*args)
        if operation == 'delete':
            if value is not None:
                store.delete_password(*args)
            return None
        return value
    except Exception:
        raise ToolError('OS credential store unavailable or locked. Unlock it or use session authentication.') from None


_MAC = '''on run argv
set reply to display dialog (item 1 of argv) default answer "" with hidden answer buttons {"Cancel", "Connect"} default button "Connect" cancel button "Cancel" with title "MikroTik WinBox"
return text returned of reply
end run'''
_WINDOWS = '''$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
Add-Type -AssemblyName PresentationFramework
$w = New-Object Windows.Window
$w.Title = 'MikroTik WinBox'; $w.Width = 460; $w.SizeToContent = 'Height'
$w.WindowStartupLocation = 'CenterScreen'
$p = New-Object Windows.Controls.StackPanel; $p.Margin = 16; $w.Content = $p
$t = New-Object Windows.Controls.TextBlock; $t.TextWrapping = 'Wrap'; $t.Text = $env:WINBOX_MESSAGE
$b = New-Object Windows.Controls.PasswordBox; $b.Margin = '0,12,0,12'
$ok = New-Object Windows.Controls.Button; $ok.Content = 'Connect'; $ok.IsDefault = $true
$ok.Add_Click({ $w.DialogResult = $true })
foreach ($item in @($t,$b,$ok)) { [void]$p.Children.Add($item) }
$w.Add_ContentRendered({ [void]$b.Focus() })
if ($w.ShowDialog() -ne $true) { exit 1 }
[Console]::WriteLine($b.Password)'''
_TK = '''import tkinter as tk, sys
from tkinter.simpledialog import askstring
root = tk.Tk(); root.withdraw()
value = askstring('MikroTik WinBox', sys.argv[1], show='*', parent=root)
if not value: sys.exit(1)
sys.stdout.buffer.write(value.encode('utf-8'))'''
_dialog_lock = threading.Lock()


def prompt(endpoint: Endpoint, remember: bool) -> str:
    message = f'Host: {endpoint.host}:{endpoint.port}\nUser: {endpoint.username}\n'
    message += 'Save password in OS credential store after login.' if remember else 'Session only. Password will not be saved.'
    env = {k: v for k, v in os.environ.items() if not k.startswith('MIKROTIK_')}
    if sys.platform == 'darwin':
        cmd = ['/usr/bin/osascript', '-e', _MAC, message]
    elif sys.platform == 'win32':
        env['WINBOX_MESSAGE'] = message
        shell = os.path.join(os.environ['SystemRoot'], 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
        cmd = [shell, '-NoProfile', '-STA', '-Command', _WINDOWS]
    elif shutil.which('zenity'):
        cmd = ['zenity', '--entry', '--hide-text', '--no-markup', '--title=MikroTik WinBox', '--text=' + message]
    else:
        cmd = [sys.executable, '-I', '-c', _TK, message]
    with _dialog_lock:
        try:
            result = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, timeout=120, check=True)
            password = result.stdout.decode('utf-8').rstrip('\r\n')
        except (OSError, subprocess.SubprocessError, UnicodeError):
            raise ToolError('Password dialog cancelled or unavailable. Use a desktop session or preconfigured OS store.') from None
    if not password or any(c in password for c in '\r\n\x00'):
        raise ToolError('Password entry cancelled or invalid.')
    return password
