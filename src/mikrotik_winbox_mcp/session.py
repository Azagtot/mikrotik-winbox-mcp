"""Persistent WinBox terminal session over TCP 8291.

Wraps the vendored WinBox Terminal Protocol client (EC-SRP5 auth, AES-128-CBC
encrypted M2 messages) and provides synchronous RouterOS CLI helpers.
"""

from __future__ import annotations

import re
import secrets
import socket
import threading
import time
from typing import Optional

from .vendor.winbox_terminal_client import (
    AuthenticationError,
    ConnectionError_ as WinboxConnectionError,
    WinboxTerminalClient,
)


class WinboxError(RuntimeError):
    """Raised when a WinBox CLI operation fails."""


class WinboxCommandTimeout(WinboxError):
    """Raised when a forwarded RouterOS command does not finish in time."""


_ANSI_RE = re.compile(
    r"""
    \x1b\[[0-?]*[ -/]*[@-~]      # CSI sequences
    | \x1b\][^\x07\x1b]*(?:\x07|\x1b\\)  # OSC sequences
    | \x1b[@-_]                  # two-byte ESC sequences
    """,
    re.VERBOSE,
)
_PROMPT_LINE_RE = re.compile(r"\[[^\]\n]*@[^\]\n]*\][^\n>]*>[^\n]*")
_PROMPT_END_RE = re.compile(r"\[[^\]\n]*@[^\]\n]*\][^\n>]*>\s*\Z")


_BRACKET_PATH_RE = re.compile(r"\[(/[^\s;\]]+)")


def _ros6_normalize_command(command: str) -> str:
    """Convert slash-separated RouterOS 7 path tokens to space-separated ROS 6 syntax."""
    if command.startswith("/"):
        parts = command.split(None, 1)
        head = parts[0]
        if "/" in head[1:]:
            norm_head = "/" + head[1:].replace("/", " ")
            command = f"{norm_head} {parts[1]}" if len(parts) > 1 else norm_head
    if "[/" in command:
        command = _BRACKET_PATH_RE.sub(
            lambda m: "[/" + m.group(1)[1:].replace("/", " ") if "/" in m.group(1)[1:] else m.group(0),
            command,
        )
    return command
def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _normalize_text(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    text = _strip_ansi(text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = text.replace("\x07", "")
    # Collapse "char + backspace" pairs used by interactive terminals.
    while "\b" in text:
        text = re.sub(r"[^\n]\b", "", text, count=1)
        text = text.replace("\b", "")
    return text


def _clean_output(raw: bytes, command_lines: list[str], marker: str) -> str:
    text = _normalize_text(raw)
    lines = text.split("\n")

    # Cut at the marker result line printed by :put "<marker>".
    for i, line in enumerate(lines):
        if line.strip() == marker:
            lines = lines[:i]
            break

    cleaned: list[str] = []
    cmd_set = {line.strip() for line in command_lines if line.strip()}
    cmd_set.add(f':put "{marker}"')
    sorted_cmds = sorted((c for c in cmd_set if c), key=len, reverse=True)
    for line in lines:
        stripped = line.strip()
        if _PROMPT_LINE_RE.fullmatch(stripped):
            continue
        # Interactive echo can be redrawn on the same line (ANSI cursor-left)
        # leaving the command glued to itself, e.g. "/ip/dns/export/ip/dns/export".
        while True:
            before = line
            for cmd in sorted_cmds:
                while line.startswith(cmd):
                    line = line[len(cmd):]
            if line == before:
                break
        stripped = line.strip()
        if not stripped or stripped in cmd_set:
            continue
        # Handle a prompt glued to the end of an echoed command line, e.g.
        # "/system/resource/print[admin@MAIN] > /system/resource/print".
        if _PROMPT_LINE_RE.search(line):
            prefix = _PROMPT_LINE_RE.split(line, maxsplit=1)[0]
            if prefix.strip() in cmd_set or not prefix.strip():
                continue
            line = prefix
        cleaned.append(line.rstrip())

    while cleaned and cleaned[0].strip() in ("", "/"):
        cleaned.pop(0)
    while cleaned and not cleaned[-1].strip():
        cleaned.pop()
    return "\n".join(cleaned)


class WinboxSession:
    def __init__(
        self,
        host: str,
        port: int = 8291,
        username: str = "admin",
        password: str = "",
        cols: int = 200,
        rows: int = 60,
        connect_timeout: float = 10.0,
        command_timeout: float = 30.0,
    ) -> None:
        self.host = host
        self.interface: str | None = None
        self.port = int(port)
        self.username = username
        self.password = password
        self.cols = cols
        self.rows = rows
        self.connect_timeout = connect_timeout
        self.command_timeout = command_timeout
        self._lock = threading.RLock()
        self._client: Optional[WinboxTerminalClient] = None
        self.ros_major: Optional[int] = None
        from .safe_mode import SafeMode
        self.safe = SafeMode(self)

    # ------------------------------------------------------------------ setup
    def _close_locked(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None
        self.ros_major = None

    def close(self) -> None:
        with self._lock:
            if self.safe.state == 'active':
                self.safe._finish('unknown')
            self._close_locked()

    def _connect_locked(self) -> None:
        self._close_locked()
        client = WinboxTerminalClient(self.host, self.port, timeout=self.connect_timeout)
        try:
            client.connect(interface=self.interface)
            client.authenticate(self.username, self.password)
            if not client.open_terminal(self.password, self.cols, self.rows):
                raise WinboxError("WinBox authentication succeeded but opening the terminal failed")
            client.socket.setblocking(False)
            client.send_ready_signal()
            self._client = client
            self._drain_initial_locked(timeout=8.0)
            self._detect_ros_major_locked()
        except Exception:
            try:
                client.close()
            except Exception:
                pass
            self._client = None
            raise

    def _drain_initial_locked(self, timeout: float) -> None:
        if self._client is None:
            return
        deadline = time.monotonic() + timeout
        buf = bytearray()
        while time.monotonic() < deadline:
            chunk = self._client.receive_terminal_output(timeout=0.1)
            if chunk:
                buf += chunk
                text = _normalize_text(bytes(buf))
                if _PROMPT_END_RE.search(text.rstrip()):
                    return

    def _detect_ros_major_locked(self) -> None:
        if self.ros_major is not None or self._client is None:
            return
        try:
            out = self._run_locked("/system resource print", timeout=8.0)
            match = re.search(r"^\s*version:\s*(\d+)\.", out, re.M)
            if match:
                self.ros_major = int(match.group(1))
        except Exception:
            pass

    # ------------------------------------------------------------------ core
    def run(self, command: str, timeout: Optional[float] = None) -> str:
        command = command.strip()
        if not command:
            raise WinboxError("Command must not be empty")
        if any(key in command for key in ('\x18', '\x04', '\x1b')):
            raise WinboxError('Terminal control keys require the router Safe Mode actions.')
        timeout = self.command_timeout if timeout is None else float(timeout)
        with self._lock:
            if self.safe.state == 'active':
                if any(ord(c) < 32 or ord(c) == 127 for c in command):
                    raise WinboxError('Control characters are forbidden in Safe Mode.')
                self.safe.check_deadline()
                self.safe.verify()
                self.safe.check_deadline()
                try:
                    output = self._run_locked(command, timeout)
                except Exception:
                    self.safe.lost()
                self.safe.verify()
                self.safe.check_deadline()
                return output
            last_error: Optional[Exception] = None
            for _ in range(2):
                try:
                    if self._client is None:
                        self._connect_locked()
                    assert self._client is not None
                    return self._run_locked(command, timeout)
                except WinboxCommandTimeout:
                    self._close_locked()
                    raise
                except (OSError, WinboxConnectionError, AuthenticationError) as exc:
                    last_error = exc
                    self._close_locked()
                    if getattr(exc, "sent_command", False):
                        break
                except WinboxError:
                    raise
            raise WinboxError(f"WinBox connection error: {last_error}")

    def _run_locked(self, command: str, timeout: float) -> str:
        client = self._client
        if client is None:
            raise WinboxError("Not connected")
        command_lines = [line.rstrip("\r") for line in command.split("\n") if line.strip()]
        if self.ros_major == 6:
            command_lines = [_ros6_normalize_command(line) for line in command_lines]
        marker = f"__MCP_DONE_{secrets.token_hex(4)}__"
        marker_cmd = f':put "{marker}"'
        payload = "".join(f"{line}\r" for line in command_lines) + f"{marker_cmd}\r"

        # Drain any pending prompt/garbage before sending a new command.
        self._drain_loose_locked(client)

        try:
            client.send_terminal_input(payload.encode("utf-8"))
        except OSError as exc:
            # A lost MAC ACK does not imply the router failed to execute the command.
            setattr(exc, "sent_command", self.interface is not None)
            raise

        marker_re = re.compile(rf"(?m)^[ \t]*{re.escape(marker)}[ \t]*$")
        buf = bytearray()
        deadline = time.monotonic() + timeout
        pager_sent = 0
        while time.monotonic() < deadline:
            try:
                chunk = client.receive_terminal_output(timeout=0.1)
            except OSError as exc:
                setattr(exc, "sent_command", True)
                raise
            if chunk:
                buf += chunk
                text = _normalize_text(bytes(buf))
                if "-- MORE --" in text or "--More--" in text:
                    if pager_sent < 5:
                        pager_sent += 1
                        client.send_terminal_input(b"q")
                if marker_re.search(text):
                    output = _clean_output(bytes(buf), command_lines, marker)
                    if pager_sent:
                        output += "\n[output truncated by RouterOS pager]"
                    return output
        partial = _clean_output(bytes(buf), command_lines, marker)
        raise WinboxCommandTimeout(
            f"Command timed out after {timeout:g}s.\n{partial}".rstrip()
        )

    def _drain_loose_locked(self, client: WinboxTerminalClient, duration: float = 0.08) -> None:
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            chunk = client.receive_terminal_output(timeout=0.02)
            if not chunk:
                break


def session_from_env(env: Optional[dict[str, str]] = None, *, require_password: bool = True) -> WinboxSession:
    import os

    values = env if env is not None else os.environ
    password = values.get("MIKROTIK_PASSWORD", "")
    if require_password and not password:
        raise WinboxError(
            "MIKROTIK_PASSWORD is not set. Configure it in the MCP server environment."
        )
    def integer(key: str, default: int) -> int:
        text = values.get(key, str(default)).strip()
        if not re.fullmatch(r'[0-9]{1,5}', text) or not 1 <= int(text) <= 65535:
            raise WinboxError(f'{key} must be an integer from 1 to 65535 (default {default})')
        return int(text)

    def timeout(key: str, default: float) -> float:
        try:
            seconds = float(values.get(key, str(default)))
        except ValueError:
            seconds = 0
        if not 0 < seconds < float('inf'):
            raise WinboxError(f'{key} must be a positive finite number of seconds')
        return seconds

    host = values.get('MIKROTIK_HOST', '192.168.88.1').strip()
    username = values.get('MIKROTIK_USERNAME', 'admin')
    if not host or not host.isprintable() or ' ' in host:
        raise WinboxError('MIKROTIK_HOST must be a hostname or IP address')
    if not username.strip() or not username.isprintable():
        raise WinboxError('MIKROTIK_USERNAME must be a nonempty printable name')
    return WinboxSession(
        host=host, port=integer('MIKROTIK_PORT', 8291), username=username, password=password,
        cols=integer('MIKROTIK_COLS', 200), rows=integer('MIKROTIK_ROWS', 60),
        connect_timeout=timeout('MIKROTIK_CONNECT_TIMEOUT', 10),
        command_timeout=timeout('MIKROTIK_COMMAND_TIMEOUT', 30),
    )
