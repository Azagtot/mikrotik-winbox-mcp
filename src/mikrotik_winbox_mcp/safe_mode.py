"""Native RouterOS Safe Mode, owned by one persistent mepty terminal."""
import os
import re
import secrets
import threading
import time

from mcp.server.mcpserver.exceptions import ToolError

# Allow only configuration operations, not arbitrary scripts, files or operational commands.
COMPATIBLE = frozenset('''
set_identity set_dns_servers set_upnp set_detect_internet set_wan_dhcp set_wan_static add_pppoe_client
wireless_set_interface wireless_security_set wifi_security_add wifi_security_set wifi_configuration_add
wifi_configuration_set wifi_channel_set capsman_set_configuration capsman_security_set capsman_channel_set
port_forward_add port_forward_set port_forward_remove port_forward_enable port_forward_disable
kid_control_add kid_control_set kid_control_remove kid_control_set_enabled kid_control_add_device
kid_control_remove_device kid_control_set_device kid_control_assign_device lte_set
menu_add menu_set menu_remove menu_enable menu_disable menu_comment
'''.split())


def required():
    value = os.getenv('MIKROTIK_REQUIRE_SAFE_MODE', 'false').strip().lower()
    if value not in ('true', 'false', '1', '0'):
        raise ValueError('MIKROTIK_REQUIRE_SAFE_MODE must be true or false')
    return value in ('true', '1')


def compatible(name, options):
    if name not in COMPATIBLE:
        return False
    if not name.startswith('menu_'):
        return True
    path = '/' + options.get('path', '').strip().strip('/') + '/'
    return path.startswith(('/interface/', '/ip/firewall/', '/ipv6/firewall/', '/ip/address/',
                            '/ip/dhcp-server/', '/ip/dhcp-client/', '/ip/route/', '/routing/',
                            '/ip/service/', '/ip/pool/', '/queue/', '/caps-man/'))


_PROMPT = re.compile(r'(?m)^\s*\[[^\n\]]+@[^\n\]]+\][^\n<>]*(?:<SAFE>\s*>?|>)\s*\Z', re.I)


class SafeMode:
    def __init__(self, session):
        self.session = session
        self.owner = None
        self.state = 'inactive'
        self.timer = None
        self.deadline = None

    def _finish(self, state, close=False):
        if self.timer:
            self.timer.cancel()
        self.timer = self.deadline = self.owner = None
        self.state = state
        if close:
            self.session._close_locked()

    def lost(self):
        self._finish('unknown', close=True)
        raise ToolError('Safe Mode ownership lost or unverified. Outcome unknown; writes blocked. '
                        'Check router history and configuration before acknowledging recovery.') from None

    def _exchange(self, key=None):
        from .session import _normalize_text
        client = self.session._client
        if client is None or (self.owner is not None and client is not self.owner):
            self.lost()
        token = '__safe_' + secrets.token_hex(8)
        marker = re.compile(r'(?m)^\s*' + token + r'\s*$')
        buf = bytearray()
        try:
            client.send_terminal_input(key or f':put "{token}"\r'.encode())
            until = time.monotonic() + min(8, self.session.command_timeout)
            while time.monotonic() < until:
                chunk = client.receive_terminal_output(timeout=0.1)
                if not chunk:
                    continue
                buf.extend(chunk)
                text = _normalize_text(bytes(buf))
                if 'hijacking safe mode' in text.lower() or '[u/r/d]' in text.lower():
                    client.send_terminal_input(b'd')
                    if self.owner is not None:
                        self.lost()
                    self._finish('inactive', close=True)
                    raise ToolError('Another session owns Safe Mode. Takeover declined.')
                if key is None:
                    match = marker.search(text)
                    if not match:
                        continue
                    text = text[match.end():]
                prompt = _PROMPT.search(text)
                if prompt:
                    active = '<SAFE>' in prompt.group().upper()
                    if key and not re.search(r'\[safe mode (taken|released)\]', text, re.I):
                        continue
                    return active, text.lower()
        except ToolError:
            raise
        except Exception:
            self.lost()
        self.lost()

    def verify(self):
        if self.state != 'active':
            raise ToolError('This session does not own Safe Mode.')
        if not self._exchange()[0]:
            self.lost()

    def enable(self, timeout=None):
        with self.session._lock:
            if timeout is not None and not 1 <= timeout <= 86400:
                raise ToolError('Safe Mode timeout must be 1..86400 seconds.')
            if self.state == 'active':
                self.verify()
                if timeout is not None:
                    raise ToolError('Already active; the original deadline is unchanged.')
                return self.summary()
            if self.state != 'inactive':
                raise ToolError('Resolve the previous Safe Mode outcome first.')
            if self.session._client is None:
                self.session.run('/system/identity/print')
            if self._exchange()[0]:
                self.lost()
            active, text = self._exchange(b'\x18')
            if not active or '[safe mode taken]' not in text:
                self.lost()
            self.owner = self.session._client
            self.state = 'active'
            if timeout is not None:
                self.deadline = time.monotonic() + timeout
                self.timer = threading.Timer(timeout, self._expire, args=(self.owner, self.deadline))
                self.timer.daemon = True
                self.timer.start()
            return self.summary()

    def _expire(self, owner, deadline):
        with self.session._lock:
            if owner is self.owner and deadline == self.deadline:
                try:
                    self.rollback()
                except ToolError:
                    pass  # lost() has already quarantined the session.

    def check_deadline(self):
        if self.deadline is not None and time.monotonic() >= self.deadline:
            self.rollback()
            raise ToolError('Safe Mode deadline expired; rollback requested, not verified.')

    def commit(self):
        with self.session._lock:
            self.check_deadline()
            self.verify()
            self.check_deadline()
            active, text = self._exchange(b'\x18')
            if active or '[safe mode released]' not in text:
                self.lost()
            self._finish('inactive')
            return 'Safe Mode released. Changes committed.'

    def rollback(self):
        with self.session._lock:
            self.verify()
            try:
                self.owner.send_terminal_input(b'\x04')
            except Exception:
                self.lost()
            self._finish('rollback_requested', close=True)
            return self.summary()

    def summary(self):
        if self.state in ('unknown', 'rollback_requested'):
            return (f'Safe Mode: {self.state}. Verify configuration and history with reads. '
                    'Writes blocked until router reconnect with acknowledge_recovery=true.')
        result = f'Safe Mode: {self.state} on this MCP session.'
        if self.deadline is not None:
            result += f' Rollback in {max(0, self.deadline - time.monotonic()):.0f}s.'
        return result

    def status(self):
        with self.session._lock:
            if self.state == 'active':
                self.check_deadline()
                self.verify()
            return self.summary()
