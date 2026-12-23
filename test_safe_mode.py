import os
import re
import unittest
from unittest.mock import patch

from mcp.server.mcpserver.exceptions import ToolError
from mikrotik_winbox_mcp import core, routers, tools_routers
from mikrotik_winbox_mcp.server import server
from mikrotik_winbox_mcp.session import WinboxSession


class Terminal:
    def __init__(self):
        self.active = self.busy = self.fail = False
        self.sent = []
        self.queue = []

    def send_terminal_input(self, data):
        self.sent.append(data)
        if self.fail:
            raise ConnectionResetError()
        if data == b'\x18':
            if self.busy:
                self.queue.append(b'Hijacking Safe Mode from someone [u/r/d]:')
                return
            self.active = not self.active
            self.queue.append(b'[Safe Mode taken]\r\n' if self.active else b'[Safe Mode released]\r\n')
        elif data == b'\x04':
            self.active = False
            return
        else:
            marker = re.search(rb':put "([^"]+)"', data)
            if marker:
                self.queue.append(b'\r\n' + marker[1] + b'\r\n')
        self.queue.append(b'[user@lab] ' + (b'\x1b[32m<SAFE>\x1b[0m ' if self.active else b'> '))

    def receive_terminal_output(self, timeout):
        return self.queue.pop(0) if self.queue else b''

    def close(self):
        pass


class SafeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.manager = routers.Manager()
        self.addCleanup(self.manager.disconnect, shutdown=True)
        for module in (core, tools_routers):
            p = patch.object(module, 'manager', self.manager)
            p.start()
            self.addCleanup(p.stop)
        for key in ('lab', 'other'):
            s = WinboxSession(key, command_timeout=0.1)
            s._client = Terminal()
            self.manager.active[key] = routers.Connection(routers.Endpoint(key), s)
        self.s = self.manager.active['lab'].session
        self.t = self.s._client

    async def action(self, action, **params):
        if action != 'safe_mode_status':
            params.setdefault('confirm', True)
        result = await server.call_tool('router', dict(action=action, router='lab', **params))
        return result.content[0].text

    async def write(self, **params):
        result = await server.call_tool('advanced', dict(action='set', router='lab', path='/interface/ethernet',
                                       where='name=ether5', attributes={'comment': 'test'}, confirm=True, **params))
        return result.content[0].text

    async def test_auto_enter_and_commit(self):
        self.assertIn('not committed', await self.write(safe_mode=True))
        await self.write()
        self.assertEqual(self.t.sent.count(b'\x18'), 1)
        self.assertIn('active', await self.action('safe_mode_status'))
        self.assertEqual(self.manager.active['other'].session.safe.state, 'inactive')
        self.assertIn('committed', await self.action('safe_mode_commit'))
        self.assertEqual(self.s.safe.state, 'inactive')
        with self.assertRaises(ToolError):
            await self.action('safe_mode_commit')
        self.assertEqual(self.t.sent.count(b'\x18'), 2)

    async def test_refuse_takeover(self):
        self.t.busy = True
        with self.assertRaisesRegex(ToolError, 'Takeover declined'):
            await self.write(safe_mode=True)
        self.assertEqual(self.t.sent[-1], b'd')
        self.assertFalse(any(b'ether5' in line for line in self.t.sent))

    async def test_loss(self):
        await self.action('safe_mode_enable')
        self.t.fail = True
        with patch.object(self.s, '_connect_locked') as connect:
            with self.assertRaisesRegex(ToolError, 'unknown'):
                await self.write()
            with self.assertRaisesRegex(ToolError, 'blocked'):
                await self.write()
            connect.assert_not_called()
        self.assertIn('unknown', await self.action('safe_mode_status'))

    async def test_rollback_and_recovery(self):
        await self.action('safe_mode_enable')
        self.assertIn('rollback_requested', await self.action('safe_mode_rollback'))
        self.assertEqual(self.t.sent[-1], b'\x04')
        with self.assertRaisesRegex(ToolError, 'blocked'):
            await self.action('reconnect')
        with patch.object(tools_routers, 'probe', return_value='lab'):
            await self.action('reconnect', acknowledge_recovery=True)
        self.assertEqual(self.s.safe.state, 'inactive')

    async def test_timeout_and_guards(self):
        await self.action('safe_mode_enable', timeout=60)
        for op in ('disconnect', 'reconnect'):
            with self.assertRaises(ToolError):
                await self.action(op)
        with self.assertRaises(ToolError):
            await server.call_tool('router', {'action': 'disconnect_all', 'confirm': True})
        with self.assertRaises(ToolError):
            await server.call_tool('system', {'action': 'reboot', 'router': 'lab', 'confirm': True})
        self.s.safe._expire(self.t, self.s.safe.deadline)
        self.assertEqual(self.s.safe.state, 'rollback_requested')
        self.assertEqual(self.t.sent[-1], b'\x04')

    @patch.dict(os.environ, MIKROTIK_REQUIRE_SAFE_MODE='true')
    async def test_policy(self):
        await self.write(dry_run=True)
        self.assertEqual(self.t.sent, [])
        await self.write()
        self.t.active = False
        with self.assertRaisesRegex(ToolError, 'unknown'):
            await self.action('safe_mode_commit')
        self.assertEqual(self.t.sent.count(b'\x18'), 1)
