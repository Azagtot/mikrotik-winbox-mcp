import unittest
from unittest.mock import patch

from mikrotik_winbox_mcp import core
from mikrotik_winbox_mcp.server import main, server
from mikrotik_winbox_mcp.session import WinboxError, session_from_env


class SettingsTests(unittest.TestCase):
    def test_port(self):
        env = {'MIKROTIK_PASSWORD': 'fixture'}
        self.assertEqual(session_from_env(env).port, 8291)
        for port in (1, 8292, 65535):
            self.assertEqual(session_from_env(dict(env, MIKROTIK_PORT=str(port))).port, port)
        for key, value in [('PORT', '8291s'), ('PORT', '0'), ('PORT', '65536'),
                           ('ROWS', '-1'), ('COLS', ''), ('COMMAND_TIMEOUT', 'nan'),
                           ('CONNECT_TIMEOUT', 'inf'), ('HOST', ''), ('USERNAME', ' ')]:
            with self.assertRaisesRegex(WinboxError, 'MIKROTIK_' + key):
                session_from_env({**env, 'MIKROTIK_' + key: value})

    @patch.dict('os.environ', {'MIKROTIK_PORT': 'bad', 'MIKROTIK_PASSWORD': 'fixture'}, clear=True)
    @patch.object(server, 'run')
    def test_startup(self, serve):
        with self.assertRaisesRegex(SystemExit, 'MIKROTIK_PORT'):
            main()
        serve.assert_not_called()


class DispatchTests(unittest.IsolatedAsyncioTestCase):
    @patch('mikrotik_winbox_mcp.tools_files._file_client')
    @patch.object(core, 'get_session')
    async def test_confirmations(self, session, files):
        catalog = await server.catalog()
        guarded = set()
        for (group, action), (name, validator) in catalog.operations.items():
            schema = validator.schema
            if 'confirm' not in schema['properties']:
                continue
            guarded.add(name)
            args = {key: 'fixture' for key in schema.get('required', [])}
            args.update({k: v for k, v in dict(path='/interface', where='name=ether1',
                         attributes={'comment': 'example'}, enabled=True, servers=['192.0.2.1'],
                         mac_address='00:11:22:33:44:55').items() if k in args})
            if name == 'router_connect':
                args['remember'] = True
            with self.subTest(tool=name):
                with self.assertRaisesRegex(core.ToolError, 'confirm=true'):
                    await server.call_tool(group, {'action': action, **args})
        self.assertEqual(len(guarded), 67)
        session.assert_not_called()
        files.assert_not_called()

    async def call(self, operation, args):
        from mikrotik_winbox_mcp.catalog import GROUPS
        group, action = next((g, a) for g, ops in GROUPS.items() for a, n in ops.items() if n == operation)
        return await server.call_tool(group, {'action': action, **args})

    @patch.object(core, 'get_session')
    async def test_dispatch(self, session):
        run = session.return_value.run
        run.return_value = ''
        preview = await self.call('menu_add', {'path': '/ip/pool', 'attributes': {'name': 'test'}, 'dry_run': True})
        self.assertFalse(preview.is_error)
        for cmd in ('/system/reboot', '/ip/firewall/filter/reset-counters', '/export file=test'):
            with self.assertRaisesRegex(core.ToolError, 'allow_changes=true'):
                await self.call('run_command', {'command': cmd})
        run.assert_not_called()
        result = await self.call('set_identity', {'name': 'fixture', 'confirm': True})
        self.assertFalse(result.is_error)
        self.assertEqual(run.call_args.args[0], '/system/identity/set name=fixture')
        run.return_value = 'name: MAIN'
        self.assertFalse((await self.call('run_command', {'command': '/system identity print'})).is_error)

    @patch.object(core, 'get_session')
    async def test_errors(self, session):
        for name, args, message in [('lte_monitor', {'interface': 'lte1'}, 'no such item'),
                                    ('system_clock', {}, 'failure: denied'),
                                    ('active_clients', {}, 'not enough permissions'),
                                    ('vulnerability_scan', {}, 'syntax error (line 1 column 3)'),
                                    ('set_identity', {'name': 'test', 'confirm': True}, 'invalid value')]:
            session.return_value.run.return_value = message
            with self.assertRaises(core.ToolError) as caught:
                await self.call(name, args)
            self.assertIn(message, str(caught.exception))
