import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

from mikrotik_winbox_mcp import auth, routers, core, tools_routers
from mikrotik_winbox_mcp.server import server
from mikrotik_winbox_mcp.session import WinboxError, WinboxSession
from mcp.server.mcpserver.exceptions import ToolError


class RouterTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'routers.json'
        self.manager = routers.Manager(routers.Registry(self.path))
        self.addCleanup(self.manager.disconnect)
        def start(p):
            self.addCleanup(p.stop)
            return p.start()
        start(patch.dict(os.environ, {}, clear=True))
        start(patch.object(core, 'manager', self.manager))
        start(patch.object(tools_routers, 'manager', self.manager))
        self.store = start(patch.object(routers, 'credential', return_value=None))
        self.prompt = start(patch.object(routers, 'prompt', return_value='fixture-secret'))
        self.run = start(patch.object(WinboxSession, 'run', autospec=True,
                                     side_effect=lambda s, *a, **kw: 'name: ' + s.host))

    async def call(self, tool, **args):
        from mikrotik_winbox_mcp.catalog import GROUPS
        group, action = next((group, action) for group, ops in GROUPS.items()
                             for action, target in ops.items() if target == tool)
        result = await server.call_tool(group, {'action': action, **args})
        return result.content[0].text

    async def test_routing(self):
        self.manager.startup()
        with self.assertRaisesRegex(ToolError, 'No connected'):
            await self.call('ip_services')
        await self.call('router_connect', host='one.local', alias='A', auth='session')
        self.assertIn('one.local', await self.call('ip_services'))
        await self.call('router_connect', host='two.local', alias='B', port=8292)
        with self.assertRaisesRegex(ToolError, 'Multiple'):
            await self.call('system_info')
        await self.call('router_select', router='a')
        self.assertIn('one.local', await self.call('ip_services'))
        for name, args in [('set_identity', dict(name='fixture', confirm=True)),
                           ('run_command', dict(command='/system/identity/print', allow_changes=True)),
                           ('file_mkdir', dict(name='fixture', confirm=True))]:
            with self.assertRaisesRegex(ToolError, 'Multiple'):
                await self.call(name, **args)
        with self.assertRaisesRegex(ToolError, 'Unknown'):
            await self.call('system_info', router='missing')
        self.assertIn('two.local', await self.call('set_identity', router='B', name='fixture', confirm=True))
        self.assertIn('two.local', await self.call('menu_get', path='/interface', where='name=ether1', router='B'))
        outputs = await asyncio.gather(*(self.call('system_info', router=k) for k in 'abababab'))
        for index, output in enumerate(outputs):
            self.assertNotIn('one.local' if index % 2 else 'two.local', output)
        self.assertIsNone(self.manager.current.get())
        with patch('mikrotik_winbox_mcp.tools_files.WinboxFileClient') as client:
            client.return_value.__enter__.return_value.list.return_value = []
            await self.call('file_list', router='b')
            self.assertEqual(client.call_args.kwargs['port'], 8292)
        old = self.manager.active['b'].session
        await self.call('router_disconnect_all', confirm=True)
        self.assertEqual(old.password, '')
        self.assertEqual(await self.call('router_list'), '{}')

    async def test_profiles(self):
        await self.call('router_connect', host='EXAMPLE.org', alias='lab', username='operator', port=9999,
                        remember=True, confirm=True)
        endpoint = auth.Endpoint('example.org', 9999, 'operator')
        self.store.assert_called_with(endpoint, 'save', 'fixture-secret')
        await self.call('router_save', router='lab', confirm=True)
        self.assertEqual(json.loads(self.path.read_text()), {'lab':vars(endpoint)})
        self.assertNotIn('fixture-secret', await self.call('router_list'))
        await self.call('router_disconnect', router='lab', confirm=True)
        self.store.return_value = 'stored'
        await self.call('router_connect', alias='lab', auth='keyring')
        self.prompt.assert_called_once()
        self.assertEqual(self.manager.active['lab'].session.password, 'stored')
        await self.call('router_forget', router='lab', confirm=True, delete_credentials=True)
        self.store.assert_called_with(endpoint, 'delete')
        self.assertEqual(await self.call('router_saved_list'), '{}')

    async def test_failure(self):
        with self.assertRaisesRegex(ToolError, 'No stored'):
            await self.call('router_connect', host='example.org', auth='keyring')
        self.prompt.assert_not_called()
        await self.call('router_connect', host='example.org', auth='session')
        old = self.manager.active['example.org']
        self.store.reset_mock()
        self.run.side_effect = WinboxError('fixture-secret')
        with self.assertRaises(ToolError) as error:
            await self.call('router_credentials_update', router='example.org', remember=True, confirm=True)
        self.assertNotIn('fixture-secret', str(error.exception))
        self.store.assert_not_called()
        self.assertIs(self.manager.active['example.org'], old)

    async def test_legacy(self):
        os.environ.update(MIKROTIK_HOST='legacy.local', MIKROTIK_PASSWORD='legacy', MIKROTIK_PORT='9010')
        self.manager.startup()
        self.assertEqual(self.manager.active['default'].session.port, 9010)
        await self.call('router_connect', host='other.local', auth='session')
        self.assertEqual(self.manager.active['other.local'].session.password, 'fixture-secret')
        self.assertEqual(self.manager.active['other.local'].session.port, 8291)

    async def test_schema(self):
        tools = await server.list_tools()
        self.assertEqual(len(tools), 20)
        for tool in tools:
            props = tool.input_schema['properties']
            if tool.name == 'router':
                self.assertNotIn('password', props)
            self.assertIn('router', props)

    @patch.object(auth.subprocess, 'run')
    def test_desktop_prompts(self, run):
        run.return_value = Mock(stdout=b' fixture-secret  \r\n')
        os.environ.update(SystemRoot='C:\\Windows', MIKROTIK_PASSWORD='legacy')
        for platform in ('win32', 'darwin', 'linux'):
            with patch.object(auth.sys, 'platform', platform), patch.object(auth.shutil, 'which', return_value='zenity'):
                self.assertEqual(auth.prompt(auth.Endpoint('test.local'), False), ' fixture-secret  ')
                self.assertNotIn('fixture-secret', str(run.call_args))
                self.assertNotIn('MIKROTIK_PASSWORD', run.call_args.kwargs['env'])
