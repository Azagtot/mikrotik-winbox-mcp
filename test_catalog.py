import os
import sys
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.mcpserver.exceptions import ToolError

from mikrotik_winbox_mcp.catalog import GROUPS, read_only_setting
from mikrotik_winbox_mcp.server import server


class CatalogTests(unittest.IsolatedAsyncioTestCase):
    async def test_every_action_routes_once(self):
        catalog = await server.catalog()
        for group, actions in GROUPS.items():
            schema = catalog.tools[group].input_schema
            Draft202012Validator.check_schema(schema)
            for action, name in actions.items():
                with self.subTest(group=group, action=action):
                    validator = catalog.operations[group, action][1]
                    args = {k: 'fixture' for k in validator.schema.get('required', [])}
                    for k, value in {'attributes': {}, 'servers': ['192.0.2.1'], 'enabled': False}.items():
                        if k in args:
                            args[k] = value
                    request = {'action': action, **args}
                    Draft202012Validator(schema).validate(request)
                    self.assertEqual(catalog.resolve(group, request), (name, args))

    @patch('mikrotik_winbox_mcp.core.get_session')
    async def test_invalid_requests(self, session):
        for group, params in [('system', {}), ('dns', {'action': 'set_servers', 'confirm': True}),
                              ('dns', {'action': 'info', 'servers': []}), ('router', {'action': 'list', 'password': 'secret'}),
                              ('firewall', {'action': 'rules', 'table': 'typo'}), ('system_info', {}),
                              ('system', {'action': 'reset', 'confirm': 'true'})]:
            with self.assertRaises(ToolError) as err:
                await server.call_tool(group, params)
            self.assertNotIn('secret', str(err.exception))
        session.assert_not_called()

    async def test_read_only_stdio(self):
        params = StdioServerParameters(command=sys.executable, args=['-m', 'mikrotik_winbox_mcp.server'],
                                       env={'MIKROTIK_READ_ONLY': 'true', 'MIKROTIK_PASSWORD': ''})
        async with stdio_client(params) as streams, ClientSession(*streams) as client:
            await client.initialize()
            tools = {t.name: t.input_schema for t in (await client.list_tools()).tools}
            self.assertEqual(len(tools), 20)
            self.assertEqual(tools['dns']['properties']['action']['enum'], ['info'])
            self.assertNotIn('remember', tools['router']['properties'])
            result = await client.call_tool('router', {'action': 'list'})
            self.assertFalse(result.is_error)
            self.assertEqual(result.content[0].text, '{}')
            for name, args in [('system', {'action': 'reboot', 'confirm': True}),
                               ('reboot_router', {'confirm': True}),
                               ('advanced', {'action': 'run_command', 'command': '/system/identity/print'}),
                               ('advanced', {'action': 'export', 'show_sensitive': True}),
                               ('router', {'action': 'connect', 'remember': True})]:
                self.assertTrue((await client.call_tool(name, args)).is_error)

    @patch.dict(os.environ, {'MIKROTIK_READ_ONLY': 'typo'})
    def test_invalid_policy(self):
        with self.assertRaises(ValueError):
            read_only_setting()
