import asyncio
import importlib
import pkgutil
import unittest
from unittest.mock import patch

from mcp.server.mcpserver.exceptions import ToolError

import mikrotik_winbox_mcp as package
from mikrotik_winbox_mcp.server import server
from mikrotik_winbox_mcp import tools_clients as clients, tools_network as network, tools_lte as lte


class ExportTests(unittest.TestCase):
    def test_registration(self):
        tools = asyncio.run(server.list_tools())
        schemas = {tool.name: tool.input_schema for tool in tools}
        self.assertEqual(len(tools), len(schemas))
        for module in pkgutil.iter_modules(package.__path__):
            if module.name.startswith('tools_'):
                importlib.import_module(f'{package.__name__}.{module.name}')
        self.assertEqual(set(schemas), {t.name for t in asyncio.run(server.list_tools())})
        self.assertIn('stats', schemas['port_forwarding']['properties'])
        self.assertEqual(len(schemas), 20)
        from mikrotik_winbox_mcp.catalog import GROUPS
        self.assertEqual(sum(map(len, GROUPS.values())), 135)
        for name, actions in GROUPS.items():
            self.assertEqual(schemas[name]['properties']['action']['enum'], list(actions))

    @patch('mikrotik_winbox_mcp.core.get_session')
    def test_guardrails(self, session):
        for fn, args in [(clients.client_details, ('bad',)), (clients.client_reset_counters, ('00:11:22:33:44:55',)),
                         (network.set_upnp, (True,)), (network.set_detect_internet, ('all',)),
                         (lte.lte_esim_provision, ('lte1', 'LPA:1$example.org$test'))]:
            with self.assertRaises(ToolError):
                fn(*args)
        session.assert_not_called()

    @patch('mikrotik_winbox_mcp.core.get_session')
    def test_commands(self, session):
        run = session.return_value.run
        run.return_value = ''
        clients.client_details('aa-bb-cc-dd-ee-ff')
        self.assertEqual(run.call_count, 7)
        for call in run.call_args_list:
            self.assertIn('where mac-address=AA:BB:CC:DD:EE:FF', call.args[0])
        run.side_effect = lambda command, **kwargs: command
        result = lte.lte_esim_provision('lte1', 'LPA:1$example.org$token', confirm=True)
        self.assertIn(r'LPA:1\$example.org\$token', run.call_args.args[0])
        self.assertNotIn('token', result)
