import threading
import unittest
from unittest.mock import Mock, patch

from mikrotik_winbox_mcp import mac, tools_routers
from mikrotik_winbox_mcp.vendor import winbox_file_client, winbox_terminal_client


class MacTests(unittest.TestCase):
    def setUp(self):
        self.s = object.__new__(mac.MacSocket)
        self.s.local = b'local1'
        self.s.remote = b'remote'
        self.s.key = 15
        self.s.rx = self.s.tx = 0
        self.s._writer = Mock()
        self.s._emit = Mock()
        self.s._ack = threading.Event()
        self.s._done = threading.Event()
        self.s.timeout = 1

    def packet(self, kind, offset, key=15):
        return mac.HEADER.pack(1, kind, self.s.remote, self.s.local, mac.WINBOX, key, offset)

    def test_duplicate_and_foreign_packets(self):
        self.s._handle(self.packet(mac.DATA, 0, 99) + b'x')
        self.s._handle(self.packet(mac.DATA, 3) + b'y')
        for _ in range(2):
            self.s._handle(self.packet(mac.DATA, 0) + b'abc')
        self.s._writer.sendall.assert_called_once_with(b'abc')
        self.s._emit.assert_called_with(mac.ACK, 3)
        self.s._handle(self.packet(mac.PING, 42))
        self.s._emit.assert_called_with(mac.PONG, 42)

    def test_retry_and_chunk(self):
        def respond(kind, offset, body):
            if self.s._emit.call_count > 1:
                self.s._handle(self.packet(mac.ACK, offset + len(body)))
        self.s._emit.side_effect = respond
        self.assertEqual(self.s.send(b'a' * 1500), 1500)
        self.assertEqual([c.args[1] for c in self.s._emit.call_args_list], [0, 0, 1400])
        self.assertEqual(self.s.tx, 1500)

    @patch.object(mac, 'adapter', return_value=('en0', 'AA:BB:CC:DD:EE:FF', '192.0.2.255'))
    @patch.object(tools_routers.manager, 'connect')
    def test_routing(self, connect, adapter):
        tools_routers.router_connect(host='02-00-00-00-00-ab', alias='Pool')
        alias, endpoint, *_ = connect.call_args.args
        self.assertEqual((alias, endpoint.host, endpoint.port, endpoint.interface),
                         ('pool', '02:00:00:00:00:AB', 20561, 'en0'))
        with self.assertRaises(tools_routers.ToolError):
            tools_routers.router_connect(host=endpoint.host, port=8291)

    @patch.object(mac, 'MacSocket')
    def test_no_tcp_fallback(self, transport):
        for module in (winbox_terminal_client, winbox_file_client):
            c = module.WinboxTerminalClient('02:00:00:00:00:AB', mac.PORT)
            c.connect(interface='en0')
            self.assertIs(c.socket, transport.return_value)
            c._ec_srp5_authenticate = Mock(side_effect=module.ConnectionError_('No response'))
            with self.assertRaises(module.ConnectionError_):
                c.authenticate('fixture', 'fixture')
            c.close()
