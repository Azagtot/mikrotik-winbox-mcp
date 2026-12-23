import unittest
from unittest.mock import patch

from mcp.server.mcpserver.exceptions import ToolError

from mikrotik_winbox_mcp import auth, tools_network, tools_vulnerability
from mikrotik_winbox_mcp.redact import redact_secrets


class HardeningTests(unittest.TestCase):
    def test_redact_secrets_kv_and_colon(self):
        sample = (
            '0 name="user1" password=supersecret comment="ok"\n'
            '1 name="wifi" wpa2-pre-shared-key="my pass 123" ssid="Home"\n'
            '  private-key: ABCDEF123456==\n'
            '  preshared-key: ""\n'
            '  address: 192.168.10.1\n'
            'community=public_ro\n'
        )
        out = redact_secrets(sample)
        self.assertNotIn("supersecret", out)
        self.assertNotIn("my pass 123", out)
        self.assertNotIn("ABCDEF123456==", out)
        self.assertNotIn("public_ro", out)
        self.assertIn("password=[REDACTED]", out)
        self.assertIn('wpa2-pre-shared-key="[REDACTED]"', out)
        self.assertIn("private-key: [REDACTED]", out)
        self.assertIn('preshared-key: ""', out)
        self.assertIn("comment=\"ok\"", out)
        self.assertIn("address: 192.168.10.1", out)
        self.assertIn("community=[REDACTED]", out)

    def test_mikrotrick_version_detection(self):
        self.assertTrue(tools_vulnerability._is_mikrotrick_vulnerable((6, 49, 19)))
        self.assertFalse(tools_vulnerability._is_mikrotrick_vulnerable((6, 49, 21)))
        self.assertTrue(tools_vulnerability._is_mikrotrick_vulnerable((7, 23, 3)))
        self.assertFalse(tools_vulnerability._is_mikrotrick_vulnerable((7, 23, 4)))
        self.assertTrue(tools_vulnerability._is_mikrotrick_vulnerable((7, 24, 1)))
        self.assertFalse(tools_vulnerability._is_mikrotrick_vulnerable((7, 24, 2)))
        self.assertEqual(
            tools_vulnerability._parse_version("  version: 6.49.19 (long-term)\n"),
            (6, 49, 19),
        )

    def test_disabled_block_flags(self):
        self.assertTrue(tools_vulnerability._is_disabled_block('0 X name="old"'))
        self.assertTrue(tools_vulnerability._is_disabled_block('1 XI name="bad"'))
        self.assertFalse(tools_vulnerability._is_disabled_block('2 D name="dynamic"'))
        self.assertFalse(tools_vulnerability._is_disabled_block('3 name="active"'))

    def test_vulnerability_fix_scopes_input_chain(self):
        seen = []
        with patch.object(tools_vulnerability, "run", side_effect=lambda cmd, timeout=15.0: seen.append(cmd) or ""):
            tools_vulnerability.vulnerability_fix(confirm=True)
        fw_cmds = [c for c in seen if "/ip/firewall/filter/disable" in c]
        self.assertEqual(len(fw_cmds), 1)
        self.assertIn('chain="input"', fw_cmds[0])
        self.assertIn('dst-port="5678"', fw_cmds[0])

    def test_vulnerability_scan_reports_mikrotrick_and_services(self):
        responses = {
            "/system/resource/print without-paging": "  version: 6.49.19 (long-term)\n",
            "/ip/service/print without-paging": " 0   telnet  23\n 1 X ftp     21\n 2   winbox  8291\n",
            "/ip/proxy/print without-paging": "  enabled: yes\n",
            "/ip/dns/print without-paging": "  allow-remote-requests: yes\n",
        }
        with patch.object(tools_vulnerability, "run", side_effect=lambda cmd, timeout=20.0: responses.get(cmd, "")):
            out = tools_vulnerability.vulnerability_scan()
        self.assertIn("[CRITICAL][mikrotrick]", out)
        self.assertIn("telnet", out)
        self.assertNotIn("ftp", out)
        self.assertIn("winbox", out)
        self.assertIn("[proxy]", out)
        self.assertIn("[dns]", out)

    def test_set_dns_servers_validates_ip(self):
        with self.assertRaises(ToolError):
            tools_network.set_dns_servers(["not-an-ip"], confirm=True)
        seen = []
        with patch.object(tools_network, "run", side_effect=lambda cmd: seen.append(cmd) or ""):
            tools_network.set_dns_servers(["1.1.1.1", "2606:4700:4700::1111"], confirm=True)
        self.assertEqual(seen, ["/ip/dns/set servers=1.1.1.1,2606:4700:4700::1111"])

    def test_1password_ref_validation(self):
        with self.assertRaises(ToolError):
            auth.read_1password_ref("https://example.com/secret")
        with self.assertRaises(ToolError):
            auth.read_1password_ref("op://vault/item\nfield")

    def test_immutable_core_guard(self):
        from mikrotik_winbox_mcp.core import check_immutable_core

        with patch.dict("os.environ", {"MIKROTIK_IMMUTABLE_CORE": "true"}):
            with self.assertRaises(ToolError):
                check_immutable_core("menu_set", {"path": "/ip/firewall/mangle"})
            with self.assertRaises(ToolError):
                check_immutable_core("menu_add", {"path": "/ip/firewall/filter"})
            with self.assertRaises(ToolError):
                check_immutable_core("port_forward_add", {})
            with self.assertRaises(ToolError):
                check_immutable_core("run_command", {"allow_changes": True})
            with self.assertRaises(ToolError):
                check_immutable_core("vulnerability_fix", {})
            # address-list mutations stay allowed
            check_immutable_core("menu_add", {"path": "/ip/firewall/address-list"})

    def test_file_download_redacts_secrets(self):
        from mikrotik_winbox_mcp import tools_files

        fake_client = unittest.mock.MagicMock()
        fake_client.__enter__.return_value = fake_client
        fake_client.download.return_value = b'add name=alice password=topsecret comment="ok"\n'
        with patch.object(tools_files, "_file_client", return_value=fake_client):
            out = tools_files.file_download("export.rsc")
        self.assertNotIn("topsecret", out)
        self.assertIn("password=[REDACTED]", out)

    def test_file_upload_overwrite_uses_temp_file(self):
        from mikrotik_winbox_mcp import tools_files

        events = []
        fake_client = unittest.mock.MagicMock()
        fake_client.__enter__.return_value = fake_client
        fake_client.upload.side_effect = lambda p, d: events.append(("upload", p)) or len(d)
        fake_client.delete.side_effect = lambda p: events.append(("delete", p))
        fake_client.rename.side_effect = lambda old, new: events.append(("rename", old, new))
        with patch.object(tools_files, "_file_client", return_value=fake_client):
            tools_files.file_upload("cfg.rsc", "hello", overwrite=True, confirm=True)
        self.assertEqual(
            events,
            [("upload", "cfg.rsc.mcp_tmp"), ("delete", "cfg.rsc"), ("rename", "cfg.rsc.mcp_tmp", "cfg.rsc")],
        )

    def test_quick_setup_validates_dns_and_flags(self):
        from mikrotik_winbox_mcp import tools_quick_setup

        with self.assertRaises(ToolError):
            tools_quick_setup.set_dns_servers(["bad-dns"])
        seen = []
        with patch.object(
            tools_quick_setup,
            "run",
            side_effect=lambda cmd: seen.append(cmd) or ("Flags: D - dynamic\n" if "print" in cmd else ""),
        ):
            tools_quick_setup.set_wan_dhcp("ether1", confirm=True)
        self.assertTrue(any(c.startswith("/ip/dhcp-client/add ") for c in seen))

    def test_lte_at_chat_and_esim_add_hardening(self):
        from mikrotik_winbox_mcp import tools_lte

        with self.assertRaises(ToolError):
            tools_lte.lte_at_chat("lte1", "AT\r\n+RESET", confirm=True)
        seen = []
        with patch.object(tools_lte, "run", side_effect=lambda cmd, timeout=60.0: seen.append(cmd) or cmd):
            out = tools_lte.lte_esim_add("e1", activation_code="LPA:1$example.org$secretcode", confirm=True)
        self.assertIn(r"LPA:1\$example.org\$secretcode", seen[0])
        self.assertNotIn("secretcode", out)

    def test_immutable_core_startup_validation(self):
        from mikrotik_winbox_mcp.server import main, server

        with patch.dict("os.environ", {"MIKROTIK_IMMUTABLE_CORE": "maybe"}, clear=True):
            with patch.object(server, "run") as serve:
                with self.assertRaisesRegex(SystemExit, "MIKROTIK_IMMUTABLE_CORE"):
                    main()
                serve.assert_not_called()

    def test_port_forward_scopes_dstnat_chain(self):
        from mikrotik_winbox_mcp import tools_port_forwarding

        seen = []
        with patch.object(tools_port_forwarding, "run", side_effect=lambda cmd: seen.append(cmd) or ""):
            tools_port_forwarding.port_forward_remove('comment="ssh"', confirm=True)
        self.assertEqual(len(seen), 1)
        self.assertIn('chain="dstnat" and (comment="ssh")', seen[0])

    def test_vendor_refuses_legacy_md5_fallback_by_default(self):
        from mikrotik_winbox_mcp.vendor.winbox_terminal_client import (
            ConnectionError_ as TermConnErr,
            WinboxTerminalClient,
        )
        from mikrotik_winbox_mcp.vendor.winbox_file_client import (
            ConnectionError_ as FileConnErr,
            WinboxTerminalClient as FileTerminalClient,
        )

        with patch.dict("os.environ", {}, clear=False):
            tc = WinboxTerminalClient("192.0.2.1", 8291)
            with patch.object(tc, "_ec_srp5_authenticate", side_effect=TermConnErr("No response")):
                with self.assertRaisesRegex(TermConnErr, "legacy MD5 fallback"):
                    tc.authenticate("admin", "pw")

            fc = FileTerminalClient("192.0.2.1", 8291)
            with patch.object(fc, "_ec_srp5_authenticate", side_effect=FileConnErr("No response")):
                with self.assertRaisesRegex(FileConnErr, "legacy MD5 fallback"):
                    fc.authenticate("admin", "pw")

    def test_ros6_command_normalization(self):
        from mikrotik_winbox_mcp.session import _ros6_normalize_command

        self.assertEqual(
            _ros6_normalize_command("/system/identity/print without-paging"),
            "/system identity print without-paging",
        )
        self.assertEqual(
            _ros6_normalize_command('/ip/firewall/filter/print where comment="a/b"'),
            '/ip firewall filter print where comment="a/b"',
        )
        self.assertEqual(
            _ros6_normalize_command("/ping 1.1.1.1 count=2"),
            "/ping 1.1.1.1 count=2",
        )

    def test_redact_url_query_secrets(self):
        sample = 'url="https://example.org/heartbeat?node=home&key=supersecret123&mode=1"'
        out = redact_secrets(sample)
        self.assertNotIn("supersecret123", out)
        self.assertIn("key=[REDACTED]", out)
        self.assertIn("node=home", out)

    def test_ros6_bracket_script_normalization(self):
        from mikrotik_winbox_mcp.session import _ros6_normalize_command

        cmd = '{ :local ids [/ip/kid-control/device/find where mac-address=AA:BB:CC:DD:EE:FF]; /ip/kid-control/device/remove $ids }'
        norm = _ros6_normalize_command(cmd)
        self.assertIn("[/ip kid-control device find where", norm)

    def test_ros6_vs_ros7_menu_export_sensitivity(self):
        from mikrotik_winbox_mcp import tools_menu

        seen = []
        sess6 = unittest.mock.MagicMock(ros_major=6)
        with patch.object(tools_menu.core, "get_session", return_value=sess6):
            with patch.object(tools_menu, "run", side_effect=lambda cmd, timeout=45.0: seen.append(cmd) or ""):
                tools_menu.menu_export("/ip/dns")
                tools_menu.menu_export("/ip/dns", show_sensitive=True)
        self.assertEqual(seen[0], "/ip/dns/export hide-sensitive")
        self.assertEqual(seen[1], "/ip/dns/export")

        seen.clear()
        sess7 = unittest.mock.MagicMock(ros_major=7)
        with patch.object(tools_menu.core, "get_session", return_value=sess7):
            with patch.object(tools_menu, "run", side_effect=lambda cmd, timeout=45.0: seen.append(cmd) or ""):
                tools_menu.menu_export("/ip/dns")
                tools_menu.menu_export("/ip/dns", show_sensitive=True)
        self.assertEqual(seen[0], "/ip/dns/export")
        self.assertEqual(seen[1], "/ip/dns/export show-sensitive")

    def test_ros6_vs_ros7_routing_tools(self):
        sess6 = unittest.mock.MagicMock(ros_major=6)
        seen = []
        with patch.object(tools_network.core, "get_session", return_value=sess6):
            with patch.object(tools_network, "run", side_effect=lambda cmd: seen.append(cmd) or ""):
                tools_network.routing_rules()
                tables6 = tools_network.routing_tables()
        self.assertEqual(seen, ["/ip route rule print detail without-paging"])
        self.assertIn("not supported on RouterOS 6", tables6)

        sess7 = unittest.mock.MagicMock(ros_major=7)
        seen.clear()
        with patch.object(tools_network.core, "get_session", return_value=sess7):
            with patch.object(tools_network, "run", side_effect=lambda cmd: seen.append(cmd) or ""):
                tools_network.routing_rules()
                tools_network.routing_tables()
        self.assertEqual(seen, ["/routing/rule/print detail without-paging", "/routing/table/print detail without-paging"])

    def test_1password_op_map_resolution(self):
        env = {
            "MIKROTIK_OP_MAP": '{"192.168.10.1": "op://Personal/Home/password", "10.0.0.1:8292": "op://Work/Edge/password"}',
            "MIKROTIK_OP_REF": "op://Default/Item/password",
        }
        with patch.dict("os.environ", env, clear=False):
            self.assertEqual(
                auth.lookup_1password_ref(auth.Endpoint("192.168.10.1", 8291, "andrey")),
                "op://Personal/Home/password",
            )
            self.assertEqual(
                auth.lookup_1password_ref(auth.Endpoint("10.0.0.1", 8292, "admin")),
                "op://Work/Edge/password",
            )
            self.assertEqual(
                auth.lookup_1password_ref(auth.Endpoint("192.168.20.1", 8291, "admin")),
                "op://Default/Item/password",
            )


if __name__ == "__main__":
    unittest.main()
