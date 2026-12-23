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


if __name__ == "__main__":
    unittest.main()
