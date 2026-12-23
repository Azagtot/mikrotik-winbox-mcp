from __future__ import annotations

import re

from mcp.server.mcpserver.exceptions import ToolError

from .core import multi_optional, require_confirm, ros_value, run, server

_DEVICES = '/ip/kid-control/device'


def _mac(value: str) -> str:
    mac = value.strip().upper().replace('-', ':')
    if not re.fullmatch(r'(?:[0-9A-F]{2}:){5}[0-9A-F]{2}', mac):
        raise ToolError('Expected a MAC address such as AA:BB:CC:DD:EE:FF')
    return mac


def _label(value: str) -> str:
    value = value.strip()
    if not value or not value.isprintable() or '$' in value:
        raise ToolError('Expected a nonempty printable label without dollar signs')
    return ros_value(value)


@server.tool()
def client_details(mac_address: str) -> str:
    """Look up DHCP client/class IDs, ARP, bridge port, WiFi and Kid Control by MAC."""
    mac = _mac(mac_address)
    menus = [
        ('DHCP', '/ip/dhcp-server/lease'), ('ARP', '/ip/arp'),
        ('Bridge', '/interface/bridge/host'), ('Kid Control', _DEVICES),
        ('WiFi', '/interface/wifi/registration-table'),
        ('Wireless', '/interface/wireless/registration-table'),
        ('CAPsMAN', '/caps-man/registration-table'),
    ]
    return multi_optional([
        (title, f'{path}/print detail without-paging where mac-address={mac}')
        for title, path in menus
    ])


@server.tool()
def client_stats(mac_address: str | None = None) -> str:
    """Read Kid Control traffic counters for one MAC or all tracked devices."""
    where = '' if mac_address is None else f' where mac-address={_mac(mac_address)}'
    return run(f'{_DEVICES}/print stats without-paging{where}') or '(no tracked devices)'


@server.tool()
def kid_control_add_device(mac_address: str, name: str, user: str, confirm: bool = False) -> str:
    """Register a device under an existing Kid Control user; requires confirm=true."""
    require_confirm(confirm, 'assign a new device to a Kid Control schedule')
    return run(f'{_DEVICES}/add mac-address={_mac(mac_address)} name={_label(name)} user={_label(user)}') or 'Device added.'


def _device_action(mac_address: str, action: str) -> str:
    mac = _mac(mac_address)
    return run(f'{{ :local ids [{_DEVICES}/find where mac-address={mac}]; '
               f':if ([:len $ids] != 1) do={{ :error "Expected one device" }}; '
               f'{_DEVICES}/{action} $ids }}') or 'Device action completed.'


@server.tool()
def kid_control_remove_device(mac_address: str, confirm: bool = False) -> str:
    """Remove a Kid Control device by MAC, not its DHCP lease. Requires confirm=true."""
    require_confirm(confirm, 'remove a Kid Control device')
    return _device_action(mac_address, 'remove')


@server.tool()
def client_reset_counters(mac_address: str, confirm: bool = False) -> str:
    """Clear one device's Kid Control traffic counters. Requires confirm=true."""
    require_confirm(confirm, 'reset device traffic counters')
    return _device_action(mac_address, 'reset-counters')


@server.tool()
def kid_control_set_enabled(name: str, enabled: bool, confirm: bool = False) -> str:
    """Enable or disable a named Kid Control schedule, distinct from pause/resume."""
    require_confirm(confirm, 'change Kid Control schedule enforcement')
    return run(f'/ip/kid-control/set [find where name={_label(name)}] disabled={ros_value(not enabled)}') or 'Schedule updated.'
