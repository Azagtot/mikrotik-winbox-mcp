"""One public tool per domain. Values are the original typed handler names."""
from collections import Counter
import os

from jsonschema import Draft202012Validator
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.tools.base import Tool


class GroupTool(Tool):
    """Validate action-specific arguments before SDK coercion can drop unknown fields."""
    async def run(self, arguments, context, convert_result=False):
        return await self.fn(arguments, context, convert_result)


def group_tool(group, description, schema, catalog):
    async def dispatch(arguments: dict, context, convert_result: bool = False) -> str:
        name, params = catalog.resolve(group, arguments)
        return await catalog.handlers[name].run(params, context, convert_result=convert_result)

    tool = GroupTool.from_function(dispatch, name=group, description=description)
    tool.parameters = schema
    return tool


def prefixed(prefix, actions):
    return {action: prefix + action for action in actions.split()}


GROUPS = {
    'router': prefixed('router_', 'connect list status select disconnect disconnect_all reconnect save saved_list forget credentials_update safe_mode_enable safe_mode_status safe_mode_commit safe_mode_rollback'),
    'discovery': {'discover': 'discover_devices', 'neighbors': 'ip_neighbors', 'mac_interfaces': 'mac_interfaces'},
    'system': {**prefixed('system_', 'info health clock license packages logging'),
               'identity_set': 'set_identity', 'password_set': 'set_admin_password',
               'reboot': 'reboot_router', 'shutdown': 'shutdown_router', 'reset': 'reset_configuration'},
    'updates': {**prefixed('system_update_', 'status check download install'), 'routerboard_upgrade': 'routerboard_upgrade'},
    'files': prefixed('file_', 'list download upload delete mkdir rename move'),
    'interfaces': {'list': 'list_interfaces', 'stats': 'interface_stats', 'traffic': 'interface_monitor_traffic',
                   'lists': 'interface_lists', 'ethernet': 'ethernet_ports', 'ethernet_monitor': 'ethernet_monitor',
                   'bridge': 'bridge_info', 'vlan': 'vlan_info'},
    'ip': {**prefixed('ip_', 'addresses services pools cloud'), 'arp': 'arp_entries',
           'upnp': 'upnp_info', 'upnp_set': 'set_upnp'},
    'routing': {'routes': 'routes', **prefixed('routing_', 'rules tables')},
    'dhcp': {'leases': 'dhcp_leases', 'networks': 'dhcp_server_networks', 'clients': 'dhcp_clients'},
    'dns': {'info': 'dns_info', 'set_servers': 'set_dns_servers'},
    'firewall': prefixed('firewall_', 'rules address_list connections'),
    'port_forwarding': prefixed('port_forward_', 'list add set remove enable disable reset_counters'),
    'wireless': {'overview': 'wireless_overview', 'clients': 'wifi_clients', 'interface_set': 'wireless_set_interface',
                 'security_set': 'wireless_security_set', **prefixed('', 'wifi_overview capsman_overview wifi_security_add '
                 'wifi_security_set wifi_configuration_add wifi_configuration_set wifi_channel_set '
                 'capsman_set_configuration capsman_security_set capsman_channel_set')},
    'lte': prefixed('lte_', 'overview monitor set at_chat esim_list esim_add esim_provision'),
    'vpn': {'wireguard': 'wireguard_info', 'ppp': 'ppp_info'},
    'clients': {'list': 'active_clients', 'queues': 'queues_info', **prefixed('client_', 'details stats reset_counters')},
    'kid_control': {**prefixed('kid_control_', 'overview add set remove pause resume'),
                    'enabled_set': 'kid_control_set_enabled', 'device_add': 'kid_control_add_device',
                    'device_set': 'kid_control_set_device', 'device_remove': 'kid_control_remove_device',
                    'device_assign': 'kid_control_assign_device'},
    'diagnostics': {**prefixed('', 'logs ping internet_detect vulnerability_scan vulnerability_fix'),
                    'netwatch': 'netwatch_list', 'detect_status': 'detect_internet_status', 'detect_set': 'set_detect_internet'},
    'quick_setup': {'summary': 'quick_setup_summary', 'wan_dhcp': 'set_wan_dhcp',
                    'wan_static': 'set_wan_static', 'pppoe_add': 'add_pppoe_client'},
    'advanced': {**prefixed('menu_', 'print get add set remove enable disable comment export'), 'run_command': 'run_command'},
}

HINTS = {
    'router': 'WinBox sessions. Connect by host (IP/DNS or MAC), or saved alias alone. Never pass login passwords. remember requires confirm.',
    'discovery': 'Discover local MNDP devices, router neighbors or local MAC adapters.',
    'wireless': 'Legacy wireless, WiFi and CAPsMAN. Unprefixed setters target legacy wireless.',
    'port_forwarding': 'Destination NAT rules. Use list with stats for counters.',
    'diagnostics': 'Logs, connectivity, Detect Internet and compromise indicators. Review before remediation.',
    'advanced': 'RouterOS menus. Use slash paths and RouterOS where expressions. Prefer dedicated tools.',
    'kid_control': 'Kid Control schedules and assigned devices.',
    'clients': 'Connected devices, traffic counters and queues.',
    'quick_setup': 'WAN, LAN and Internet configuration.',
    'files': 'Router files and directories.',
    'updates': 'RouterOS package and RouterBOARD firmware updates.',
}

# Session controls do not change RouterOS. Persistent profile changes are excluded.
SESSION_ACTIONS = {'router_connect', 'router_list', 'router_saved_list', 'router_status', 'router_select',
                   'router_disconnect', 'router_disconnect_all', 'router_reconnect', 'mac_interfaces', 'router_safe_mode_status'}


def read_only_setting():
    value = os.getenv('MIKROTIK_READ_ONLY', 'false').strip().lower()
    if value not in {'true', 'false', '1', '0'}:
        raise ValueError('MIKROTIK_READ_ONLY must be true or false')
    return value in {'true', '1'}


class Catalog:
    def __init__(self, tools, reads, read_only):
        names = Counter(name for actions in GROUPS.values() for name in actions.values())
        if names != Counter(tool.name for tool in tools) or any(n != 1 for n in names.values()):
            raise RuntimeError('Each registered operation must appear exactly once in GROUPS')
        self.handlers = {tool.name: tool for tool in tools}
        self.operations = {}
        self.tools = {}
        for group, actions in GROUPS.items():
            fields = {}
            descriptions = []
            visible = []
            for action, name in actions.items():
                if read_only and name not in reads and name not in SESSION_ACTIONS:
                    continue
                schema = self.handlers[name].parameters
                props = dict(schema['properties'])
                if read_only and name == 'router_connect':
                    props.pop('remember')
                    props.pop('confirm')
                if read_only and name == 'menu_export':
                    props.pop('show_sensitive')
                required = schema.get('required', [])
                validator = Draft202012Validator({**schema, 'properties': props, 'additionalProperties': False})
                self.operations[group, action] = (name, validator)
                visible.append(action)
                for key, spec in props.items():
                    # Defaults belong to the selected action, never to all actions in a group.
                    field = {k: v for k, v in spec.items() if k != 'default'}
                    variants = fields.setdefault(key, [])
                    if field not in variants:
                        variants.append(field)
                args = [key if key in required else key + '?' for key in props if key != 'router']
                if 'router' in required:
                    args.insert(0, 'router')
                descriptions.append(f'{action}({",".join(args)})' if args else action)
            if not visible:
                continue
            properties = {'action': {'type': 'string', 'enum': visible}}
            for key, variants in fields.items():
                if len(variants) == 1:
                    properties[key] = variants[0]
                else:
                    properties[key] = {'anyOf': variants}
            public = {'type': 'object', 'properties': properties, 'required': ['action'], 'additionalProperties': False}
            hint = HINTS.get(group, f'RouterOS {group}.')
            if read_only and group == 'router':
                hint = 'Connect by IP/DNS, MAC or saved alias. No credential storage.'
            if 'safe_mode' in fields:
                hint += ' safe_mode=true keeps changes pending until explicit commit or rollback.'
            if 'confirm' in fields:
                hint += ' Changes require confirm=true unless dry_run=true.'
            if 'allow_changes' in fields:
                hint += ' Raw CLI changes require allow_changes=true instead.'
            description = hint + ' Actions (? optional): ' + '; '.join(descriptions)
            self.tools[group] = group_tool(group, description, public, self)

    def resolve(self, group, arguments):
        action = arguments.get('action')
        entry = self.operations.get((group, action)) if isinstance(action, str) else None
        if entry is None:
            raise ToolError('Unknown or disabled tool/action. Check the advertised action list.')
        name, validator = entry
        params = {k: v for k, v in arguments.items() if k != 'action'}
        error = next(validator.iter_errors(params), None)
        if error:
            schema = validator.schema
            missing = set(schema.get('required', [])) - params.keys()
            extra = params.keys() - schema['properties'].keys()
            fields = sorted(missing or extra or {str(part) for part in error.path})
            raise ToolError(f'{group}.{action}: {error.validator} validation failed for {", ".join(fields)}')
        return name, params
