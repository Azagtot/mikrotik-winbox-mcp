from __future__ import annotations

from typing import Any

from mcp.server.mcpserver.exceptions import ToolError

from .core import attrs_to_args, find_where, multi, multi_optional, name_where, ros_value, run, server


def _merge(attributes: dict[str, Any] | None, **fields: Any) -> dict[str, Any]:
    merged: dict[str, Any] = dict(attributes or {})
    for key, value in fields.items():
        if value is not None:
            merged[key] = value
    if not merged:
        raise ToolError("Provide at least one field to update")
    return merged


def _set_by_name(path: str, name: str, attributes: dict[str, Any]) -> str:
    if not name.strip():
        raise ToolError("name must not be empty")
    args = attrs_to_args(attributes)
    command = f"{path}/set {find_where(name_where(name))} {args}"
    return run(command) or f"Updated {path} '{name}'."


def _add(path: str, attributes: dict[str, Any]) -> str:
    command = f"{path}/add {attrs_to_args(attributes)}"
    return run(command) or f"Added item to {path}."


@server.tool()
def wireless_overview() -> str:
    """Show legacy wireless interfaces, security profiles, registered clients, and access list."""
    return multi_optional(
        [
            ("Wireless interfaces", "/interface/wireless/print detail without-paging"),
            ("Security profiles", "/interface/wireless/security-profiles/print detail without-paging"),
            ("Registered clients", "/interface/wireless/registration-table/print without-paging"),
            ("Access list", "/interface/wireless/access-list/print without-paging"),
        ]
    )


@server.tool()
def wifi_overview() -> str:
    """Show Wave2 WiFi interfaces, security/configuration/channel profiles, and clients."""
    return multi_optional(
        [
            ("WiFi interfaces", "/interface/wifi/print detail without-paging"),
            ("Security profiles", "/interface/wifi/security/print detail without-paging"),
            ("Configuration profiles", "/interface/wifi/configuration/print detail without-paging"),
            ("Channel profiles", "/interface/wifi/channel/print detail without-paging"),
            ("Registered clients", "/interface/wifi/registration-table/print without-paging"),
        ]
    )


@server.tool()
def capsman_overview() -> str:
    """Show CAPsMAN interfaces, configuration/security/channel profiles, and registrations."""
    return multi_optional(
        [
            ("CAP interfaces", "/caps-man/interface/print detail without-paging"),
            ("Configuration profiles", "/caps-man/configuration/print detail without-paging"),
            ("Security profiles", "/caps-man/security/print detail without-paging"),
            ("Channel profiles", "/caps-man/channel/print detail without-paging"),
            ("Registered clients", "/caps-man/registration-table/print without-paging"),
        ]
    )


@server.tool()
def wifi_clients() -> str:
    """Show connected wireless clients across wireless, WiFi, and CAPsMAN tables."""
    return multi_optional(
        [
            ("Wireless", "/interface/wireless/registration-table/print without-paging"),
            ("WiFi", "/interface/wifi/registration-table/print without-paging"),
            ("CAPsMAN", "/caps-man/registration-table/print without-paging"),
        ]
    )


@server.tool()
def wireless_set_interface(
    interface: str,
    ssid: str | None = None,
    security_profile: str | None = None,
    mode: str | None = None,
    frequency: str | None = None,
    disabled: bool | None = None,
) -> str:
    """Update a legacy wireless interface (SSID, security profile, mode, frequency, disabled)."""
    attrs = _merge(
        None,
        ssid=ssid,
        **{"security-profile": security_profile},
        mode=mode,
        frequency=frequency,
        disabled=disabled,
    )
    return _set_by_name("/interface/wireless", interface, attrs)


@server.tool()
def wireless_security_set(
    profile: str,
    passphrase: str | None = None,
    authentication_types: str | None = None,
    attributes: dict[str, Any] | None = None,
) -> str:
    """Update a legacy wireless security profile (passphrase, authentication types, or attributes)."""
    fields: dict[str, Any] = {}
    if passphrase is not None:
        fields["wpa2-pre-shared-key"] = passphrase
        fields["wpa-pre-shared-key"] = passphrase
    if authentication_types is not None:
        fields["authentication-types"] = authentication_types
    attrs = _merge(attributes, **fields)
    return _set_by_name("/interface/wireless/security-profiles", profile, attrs)


@server.tool()
def wifi_security_add(
    name: str,
    passphrase: str,
    authentication_types: str = "wpa2-psk,wpa3-psk",
    attributes: dict[str, Any] | None = None,
) -> str:
    """Create a Wave2 WiFi security profile."""
    if not name.strip():
        raise ToolError("name must not be empty")
    attrs = _merge(
        attributes,
        name=name,
        passphrase=passphrase,
        **{"authentication-types": authentication_types},
    )
    return _add("/interface/wifi/security", attrs)


@server.tool()
def wifi_security_set(
    profile: str,
    passphrase: str | None = None,
    authentication_types: str | None = None,
    attributes: dict[str, Any] | None = None,
) -> str:
    """Update a Wave2 WiFi security profile."""
    attrs = _merge(
        attributes,
        passphrase=passphrase,
        **{"authentication-types": authentication_types},
    )
    return _set_by_name("/interface/wifi/security", profile, attrs)


@server.tool()
def wifi_configuration_add(
    name: str,
    ssid: str,
    security: str | None = None,
    country: str | None = None,
    attributes: dict[str, Any] | None = None,
) -> str:
    """Create a Wave2 WiFi configuration profile (SSID, security profile, country)."""
    if not name.strip():
        raise ToolError("name must not be empty")
    attrs = _merge(attributes, name=name, ssid=ssid, security=security, country=country)
    return _add("/interface/wifi/configuration", attrs)


@server.tool()
def wifi_configuration_set(
    profile: str,
    ssid: str | None = None,
    security: str | None = None,
    country: str | None = None,
    disabled: bool | None = None,
    attributes: dict[str, Any] | None = None,
) -> str:
    """Update a Wave2 WiFi configuration profile."""
    attrs = _merge(attributes, ssid=ssid, security=security, country=country, disabled=disabled)
    return _set_by_name("/interface/wifi/configuration", profile, attrs)


@server.tool()
def wifi_channel_set(profile: str, attributes: dict[str, Any]) -> str:
    """Update a Wave2 WiFi channel profile. attributes is a dict of Channel settings."""
    attrs = _merge(attributes)
    return _set_by_name("/interface/wifi/channel", profile, attrs)


@server.tool()
def capsman_set_configuration(
    profile: str,
    ssid: str | None = None,
    attributes: dict[str, Any] | None = None,
) -> str:
    """Update a CAPsMAN configuration profile (SSID or arbitrary attributes)."""
    attrs = _merge(attributes, ssid=ssid)
    return _set_by_name("/caps-man/configuration", profile, attrs)


@server.tool()
def capsman_security_set(
    profile: str,
    passphrase: str | None = None,
    authentication_types: str | None = None,
    attributes: dict[str, Any] | None = None,
) -> str:
    """Update a CAPsMAN security profile (passphrase, authentication types, or attributes)."""
    attrs = _merge(
        attributes,
        passphrase=passphrase,
        **{"authentication-types": authentication_types},
    )
    return _set_by_name("/caps-man/security", profile, attrs)


@server.tool()
def capsman_channel_set(profile: str, attributes: dict[str, Any]) -> str:
    """Update a CAPsMAN channel profile. attributes is a dict of channel settings."""
    attrs = _merge(attributes)
    return _set_by_name("/caps-man/channel", profile, attrs)
