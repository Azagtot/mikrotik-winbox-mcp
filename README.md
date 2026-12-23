# MikroTik WinBox MCP (Unofficial)

This independent project is not affiliated with or endorsed by MikroTik.

Manage MikroTik RouterOS devices from an MCP client such as Cursor. Ask your agent to trace a device to a switch port, review firewall rules, or compare two routers before copying settings. **If you already use WinBox, you don't need to enable SSH, the RouterOS API, or REST.**

## Why this server?

- **Native WinBox over IP or MAC.** Connect by IP or hostname over TCP (default `8291`, configurable), or directly by MAC over UDP `20561`. MAC mode works without a management IP on the target. It requires the same Layer 2 network, an eligible local adapter, and MAC WinBox enabled on the device. It doesn't silently fall back to TCP.
- **Multiple devices, one conversation.** Keep independent sessions open under aliases like `edge`, `switch`, and `ap`. Select a default for reads. With multiple sessions, writes require an explicit target, even if a default is selected.
- **Keep login passwords out of chat.** Enter them in a local masked dialog, not an agent prompt. The connection tools don't take or return passwords. Use session-only access or opt into macOS Keychain, Windows Credential Manager, or Linux Secret Service. Saved aliases contain connection metadata, not passwords.
- **Native RouterOS Safe Mode.** Stage supported configuration changes on a persistent WinBox terminal, then explicitly commit or request rollback. Changes take effect immediately.

## 20 tools, 135 actions

Version 0.5 adds four Safe Mode actions to the grouped catalog introduced in 0.4. Natural-language prompts work as before. For direct calls, use the group name as the tool and pass `action` alongside the original arguments. For example, `firewall_rules` becomes `firewall` with `{"action":"rules","router":"edge","table":"filter"}`. The old names are not callable.

- **Connections:** `router`, `discovery`
- **Administration:** `system`, `updates`, `files`, `quick_setup`
- **Networking:** `interfaces`, `ip`, `routing`, `dhcp`, `dns`, `firewall`, `port_forwarding`
- **Connectivity:** `wireless`, `lte`, `vpn`
- **Monitoring and controls:** `clients`, `kid_control`, `diagnostics`
- **RouterOS menus and CLI:** `advanced`

Each tool lists its actions and arguments (`?` means optional). The server validates arguments against the selected action and rejects unrelated fields. For example, call `router` with `{"action":"connect","host":"192.0.2.1","alias":"edge"}`, then `system` with `{"action":"info","router":"edge"}`.

## Quick start

Install [uv](https://docs.astral.sh/uv/) and run this from the cloned project directory (Python 3.11+):

```sh
uv sync
```

Add the following to your client's MCP configuration, replacing the example directory with the absolute path to your checkout. Restart the server in your client.

```json
{
  "mcpServers": {
    "mikrotik": {
      "command": "uv",
      "args": ["--directory", "/absolute/path/to/mikrotik-winbox-mcp", "run", "mikrotik-winbox-mcp"]
    }
  }
}
```

No preset host, port, or password is required. Run the server on the computer where you want the password dialog to appear. Linux desktop prompts need Zenity or Tkinter. For headless use, choose `auth=keyring` with an accessible, pre-populated OS store. `auto` checks the store first; `session` always prompts and never saves.

## Example conversations

Illustrative responses use fictional device names, documentation IP addresses, and locally administered MACs. Replace them with your own. Each example shows what to ask, not a command to paste into RouterOS.

### Connect and discover

> Connect to 192.0.2.1 on port 8292 as operator. Call it edge. Use session-only authentication.

Connected to `edge` over TCP 8292. RouterOS reports `Lab Gateway`. I didn't save the password.

> List the neighbors seen by edge. Show each device's name, IP address, MAC address, and local port.

`edge` sees two neighbors:

- `Lab Switch` — `192.0.2.10` · `02:00:00:00:00:10` · `ether2`
- `Lab AP` — `192.0.2.21` · `02:00:00:00:00:21` · `ether4`

> Connect to Lab AP by MAC, not IP, and call it ap.

Connected to `02:00:00:00:00:21` as `ap` using MAC WinBox over UDP 20561. RouterOS confirmed the identity `Lab AP`.

### Scan nearby Wi-Fi networks

> On ap, identify the 2.4 GHz radio and check whether scanning could disconnect clients or interrupt our management session. Wait for approval.

`wlan1` serves two clients. A scan can briefly interrupt their connections. The management session uses Ethernet, so it doesn't depend on this radio. I haven't started the scan.

> Go ahead with a five-second scan. Show the strongest nearby networks and their channels. Don't change any settings.

The strongest networks visible from `ap` were `Lab North` (channel 6, −48 dBm), `Lab West` (channel 6, −61 dBm), and `Lab South` (channel 1, −72 dBm). Channel 11 is worth checking next. This short scan shows signal strength, not channel utilization.

Scanning uses `advanced` → `run_command` with `allow_changes=true`, not the connected-client list. It requires a supported radio and is unavailable in read-only mode.

### Troubleshoot and configure one device

> Check ap's logs for unexpected reboots, failed logins, and link drops. Don't change anything.

One improper shutdown at 08:12. The uplink returned four seconds later. No failed logins in the retained log. The log doesn't establish why power was lost.

> On edge, change the DNS servers to 192.0.2.53 and 192.0.2.54. Verify the result.

Updated `edge` and read back both DNS servers in the requested order. No other router was changed.

> Review edge's WAN firewall and port forwards. Distinguish permitted traffic from actual listeners. Read only.

The WAN rule blocks TCP 8291, but WinBox listens on 8292. The final non-LAN drop still blocks it. One dynamic UPnP mapping forwards UDP 9308 to a LAN client. I didn't test reachability from the internet.

### Work across devices

> Connect to 198.51.100.1 as operator and call it branch. Compare its DNS and NTP settings with edge. Preview changes to branch only.

`branch` uses 198.51.100.53 for DNS. I'd replace it with 192.0.2.53 and 192.0.2.54 from `edge`. NTP already matches. No changes made. Can `branch` reach those DNS servers?

> Yes. Apply only the proposed DNS change to branch and verify it.

Read-back confirms both DNS addresses on `branch`. I left NTP and `edge` unchanged.

> Review management access on edge, branch, and ap. Which devices allow MAC WinBox outside the management network?

`edge` and `branch` restrict MAC WinBox to their management interfaces. `ap` allows it on all interfaces. IP firewall rules don't restrict MAC WinBox. Verify a recovery path before tightening access.

> Save the branch profile without its password, then disconnect all sessions.

Saved the `branch` alias, address, port, and username. All sessions are closed. You can reconnect by alias.

## Native Safe Mode

Use [RouterOS Safe Mode](https://help.mikrotik.com/docs/spaces/ROS/pages/328155/Configuration+Management) for changes that might interrupt management access. Keep the same MCP process and router session open. Each router has its own Safe Mode state; this is not a cross-device transaction.

> On switch, enable Safe Mode with a five-minute timeout. Disable unused ether5, verify the interface state, and wait for my approval.

Safe Mode is active on `switch`. `ether5` is disabled. The change is live but not committed. The original five-minute timer is still running.

> Check Safe Mode on switch. If it's still ours, commit the change.

RouterOS confirmed Safe Mode was released. The change is committed.

> On edge, change DNS to 192.0.2.53 in Safe Mode. Don't commit.

The DNS setting is live on `edge`. Safe Mode remains active.

> Roll back edge, then verify the previous DNS setting before allowing more writes.

Rollback requested. After reconnecting for a read, I verified the previous DNS address. Writes remain blocked pending recovery acknowledgment.

### Direct calls

Use the `router` tool with these arguments. **Choose commit or rollback, not both.**

- Enable: `{"action":"safe_mode_enable","router":"switch","timeout":300,"confirm":true}`
- Check this terminal: `{"action":"safe_mode_status","router":"switch"}`
- Keep changes: `{"action":"safe_mode_commit","router":"switch","confirm":true}`
- Undo changes: `{"action":"safe_mode_rollback","router":"switch","confirm":true}`

Alternatively, start or reuse Safe Mode in a compatible write. For example, call `advanced` with `{"action":"set","router":"switch","path":"/interface/ethernet","where":"name=ether5","attributes":{"disabled":true},"safe_mode":true,"confirm":true}`. Subsequent compatible writes stay protected. A dry run does not enter Safe Mode. Set `MIKROTIK_REQUIRE_SAFE_MODE=true` to automatically enter Safe Mode for compatible writes and reject unsupported ones. This does not replace `confirm=true`.

### Limits and recovery

- The optional timeout is **1–86400 seconds**. It starts on enable, does not renew on writes, and requests rollback after any in-flight operation finishes. Without it there is no MCP timer. A stopped process cannot run the timer.
- MCP checks the native `<SAFE>` prompt, declines takeover, and blocks raw CLI commands, file changes, reboots, upgrades and other unsupported writes while protected. Generic menu changes are limited to selected network configuration paths. RouterOS determines what can be undone.
- Avoid concurrent administration: Safe Mode can include changes by other sessions. RouterOS can release Safe Mode if its roughly 100-entry undo history fills. Keep batches small and verify connectivity independently before committing.
- Rollback sends `Ctrl+D` and closes the terminal. On connection loss, RouterOS may take several minutes to detect the disconnect. **Never assume a rollback succeeded.** If status is `unknown` or `rollback_requested`, use read-only checks to verify configuration and history. Only then call `router` with `{"action":"reconnect","router":"switch","acknowledge_recovery":true,"confirm":true}` to lift the session's write block. That acknowledgment is not an automatic verification. State is local to the session and is not retained across server restarts.

## Safety

For monitoring only, add `"env": {"MIKROTIK_READ_ONLY": "true"}` alongside `command` and `args`, then restart the server. This hides and rejects router writes, raw CLI execution, persistent profile changes, credential saving, and sensitive export flags. Session controls, discovery, file reads and diagnostics remain available. It does not redact data or replace RouterOS permissions.

Use a least-privilege RouterOS account for reviews. Write tools require `confirm=true`; raw commands outside the basic read-only subset require `allow_changes=true`. These flags are not a separate human approval screen. Enable tool approvals in your MCP client and review the destination before applying changes.

Local authentication protects the **login password**, not everything an agent can read. Logs, files, scripts, and sensitive exports can contain secrets. Avoid sharing them in chat. For multi-device changes, request a preview and verify each destination; changes are not an atomic transaction.

## License

Released under the [MIT License](LICENSE). The vendored WinBox terminal client is adapted from [winbox-terminal-protocol](https://github.com/subixonfire/winbox-terminal-protocol) under the same license.
