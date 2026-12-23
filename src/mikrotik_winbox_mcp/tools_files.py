from __future__ import annotations

import base64
import binascii
from datetime import datetime, timezone
from typing import Literal

from mcp.server.mcpserver.exceptions import ToolError

from .core import get_session, require_confirm, server
from .redact import redact_secrets
from .vendor.winbox_file_client import WinboxFileClient, WinboxFileError


def _file_client() -> WinboxFileClient:
    session = get_session()
    return WinboxFileClient(
        host=session.host,
        port=session.port,
        username=session.username,
        password=session.password,
        interface=session.interface,
    )


def _fmt_time(value: object) -> str:
    if isinstance(value, (int, float)) and value > 1_000_000_000:
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        except (OverflowError, OSError, ValueError):
            pass
    return str(value) if value is not None else "?"


@server.tool()
def file_list(path: str = "") -> str:
    """List files and directories on the router using the WinBox file protocol."""
    try:
        with _file_client() as client:
            entries = client.list(path=path)
    except WinboxFileError as exc:
        raise ToolError(f"WinBox file error: {exc}") from exc
    except Exception as exc:
        raise ToolError(f"File listing failed: {exc}") from exc
    if not entries:
        return f"No files found in {path or '/'}."
    lines = [f"Files in {path or '/'} ({len(entries)}):"]
    for entry in sorted(entries, key=lambda e: (not e.get("is_dir"), (e.get("name") or "").lower())):
        kind = "d" if entry.get("is_dir") else "-"
        size = entry.get("size")
        size_text = f"{size}" if size is not None else "?"
        lines.append(
            f"{kind} {size_text:>10}  {_fmt_time(entry.get('last_modified'))}  {entry.get('name')}"
        )
    return "\n".join(lines)


@server.tool()
def file_download(
    path: str,
    encoding: Literal["auto", "text", "base64"] = "auto",
    max_bytes: int = 2_000_000,
) -> str:
    """Download a file from the router. Text is returned as text; binary as base64."""
    max_bytes = max(1, min(int(max_bytes), 10_000_000))
    try:
        with _file_client() as client:
            data = client.download(path)
    except WinboxFileError as exc:
        raise ToolError(f"WinBox file error: {exc}") from exc
    except Exception as exc:
        raise ToolError(f"File download failed: {exc}") from exc
    if len(data) > max_bytes:
        raise ToolError(
            f"File is {len(data)} bytes, exceeding max_bytes={max_bytes}. Increase max_bytes to download."
        )
    if encoding == "base64":
        return base64.b64encode(data).decode("ascii")
    if encoding == "text":
        try:
            return redact_secrets(data.decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise ToolError("File is not valid UTF-8; use encoding='base64'.") from exc
    try:
        return redact_secrets(data.decode("utf-8"))
    except UnicodeDecodeError:
        return f"[binary file, {len(data)} bytes, base64]\n" + base64.b64encode(data).decode("ascii")


@server.tool()
def file_upload(
    path: str,
    content: str,
    encoding: Literal["text", "base64"] = "text",
    overwrite: bool = False,
) -> str:
    """Upload a file to the router (path such as 'backups/note.txt')."""
    path = path.strip()
    if not path:
        raise ToolError("path must not be empty")
    if encoding == "base64":
        try:
            data = base64.b64decode(content, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ToolError("content is not valid base64") from exc
    else:
        data = content.encode("utf-8")
    try:
        with _file_client() as client:
            if overwrite:
                tmp_path = f"{path}.mcp_tmp"
                uploaded = client.upload(tmp_path, data)
                try:
                    client.delete(path)
                except Exception:
                    pass
                try:
                    client.rename(tmp_path, path)
                except Exception:
                    try:
                        client.delete(tmp_path)
                    except Exception:
                        pass
                    raise
            else:
                uploaded = client.upload(path, data)
    except WinboxFileError as exc:
        raise ToolError(f"WinBox file error: {exc}") from exc
    except Exception as exc:
        raise ToolError(f"File upload failed: {exc}") from exc
    return f"Uploaded {uploaded} bytes to {path}."


@server.tool()
def file_delete(path: str, confirm: bool = False) -> str:
    """Delete a file or directory on the router. Requires confirm=true."""
    path = path.strip()
    if not path:
        raise ToolError("path must not be empty")
    require_confirm(confirm, f"delete router file/directory '{path}'")
    try:
        with _file_client() as client:
            client.delete(path)
    except WinboxFileError as exc:
        raise ToolError(f"WinBox file error: {exc}") from exc
    except Exception as exc:
        raise ToolError(f"File delete failed: {exc}") from exc
    return f"Deleted {path}."


@server.tool()
def file_mkdir(name: str, parent: str = "") -> str:
    """Create a directory on the router (optionally inside parent)."""
    name = name.strip()
    if not name:
        raise ToolError("name must not be empty")
    try:
        with _file_client() as client:
            client.mkdir(name, parent=parent.strip())
    except WinboxFileError as exc:
        raise ToolError(f"WinBox file error: {exc}") from exc
    except Exception as exc:
        raise ToolError(f"Directory creation failed: {exc}") from exc
    location = f"{parent.strip()}/{name}" if parent.strip() else name
    return f"Created directory {location}."


@server.tool()
def file_rename(old: str, new: str) -> str:
    """Rename a file or directory on the router."""
    old = old.strip()
    new = new.strip()
    if not old or not new:
        raise ToolError("old and new names are required")
    try:
        with _file_client() as client:
            client.rename(old, new)
    except WinboxFileError as exc:
        raise ToolError(f"WinBox file error: {exc}") from exc
    except Exception as exc:
        raise ToolError(f"Rename failed: {exc}") from exc
    return f"Renamed {old} to {new}."


@server.tool()
def file_move(name: str, dest_dir: str) -> str:
    """Move a file or directory into another directory on the router."""
    name = name.strip()
    dest_dir = dest_dir.strip()
    if not name or not dest_dir:
        raise ToolError("name and dest_dir are required")
    try:
        with _file_client() as client:
            client.move(name, dest_dir)
    except WinboxFileError as exc:
        raise ToolError(f"WinBox file error: {exc}") from exc
    except Exception as exc:
        raise ToolError(f"Move failed: {exc}") from exc
    return f"Moved {name} to {dest_dir}/."
