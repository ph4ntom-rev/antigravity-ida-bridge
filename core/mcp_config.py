"""Generate or install the `mcpServers` entry for popular MCP clients.

Existing configuration is never discarded: other servers and unrelated keys
are preserved, the previous file is backed up, invalid files are refused, and
writes are atomic. No token is ever written into a client config; the MCP
server reads the bridge token from the owner-only token file at runtime.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Optional

CLIENTS = ("claude", "cursor", "windsurf", "codex", "antigravity")
DEFAULT_SERVER_NAME = "ida-bridge"
_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def server_entry(python: Optional[str] = None, project_root: Optional[Path] = None) -> Dict[str, Any]:
    """Command/args that start this checkout's MCP server with an absolute interpreter path."""
    interpreter = str(Path(python or sys.executable).resolve())
    root = project_root or Path(__file__).resolve().parents[1]
    script = root / "mcp_server.py"
    if script.is_file():
        return {"command": interpreter.replace("\\", "/"), "args": [str(script.resolve()).replace("\\", "/")]}
    return {"command": interpreter.replace("\\", "/"), "args": ["-m", "mcp_server"]}


def default_config_path(client: str) -> Path:
    home = Path.home()
    if client == "claude":
        if sys.platform == "win32":
            appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
            return appdata / "Claude" / "claude_desktop_config.json"
        if sys.platform == "darwin":
            return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
        return home / ".config" / "Claude" / "claude_desktop_config.json"
    if client == "cursor":
        return home / ".cursor" / "mcp.json"
    if client == "windsurf":
        return home / ".codeium" / "windsurf" / "mcp_config.json"
    if client == "codex":
        return Path(os.environ.get("CODEX_HOME", home / ".codex")) / "config.toml"
    if client == "antigravity":
        return home / ".gemini" / "config" / "mcp_config.json"
    raise ValueError(f"Unknown client '{client}'. Choose one of: {', '.join(CLIENTS)}")


def _toml_string(value: str) -> str:
    return json.dumps(value)  # JSON string escaping is valid TOML basic-string syntax


def render_toml_block(name: str, entry: Dict[str, Any]) -> str:
    args = ", ".join(_toml_string(arg) for arg in entry["args"])
    return f"[mcp_servers.{name}]\ncommand = {_toml_string(entry['command'])}\nargs = [{args}]\n"


def render_snippet(client: str, name: str, entry: Dict[str, Any]) -> str:
    if client == "codex":
        return render_toml_block(name, entry)
    return json.dumps({"mcpServers": {name: entry}}, indent=2)


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        if path.exists():
            try:
                os.chmod(temp, path.stat().st_mode & 0o777)
            except OSError:
                pass
        os.replace(temp, path)
    except Exception:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def _backup(path: Path) -> Optional[str]:
    if not path.exists():
        return None
    backup = path.with_name(f"{path.name}.{time.strftime('%Y%m%d-%H%M%S')}.bak")
    counter = 1
    while backup.exists():
        backup = path.with_name(f"{path.name}.{time.strftime('%Y%m%d-%H%M%S')}.{counter}.bak")
        counter += 1
    # copy2 keeps the original mode bits, so a 0600 config (env API keys) never gets a 0644 copy.
    shutil.copy2(path, backup)
    return str(backup)


def _merge_json(path: Path, name: str, entry: Dict[str, Any]) -> Dict[str, Any]:
    data: Dict[str, Any] = {}
    if path.exists():
        raw = path.read_text(encoding="utf-8-sig")
        if raw.strip():
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path} is not valid JSON ({exc}); refusing to overwrite it") from exc
        if not isinstance(data, dict):
            raise ValueError(f"{path} must contain a JSON object; refusing to overwrite it")
    servers = data.get("mcpServers")
    if servers is None:
        servers = {}
    if not isinstance(servers, dict):
        raise ValueError(f"'mcpServers' in {path} is not an object; refusing to overwrite it")
    previous = servers.get(name)
    merged_entry = dict(previous) if isinstance(previous, dict) else {}
    merged_entry.update(entry)  # keep user-added keys such as env/disabled/autoApprove
    servers[name] = merged_entry
    data["mcpServers"] = servers
    return {"text": json.dumps(data, indent=2, ensure_ascii=False) + "\n", "replaced": previous is not None,
            "other_servers": sorted(key for key in servers if key != name)}


_TABLE_RE = re.compile(r"^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(?:#.*)?$")


def _merge_toml(path: Path, name: str, entry: Dict[str, Any]) -> Dict[str, Any]:
    original = path.read_text(encoding="utf-8-sig") if path.exists() else ""
    if original.strip():
        _validate_toml(original, path)
    lines = original.splitlines()
    own = {f"mcp_servers.{name}", f'mcp_servers."{name}"'}
    kept, skipping, replaced = [], False, False
    for line in lines:
        header = _TABLE_RE.match(line)
        if header:
            table = header.group(1).strip()
            # Replace only the server's own table; keep user sub-tables such as .env.
            if table in own:
                skipping, replaced = True, True
                continue
            skipping = False
        if not skipping:
            kept.append(line)
    while kept and not kept[-1].strip():
        kept.pop()
    text = "\n".join(kept)
    text = (text + "\n\n" if text else "") + render_toml_block(name, entry)
    _validate_toml(text, path)
    others = sorted({m.group(1).split(".", 1)[1].split(".")[0] for m in (_TABLE_RE.match(line) for line in kept)
                     if m and m.group(1).startswith("mcp_servers.")})
    return {"text": text, "replaced": replaced, "other_servers": others}


def _validate_toml(text: str, path: Path) -> None:
    try:
        import tomllib as toml_reader
    except ImportError:  # Python 3.10
        try:
            import tomli as toml_reader
        except ImportError:
            if text.strip():
                raise ValueError(f"Cannot validate {path} on this Python (needs 3.11+ or the 'tomli' package); "
                                 "refusing to edit it. Paste the printed snippet manually instead.")
            return
    try:
        toml_reader.loads(text)
    except toml_reader.TOMLDecodeError as exc:
        raise ValueError(f"{path} is not valid TOML ({exc}); refusing to overwrite it") from exc


def configure(client: str, install: bool = False, config_path: Optional[str] = None,
              name: str = DEFAULT_SERVER_NAME, python: Optional[str] = None) -> Dict[str, Any]:
    """Render (default) or install (`install=True`) the MCP entry for `client`."""
    if client not in CLIENTS:
        raise ValueError(f"Unknown client '{client}'. Choose one of: {', '.join(CLIENTS)}")
    if not _NAME_RE.match(name or ""):
        raise ValueError("Server name must match [A-Za-z0-9_-]{1,64}")
    path = Path(config_path).expanduser() if config_path else default_config_path(client)
    is_junction = getattr(os.path, "isjunction", lambda _p: False)
    if path.is_symlink() or is_junction(str(path)):
        raise ValueError(f"Refusing to write through a symlink/junction: {path}")
    entry = server_entry(python)
    result: Dict[str, Any] = {"success": True, "client": client, "config_path": str(path), "server_name": name,
                              "entry": entry, "snippet": render_snippet(client, name, entry), "installed": False}
    if not install:
        result["hint"] = "Re-run with --install to merge this entry into the config file (a backup is created)."
        return result
    merged = _merge_toml(path, name, entry) if client == "codex" else _merge_json(path, name, entry)
    backup = _backup(path)
    _atomic_write(path, merged["text"])
    result.update(installed=True, backup=backup, replaced_existing=merged["replaced"],
                  preserved_servers=merged["other_servers"])
    result["hint"] = f"Restart {client} to load the '{name}' MCP server."
    return result
