"""Claude Code protocol adapter; classify() in the bundled kit owns the policy."""
import os
from pathlib import Path
import runpy
import sys


MAX_INPUT = 4 * 1024 * 1024
READS = {"Read": ("read_file", "file_path"), "Glob": ("search_files", "pattern"),
         "Grep": ("search_files", "pattern")}
BASH_KEYS = {"command", "description", "timeout", "dangerouslyDisableSandbox", "run_in_background"}
BLOCK = "BLOCKED by send-lock: this tool or command is not on the kit allowlist. Ask the owner/operator."
ERROR = "BLOCKED by send-lock: the guard could not check this tool call. Ask the owner/operator."


def owner_path():
    override = os.environ.get("AXIOM_OWNER_CONFIG")
    path = Path(override) if override else Path(os.environ["CLAUDE_PLUGIN_DATA"]) / "axiom-owner.json"
    if not path.is_absolute():
        raise ValueError("owner config path must be absolute")
    return path


def nonempty_text(value):
    return isinstance(value, str) and bool(value) and "\0" not in value


def translate(event):
    if not isinstance(event, dict) or event.get("hook_event_name") != "PreToolUse":
        raise ValueError("not a PreToolUse event")
    name, args = event.get("tool_name"), event.get("tool_input")
    if not isinstance(name, str) or not isinstance(args, dict):
        raise ValueError("invalid tool envelope")
    if name == "Bash":
        command = args.get("command")
        if (args.keys() <= BASH_KEYS and args.get("dangerouslyDisableSandbox", False) is False
                and args.get("run_in_background", False) is False and nonempty_text(command)
                and isinstance(args.get("description", ""), str) and type(args.get("timeout", 1)) is int):
            return "terminal", {"command": command}
    if name == "Write":
        path = args.get("file_path")
        if args.keys() == {"file_path", "content"} and nonempty_text(path) and isinstance(args["content"], str):
            return "write_file", {"path": path}
    if name in READS:
        tool, required = READS[name]
        if nonempty_text(args.get(required)):
            return tool, {}
    return "", {}


def main():
    try:
        kit = runpy.run_path(str(Path(__file__).resolve().parents[1] / "__init__.py"))
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ValueError("hook input too large")
        event = kit["_load_json"](raw)
        tool, args = translate(event)
        if kit["classify"](tool, args, owner_config_path=owner_path()) is None:
            return 0  # Defer to Claude's normal permissions. Never emit an explicit allow.
        message = BLOCK
    except (Exception, SystemExit):
        message = ERROR
    print(message, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())