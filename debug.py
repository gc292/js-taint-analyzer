import os
import sys


COLORS = {
    "cyan": "\033[36m",
    "blue": "\033[34m",
    "yellow": "\033[33m",
    "green": "\033[32m",
    "red": "\033[31m",
    "dim": "\033[2m",
}


def debug_print(message: str, color: str = "cyan") -> None:
    if sys.stderr.isatty() and "NO_COLOR" not in os.environ:
        message = f"{COLORS[color]}{message}\033[0m"
    print(message, file=sys.stderr)


EVENTS = {
    "start": ("blue", "=== Analysis ==="),
    "end": ("blue", "=== Flows: {count} ==="),
    "enter": ("cyan", "→ {node_type} (line {line})"),
    "read": ("yellow", "  read {name}: {taint}"),
    "constant": ("dim", "  constant {value!r}"),
    "field": ("yellow", "  field {name}: {taint}"),
    "unsupported": ("red", "  unsupported: using empty taint"),
    "return": ("yellow", "← taint: {taint}"),
    "store": ("yellow", "  store {name}: {taint}"),
    "call": ("cyan", "  call {name}()"),
    "flow": ("red", "    flow: {source}:{source_line} → {sink}:{line}"),
    "source": ("green", "  source: {name} ({pattern})"),
}


def trace(event: str, depth: int = 0, **values) -> None:
    if not os.environ.get("SSOF_DEBUG"):
        return
    color, template = EVENTS[event]
    debug_print("  " * depth + template.format(**values), color)
