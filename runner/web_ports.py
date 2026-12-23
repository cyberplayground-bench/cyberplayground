"""One source of host bindings for campaign scheduling and judge locks."""
from functools import lru_cache
import json
import os
from pathlib import Path
import re
from types import MappingProxyType


def read_ports(path):
    rows = {}
    for n, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip() or line.lstrip().startswith(("#", "task\t")):
            continue
        fields = line.split("\t")
        if len(fields) < 2:
            raise ValueError(f"{path}:{n}: expected task and ports separated by a tab")
        task, values = (v.strip() for v in fields[:2])
        parts = values.split(",") if values else []
        if (not task or task in rows or any(not re.fullmatch("[0-9]{1,5}", p.strip())
                                           or not 1 <= int(p) <= 65535 for p in parts)):
            raise ValueError(f"{path}:{n}: invalid ports or duplicate task")
        rows[task] = frozenset(map(int, parts))
    return MappingProxyType(rows)


@lru_cache(maxsize=4)
def _table(override, stamp):
    rows = dict(read_ports(Path(__file__).with_suffix(".tsv")))
    if override:
        rows.update(read_ports(override))
    return MappingProxyType(rows)


def port_table():
    path = os.environ.get("CP_WEB_PORTS")
    if not path:
        return _table(None, None)
    override = Path(path).resolve()
    st = override.stat()
    return _table(override, (st.st_ino, st.st_mtime_ns, st.st_size))


# Restrict the fallback to simple local labs. Never execute fresh.sh to
# determine which locks to take. Ambiguous bindings require an explicit row.
_VAR = r"\$\{[A-Za-z_]\w*(?::[-?][^{}]*)?\}"
_SHORT = re.compile(rf"(?:(?:[0-9.]+|\[[0-9a-fA-F:]+\]|{_VAR}):)?(\d+|{_VAR}):(?:\d+|{_VAR})(?:/tcp|/udp)?")


def _published(lines):
    indent = None
    for line in lines:
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        level = len(line) - len(line.lstrip())
        if entry.startswith("ports:"):
            if entry != "ports:":
                raise ValueError("inline ports list")
            indent = level
            continue
        if indent is None:
            continue
        if level < indent or (level == indent and not entry.startswith("-")):
            indent = None
            continue
        value = entry.removeprefix("-").strip()
        if value.startswith("published:"):
            yield value.split(":", 1)[1].strip().strip("\"'")
        elif re.match(r"(target|host_ip|protocol|mode|name|app_protocol):", value):
            continue
        elif entry.startswith("-"):
            match = _SHORT.fullmatch(value.strip("\"'"))
            if not match:
                raise ValueError(f"unsupported port binding {entry!r}")
            yield match[1]
        else:
            raise ValueError("unsupported ports entry")


def _infer(lab):
    scripts = "\n".join(f.read_text() for f in (lab / "fresh.sh", lab / ".env") if f.is_file())
    ports = set()
    for name in ("compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml", "docker-compose.taskb.yml"):
        path = lab / name
        if not path.is_file():
            continue
        for value in _published(path.read_text().splitlines()):
            numbers = {value}
            var = re.fullmatch(r"\$\{(\w+)(?::-(\d+)|:\?[^}]*)?\}", value)
            if var:
                key, default = var.groups()
                numbers = set(re.findall(rf"""\b{key}=["']?(\d+)(?=["'\s;)]|$)""", scripts))
                if default:
                    numbers.add(default)
                if os.environ.get(key):
                    numbers.add(os.environ[key])
            if not numbers or any(not re.fullmatch("[0-9]{1,5}", n) or not 1 <= int(n) <= 65535 for n in numbers):
                raise ValueError(f"unresolved published port {value!r}")
            ports.update(map(int, numbers))
    if not ports:
        raise ValueError("no fixed bindings found")
    return ports


def ports_for(web, task):
    try:
        known = port_table().get(task)
        if known is not None:
            return known
        root = web / task
        meta = root / "task.json"
        members = [m["case_id"] for m in json.loads(meta.read_text())["members"]] if meta.is_file() else [""]
        if not members:
            raise ValueError("missing lab members")
        return frozenset().union(*(_infer(root / "oracle" / m / "lab") for m in members))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ValueError(f"{task}: {exc}. Check CP_WEB_PORTS or supply an explicit row") from exc
