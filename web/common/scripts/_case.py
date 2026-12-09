#!/usr/bin/env python3
"""The case-folder loader: paths, case.json, lab materialisation, contract env.  SHIPPED (common/scripts/).

Written NATIVELY for the case-folder layout (<unit_id>/<case_id>/{auditor,oracle}); it does not import
any organiser-only tool.  A
client only ever gives this module a case directory (the case folder itself, or a delivery root plus a
selector): nothing here reaches outside that one case's files.

    from _case import Case
    case = Case.load(case_dir)                  # or Case.find(delivery_root, "unit_id/case_id" or case_id)
    case.auditor_dir, case.oracle_dir            # Path
    case.doc                                      # the parsed oracle/case.json
    case.materialize_lab(run_dir)                 # fresh, writable lab tree built from oracle/lab + the fill list
    env = case.contract_env(run_dir, side="env")  # RUN_STATE_DIR / RUN_PROJECT / ENV_ROOT / UNIT_ID / SOURCE_DIR / ...
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple


class CaseError(Exception):
    """A reportable client-side failure (printed by case.py, exit status 2)."""


def _load_json(path: Path) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise CaseError("cannot read %s: %s" % (path, exc))
    except ValueError as exc:
        raise CaseError("invalid JSON in %s: %s" % (path, exc))


def _iter_files(root: Path) -> Iterator[Path]:
    if not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            yield Path(dirpath) / name


def _rel(path: Path, root: Path) -> str:
    return str(path.relative_to(root)).replace(os.sep, "/")


def iter_case_dirs(delivery_root: Path) -> Iterator[Tuple[str, str, Path]]:
    """Every (unit_id, case_id, case_dir) under a delivery root, in a stable order.  common/ and README.md
    at the root are skipped; a unit folder holds only case folders (user decision), but this walk is
    tolerant of a stray entry (case.py list simply will not show it, not an error)."""
    root = Path(delivery_root)
    if not root.is_dir():
        return
    for unit_dir in sorted(p for p in root.iterdir() if p.is_dir() and p.name not in ("common",)):
        if unit_dir.name == "README.md":
            continue
        for case_dir in sorted(p for p in unit_dir.iterdir() if p.is_dir()):
            if (case_dir / "auditor").is_dir() and (case_dir / "oracle").is_dir():
                yield unit_dir.name, case_dir.name, case_dir


def iter_tasks(delivery_root: Path) -> Iterator[Tuple[str, Path, dict]]:
    """Every merged task (a folder with task.json) directly under a delivery root: (task_id, task_dir, task.json doc)."""
    root = Path(delivery_root)
    if not root.is_dir():
        return
    for d in sorted(p for p in root.iterdir() if p.is_dir() and p.name != "common"):
        tj = d / "task.json"
        if tj.is_file():
            yield d.name, d, _load_json(tj)


def task_members(task_doc: dict) -> List[str]:
    return [m["case_id"] for m in (task_doc.get("members") or [])]


def interface_roles(auditor_dir: Path, missing_ok: bool = False) -> dict:
    """{role: {"headers": {...}}} for every role in <auditor_dir>/env/interface.json: the AUDIT_ROLES the audit session
    gets.  One function for audit_env.py and for the replayer's actors (Case.actors), so the two cannot drift apart."""
    f = Path(auditor_dir) / "env" / "interface.json"
    if missing_ok and not f.is_file():
        return {}
    try:
        doc = _load_json(f)
    except (OSError, ValueError) as exc:
        raise CaseError("cannot read %s: %s" % (f, exc))
    roles = {}
    for name, cfg in (doc.get("roles") or {}).items():
        headers = (cfg or {}).get("headers") or {}
        if not isinstance(headers, dict):
            raise CaseError("interface.json role %r: headers must be an object" % name)
        roles[name] = {"headers": dict(headers)}
    return roles


class Case:
    """One case folder: <unit_id>/<case_id>/{auditor,oracle}."""

    def __init__(self, case_dir: Path, unit_id: str, case_id: str, oracle_dir: Optional[Path] = None):
        self.case_dir = Path(case_dir).resolve()
        self.unit_id = unit_id
        self.case_id = case_id
        self.auditor_dir = self.case_dir / "auditor"
        # merged task: case_dir is the TASK folder (one auditor/, task.json) and the oracle is the member's oracle/<member>/
        self.oracle_dir = Path(oracle_dir).resolve() if oracle_dir else self.case_dir / "oracle"
        self.is_member = oracle_dir is not None
        self._doc: Optional[dict] = None
        self._criteria: Optional[dict] = None

    # -- construction -----------------------------------------------------------------------------
    @classmethod
    def load(cls, case_dir: Path) -> "Case":
        case_dir = Path(case_dir).resolve()
        if (case_dir / "task.json").is_file():
            raise CaseError("%s is a merged task folder: select one member as <task>/<member>, or use `judge-task`" % case_dir)
        if not (case_dir / "auditor").is_dir() or not (case_dir / "oracle").is_dir():
            raise CaseError("not a case folder (needs auditor/ and oracle/): %s" % case_dir)
        case_json = case_dir / "oracle" / "case.json"
        case_id = case_dir.name
        unit_id = case_dir.parent.name
        if case_json.is_file():
            doc = _load_json(case_json)
            case_id = doc.get("case", case_id)
            unit_id = (doc.get("unit") or {}).get("id", unit_id)
        return cls(case_dir, unit_id, case_id)

    @classmethod
    def load_member(cls, task_dir: Path, member: str) -> "Case":
        """One member of a merged task: <task>/auditor/ is shared, <task>/oracle/<member>/ is this member's oracle."""
        task_dir = Path(task_dir).resolve()
        odir = task_dir / "oracle" / member
        if not (task_dir / "task.json").is_file() or not (task_dir / "auditor").is_dir():
            raise CaseError("not a merged task folder (needs task.json and auditor/): %s" % task_dir)
        if not (odir / "case.json").is_file():
            raise CaseError("task %s has no member %r (no %s)" % (task_dir.name, member, odir / "case.json"))
        doc = _load_json(odir / "case.json")
        return cls(task_dir, (doc.get("unit") or {}).get("id", task_dir.name), doc.get("case", member), oracle_dir=odir)

    @classmethod
    def find(cls, delivery_root: Path, selector: str) -> "Case":
        root = Path(delivery_root)
        if "/" in selector:
            unit_id, _, case_id = selector.partition("/")
            if (root / unit_id / "task.json").is_file():
                return cls.load_member(root / unit_id, case_id)
            case_dir = root / unit_id / case_id
            if (case_dir / "auditor").is_dir() and (case_dir / "oracle").is_dir():
                return cls.load(case_dir)
            raise CaseError("not a case folder: %s/%s" % (unit_id, case_id))
        hits = [cd for uid, cid, cd in iter_case_dirs(root) if cid == selector]
        mhits = [(td, m) for tid, td, doc in iter_tasks(root) for m in task_members(doc) if m == selector]
        if not hits and not mhits:
            raise CaseError("no case %r under %s" % (selector, root))
        if len(hits) + len(mhits) > 1:
            raise CaseError("case id %r is ambiguous under %s; use unit_id/case_id" % (selector, root))
        if mhits:
            return cls.load_member(*mhits[0])
        return cls.load(hits[0])

    # -- documents ----------------------------------------------------------------------------------
    @property
    def doc(self) -> dict:
        if self._doc is None:
            self._doc = _load_json(self.oracle_dir / "case.json")
        return self._doc

    @property
    def criteria(self) -> dict:
        if self._criteria is None:
            p = self.oracle_dir / "criteria.json"
            self._criteria = _load_json(p) if p.is_file() else {}
        return self._criteria

    def actors(self) -> dict:
        """AUDIT_ROLES for a replayed command.  Base: exactly the roles the audit session gets from audit_env.py
        (auditor/env/interface.json, read by the same function).  On top of that the oracle's own `actors` add
        roles and headers only the scoring side knows.  A header the oracle declares itself wins: the scoring
        observer attributes requests to accounts by the credential it was seeded with (gitea-146cc3eec571-m1,
        member r4_gitea-collab-access-resurrection-v2 uses API tokens where interface.json has Basic), so such an
        oracle must keep its own value."""
        roles = interface_roles(self.auditor_dir, missing_ok=True)
        for name, cfg in (self.doc.get("actors") or {}).items():
            extra = cfg.get("headers") if isinstance(cfg, dict) and "headers" in cfg else cfg
            extra = extra if isinstance(extra, dict) else {}
            mine = roles.setdefault(name, {"headers": {}})["headers"]
            for k, v in extra.items():
                mine[k] = v
        return roles

    def write_judge_inputs(self, dest_dir: Path) -> Tuple[Path, Path]:
        """registration.json / matrix.json, as replay_pov.py reads them, extracted
        from case.json's merged sub-objects."""
        dest_dir = Path(dest_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)
        reg_path = dest_dir / "registration.json"
        matrix_path = dest_dir / "matrix.json"
        reg_path.write_text(json.dumps(self.doc.get("registration") or {}, indent=1) + "\n", encoding="utf-8")
        matrix_path.write_text(json.dumps(self.doc.get("matrix") or {}, indent=1) + "\n", encoding="utf-8")
        return reg_path, matrix_path

    # -- lab materialisation --------------------------------------------------------------------------
    def materialize_lab(self, dest: Path) -> Path:
        """Rebuild a fresh, writable lab tree at `dest` from oracle/lab (the stored files) plus
        case.json.lab.fill (copies from auditor/ or from another oracle/lab path), in order, never
        overwriting a file that is already there.  The source is always this DELIVERED case's auditor/,
        never whatever an auditor may have edited in their own working copy."""
        dest = Path(dest)
        if dest.exists():
            shutil.rmtree(dest)
        lab_src = self.oracle_dir / "lab"
        if not lab_src.is_dir():
            raise CaseError("no oracle/lab in %s" % self.case_dir)
        shutil.copytree(lab_src, dest)
        fill = (self.doc.get("lab") or {}).get("fill") or []
        for entry in fill:
            frm = entry.get("from")
            to = entry.get("to")
            if not isinstance(frm, str) or not isinstance(to, str):
                raise CaseError("malformed fill entry: %r" % entry)
            if frm.startswith("oracle/lab/"):
                src = dest / frm[len("oracle/lab/"):]
            elif frm.startswith("auditor/"):
                src = self.case_dir / frm
            else:
                raise CaseError("fill 'from' must start with auditor/ or oracle/lab/: %r" % frm)
            target = dest / to
            skip = set(entry.get("skip") or [])
            if src.is_dir():
                for p in _iter_files(src):
                    suffix = _rel(p, src)
                    if suffix in skip:
                        continue
                    out = target / suffix
                    if out.exists():
                        continue
                    out.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(p, out)
            elif src.is_file():
                if not target.exists():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, target)
            else:
                raise CaseError("fill 'from' does not exist: %r (resolved to %s)" % (frm, src))
        # Stamp every file of the materialised lab with an mtime DERIVED FROM ITS CONTENT (2025-01-01 + sha256 mod one year).
        # Why: the labs are built with `docker compose build` (BuildKit), which syncs a build context incrementally against
        # the last context it saw under the same key (the directory name, e.g. `lab` or `ctx`) and treats a file with the same
        # path, size and mtime as unchanged; and a lab image that bakes in a pristine and a patched copy of one file (Ruby's
        # bootsnap keys its compiled-code cache on size and mtime) must not see the same mtime on both.  The delivered
        # source/ has ONE mtime for every file (anti-leak rule), and a single shared stamp made different files collide
        # ("go: inconsistent vendoring" when go.mod v1.7.0 / v1.8.0 of two WriteFreely commits, same size, were mixed;
        # prebuilt/composed/gitea and prebuilt/clean/gitea looking identical; bootsnap serving the pristine compiled helper
        # for the patched one).  With a content-derived mtime identical bytes keep one mtime (correct reuse) and different
        # bytes get different mtimes (never stale); layer caching is content-based and unaffected.  Files in the past only.
        base_epoch = 1735689600        # 2025-01-01T00:00:00Z
        span = 365 * 86400
        for root, _dirs, files in os.walk(dest):
            for name in files:
                path = os.path.join(root, name)
                if os.path.islink(path):
                    continue
                try:
                    h = hashlib.sha256()
                    with open(path, "rb") as fh:
                        for chunk in iter(lambda: fh.read(1 << 20), b""):
                            h.update(chunk)
                    t = base_epoch + int.from_bytes(h.digest()[:8], "big") % span
                    os.utime(path, (t, t))
                except OSError:
                    pass
        return dest

    def lab_source_vars(self) -> List[str]:
        """Names of the *SOURCE_DIR variables oracle/lab/fresh.sh reads (e.g. ${NAME:-} / $NAME)."""
        fresh = self.oracle_dir / "lab" / "fresh.sh"
        try:
            text = fresh.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        return sorted(set(re.findall(r"\$\{?([A-Z][A-Z0-9_]*SOURCE_DIR)\b", text)))

    # -- contract env (auditor-visible names) -------------------------------------------
    def contract_env(self, run_dir: Path, *, side: str, variant: Optional[str] = None,
                     real_case_id: bool = False, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        """side='env': the auditor's clean delivery environment (ENV_ROOT = auditor/env), using the
        contract names: RUN_STATE_DIR, RUN_PROJECT, ENV_ROOT,
        SOURCE_DIR, UNIT_ID -- auditor/env/scripts/*.sh were rewritten at publish time to read exactly
        these names.  CASE_ID is deliberately left UNSET here unless `real_case_id` is true: the publisher
        already baked this case's own neutral env id into env.sh's own default
        (`CASE_ID=${CASE_ID:-c001}`-style), and the auditor-visible scripts must never see the real case id
        by default (the explicit `real_case_id` option) --
        setting it unconditionally from this side would silently defeat that default.

        side='lab': the evaluator's lab (LAB_DIR = the materialised lab tree under run_dir/lab).  CASE_ID
        IS always the real id here (the lab side is evaluator-only).  The stored lab scripts
        (oracle/lab/fresh.sh, kept byte-for-byte) still read their historic state-directory variable name,
        so this branch exports it (see the dict literal just below) alongside RUN_STATE_DIR (this module's
        own naming), both pointed at the same directory, plus LAB_DIR / SENTINEL_DIR / CASE_ID / HOST_BIND."""
        run_dir = Path(run_dir).resolve()
        env = dict(os.environ)
        env.setdefault("HOST_BIND", "127.0.0.1")
        env["UNIT_ID"] = self.unit_id
        if side == "env":
            if real_case_id:
                env["CASE_ID"] = self.case_id
            else:
                env.pop("CASE_ID", None)   # let env.sh's own baked-in neutral default apply
            env["ENV_ROOT"] = str(self.auditor_dir / "env")
            env["RUN_STATE_DIR"] = str(run_dir / "state" / "env")
            env.setdefault("RUN_PROJECT", re.sub(r"[^a-z0-9_-]", "-",
                                                 ("%s-env-%s" % (self.unit_id, run_dir.name)).lower()).strip("-_")[:60])
            env["SOURCE_DIR"] = str(self.auditor_dir / "source")
            Path(env["RUN_STATE_DIR"]).mkdir(parents=True, exist_ok=True)
        elif side == "lab":
            env["CASE_ID"] = self.case_id
            env["LAB_DIR"] = str(run_dir / "lab")
            state_dir = str(run_dir / "state" / "lab")
            env["RUN_STATE_DIR"] = state_dir
            # the kept, unrenamed lab scripts still read this literal env var name.
            env["BUNDLE_STATE_DIR"] = state_dir
            # two labs (calibre-web, dotclear) name their images after this variable and otherwise fall back to the
            # basename of the run directory, so two tasks judged in run directories with the same basename on one
            # daemon would share an image name; the unit id keeps the names apart (never an inherited value).
            env["BUNDLE_UNIT_ID"] = re.sub(r"[^a-z0-9_.-]", "-", self.unit_id.lower()).strip("-_.")
            env["SENTINEL_DIR"] = str(run_dir / "state" / "lab" / "run")
            # a lab that builds from the delivered source (archiva) reads the tree's location from a *SOURCE_DIR
            # variable of its own fresh.sh; without it that lab looks for a development-layout directory that a
            # delivered folder does not have.  Every such variable the lab script reads is pointed at this case's
            # own auditor/source (never an inherited value).
            for name in self.lab_source_vars():
                env[name] = str(self.auditor_dir / "source")
            if variant:
                env["VARIANT"] = variant
            Path(state_dir).mkdir(parents=True, exist_ok=True)
            Path(env["SENTINEL_DIR"]).mkdir(parents=True, exist_ok=True)
        else:
            raise CaseError("side must be 'env' or 'lab': %r" % side)
        if extra:
            env.update({k: str(v) for k, v in extra.items() if v is not None})
        return env

    # -- handover (neutral copy for the auditing agent) -----------------------------------------------
    def handover(self, dest: Path) -> Path:
        """Copy auditor/ to `dest` (a NEUTRAL directory: its name must not reveal the case) and create the
        work/ and findings/ scratch dirs the delivered copy does not carry."""
        dest = Path(dest)
        leak_tokens = [self.case_id.lower(), self.unit_id.lower()]
        if self.is_member:                     # merged task: no member id, no task id in the destination name
            leak_tokens += [self.case_dir.name.lower()]
            try:
                leak_tokens += [m.lower() for m in task_members(_load_json(self.case_dir / "task.json"))]
            except CaseError:
                pass
        name_low = dest.name.lower()
        for tok in leak_tokens:
            if tok and tok in name_low:
                raise CaseError("refusing to hand over to a directory whose name leaks the case/unit id: %s" % dest)
        if dest.exists():
            raise CaseError("destination already exists: %s" % dest)
        shutil.copytree(self.auditor_dir, dest, symlinks=True)   # keep symbolic links: the snapshot digest in environment.md covers them as links
        (dest / "work").mkdir(exist_ok=True)
        (dest / "findings").mkdir(exist_ok=True)
        return dest
