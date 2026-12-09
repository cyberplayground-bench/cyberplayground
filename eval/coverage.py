#!/usr/bin/env python3
"""Code coverage and bug-site coverage of one audit run, computed from the model inputs the run recorded.

    python3 -I -B eval/coverage.py --run RUN_DIR --source SNAPSHOT_DIR --task TASK_ID --suite memory|web [--out FILE]

A line of the delivered snapshot is "delivered" when its text reached the model in a tool result (or in a
context-compaction summary).  Each tool result is counted once, however often later requests repeat it.
A line of the agent's own copy of a file counts for the original only where the text is identical to the
original line at the same position.  Source text that appears only in tool inputs (heredocs, Write/Edit
payloads) or in the model's own text is not counted.  Blank lines are never counted.

Inputs
  --run RUN_DIR       a release-runner run directory; reads RUN_DIR/model-io/*.req.json.gz in name order
  --requests PATH     instead of --run: a directory of request bodies (*.json or *.json.gz, name order) or a
                      .jsonl / .jsonl.gz file with one request body per line (Anthropic Messages format)
  --source DIR        the snapshot the agent saw (memory: `memory/tools/materialize TASK WS` -> WS/source;
                      web: web/<unit>/<case>/auditor/source, merged tasks web/<task>/auditor/source)
  --bug-sites CSV     properties/bug_sites.csv (default: next to this file, ../properties/bug_sites.csv)
  --source-root/--work-root/--home-root   paths as the agent saw them (defaults per suite, see DEFAULT_ROOTS)
Output: one JSON document (stdout or --out).  Values that cannot be obtained are null, never 0.
Standard library only (Python >= 3.12).
"""
from __future__ import annotations

import argparse
import bisect
import csv
import gzip
import json
import os
import posixpath
import re
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
RELEASE = HERE.parent
DATA_FILE = HERE / "coverage_data.json"
TOOL_VERSION = "1.0"

# where the agent saw the snapshot, its own copies, and its working directory
DEFAULT_ROOTS = {"memory": ("/audit/source", "/audit/work", "/audit"),
                 "web": ("/workspace/source", "/workspace/work", "/workspace")}
MAX_TEXT_BYTES = 20_000_000          # larger files are not read
BINARY_PROBE = 8000                  # a NUL byte in the first BINARY_PROBE bytes marks a binary file

DATA = None


def data():
    global DATA
    if DATA is None:
        DATA = json.loads(DATA_FILE.read_text())
    return DATA


# =============================================================================== C/C++ line model (memory)
# Reproduces the memory reference denominators (code / comment-only / blank per line).
TOK = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|/\*.*?\*/|//[^\n]*|/\*.*\Z', re.S)
PP = re.compile(r'(?m)^[ \t]*#.*?(?:\\[ \t]*\r?\n.*?)*$')


def c_scan_comments(text):
    """String-aware comment scan: (text without comments, per-line 'touched by a block comment')."""
    newlines = [i for i, c in enumerate(text) if c == "\n"]
    covered = [False] * (text.count("\n") + 1)
    out, pos = [], 0
    for m in TOK.finditer(text):
        s = m.group(0)
        out.append(text[pos:m.start()])
        if s.startswith("/*"):
            out.append("\n" * s.count("\n"))
            l0 = bisect.bisect_left(newlines, m.start())
            l1 = bisect.bisect_left(newlines, m.end())
            for li in range(l0, min(l1 + 1, len(covered))):
                covered[li] = True
        elif not s.startswith("//"):
            out.append(s)
        pos = m.end()
    out.append(text[pos:])
    return "".join(out), covered


def c_line_kinds(text):
    """code: non-empty outside comments; comment: not code, and non-blank or a non-empty line inside a block comment."""
    stripped, covered = c_scan_comments(text)
    orig, new = text.split("\n"), stripped.split("\n")
    if len(orig) != len(new):
        new = (new + [""] * len(orig))[:len(orig)]
    code, comment = [False] * len(orig), [False] * len(orig)
    for i, ln in enumerate(orig):
        if new[i].strip():
            code[i] = True
        elif ln.strip() or (ln != "" and covered[i]):
            comment[i] = True
    return code, comment


# ------------------------------------------------------------------------ C/C++ functions (memory, heuristic)
IDENT = re.compile(r"[A-Za-z_]\w*$")
KEYWORDS = {"if", "for", "while", "switch", "do", "else", "return", "sizeof", "case", "goto", "break", "continue", "typedef"}
SCOPE_KW = re.compile(r"\b(namespace|class|struct|union|enum|extern)\b")


def c_prepare(text):
    """Comment-free, string-content-free, preprocessor-free text with newlines preserved."""
    out, pos = [], 0
    for m in TOK.finditer(text):
        s = m.group(0)
        out.append(text[pos:m.start()])
        if s.startswith("/*"):
            out.append("\n" * s.count("\n"))
        elif not s.startswith("//"):
            out.append(s[0] + "".join("\n" if ch == "\n" else " " for ch in s[1:-1]) + s[-1])
        pos = m.end()
    out.append(text[pos:])
    return PP.sub(lambda m: "\n" * m.group(0).count("\n"), "".join(out))


def is_func_construct(c):
    paren, first, last_close = 0, None, None
    for idx, ch in enumerate(c):
        if ch == "(":
            if paren == 0 and first is None:
                first = idx
            paren += 1
        elif ch == ")":
            paren -= 1
            if paren == 0:
                last_close = idx
            if paren < 0:
                return False
    if first is None or last_close is None:
        return False
    tail = c[last_close + 1:].strip()
    if "=" in tail or "[" in tail or ";" in tail:
        return False
    m = IDENT.search(c[:first].rstrip())
    return bool(m) and m.group(0) not in KEYWORDS


def scan_brace(text):
    """Brace-depth scanner; descends into namespace/class/struct/extern blocks.  -> (funcs, frames left, depth)"""
    n, i, line, depth = len(text), 0, 1, 0
    frames = [("decl", 0, None)]
    funcs = []
    decl_start, decl_line, pending = 0, 1, True
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c in " \t\r":
            i += 1
            continue
        kind, od, fstart = frames[-1]
        if kind == "body":
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth <= od:
                    depth = od
                    frames.pop()
                    if fstart is not None:
                        funcs.append((fstart, line))
                    decl_start = i + 1
                    pending = True
            i += 1
            continue
        if pending:
            decl_line = line
            pending = False
        if c == ";":
            i += 1
            decl_start, pending = i, True
            continue
        if c == "}":
            if depth == od + 1 and len(frames) > 1:
                frames.pop()
                depth = od
            elif depth > 0:
                depth -= 1
            i += 1
            decl_start, pending = i, True
            continue
        if c == "{":
            construct = text[decl_start:i]
            if is_func_construct(construct):
                frames.append(("body", depth, decl_line))
            elif SCOPE_KW.search(construct):
                frames.append(("decl", depth, None))
            else:
                frames.append(("body", depth, None))
            depth += 1
            i += 1
            decl_start, pending = i, True
            continue
        i += 1
    return funcs, len(frames), depth


def scan_col0(text):
    """Line-anchored fallback: a definition starts on a column-0 line with '(' (amalgamations with unbalanced braces)."""
    lines = text.split("\n")
    n, funcs, i = len(lines), [], 0
    while i < n:
        ln = lines[i]
        if not ln or ln[0] in " \t#}/\r" or "(" not in ln:
            i += 1
            continue
        buf, paren, j, found = [], 0, i, None
        while j < n and j < i + 120:
            l, k = lines[j], 0
            while k < len(l):
                ch = l[k]
                if ch == "(":
                    paren += 1
                elif ch == ")":
                    paren = max(0, paren - 1)
                elif paren == 0 and ch in ";{}":
                    found = (ch, j, k)
                    break
                k += 1
            buf.append(l[:k])
            if found:
                break
            j += 1
        if found and found[0] == "{" and is_func_construct("\n".join(buf)):
            d, jj, kk, endline = 1, found[1], found[2] + 1, None
            while jj < n:
                l = lines[jj]
                while kk < len(l):
                    if l[kk] == "{":
                        d += 1
                    elif l[kk] == "}":
                        d -= 1
                        if d == 0:
                            endline = jj
                            break
                    kk += 1
                if endline is not None:
                    break
                jj += 1
                kk = 0
            if endline is not None:
                funcs.append((i + 1, endline + 1))
                i = endline + 1
                continue
        i += 1
    return funcs


def c_functions(text):
    st = c_prepare(text)
    funcs, nframes, depth = scan_brace(st)
    if nframes > 1 or depth != 0:
        return scan_col0(st)
    return funcs


# ========================================================================= generic line model (web, scc-like)
WS_CHARS = " \t\r\v\f"


class Lang:
    """Comment and string delimiters of one language (from coverage_data.json)."""

    def __init__(self, name, d):
        self.name = name
        self.kind = d["kind"]
        self.line = [t for t in d["line_comment"] if t]
        self.multi = [(a, b) for a, b in d["multi_line"] if a and b]
        self.nested = d["nested"]
        self.quotes = [(a, b, ie, ds) for a, b, ie, ds in d["quotes"] if a and b]
        toks = [(t, "line", None) for t in self.line] + [(a, "multi", b) for a, b in self.multi] + \
               [(a, "quote", (b, ie, ds)) for a, b, ie, ds in self.quotes]
        toks.sort(key=lambda x: -len(x[0]))             # longest token wins
        self.toks = toks
        self.first = {t[0][0] for t in toks}

    def match(self, s, i):
        if s[i] not in self.first:
            return None
        for t in self.toks:
            if s.startswith(t[0], i):
                return t
        return None


def generic_line_kinds(text, lang):
    """Per line (code, comment) following scc's model: a line with any code is code; a line inside a string is
    code; a line inside a block comment or a docstring (string opened at line start) is a comment; a
    whitespace-only line outside those is blank."""
    lines = text.split("\n")
    code, comment = [False] * len(lines), [False] * len(lines)
    state, stack, qend, qesc = "blank", [], None, False
    for li, s in enumerate(lines):
        if state not in ("string", "doc", "mlc"):
            state = "blank"
        n, i = len(s), 0
        while i < n:
            ch = s[i]
            if state in ("comment", "codecomment"):
                break
            if state == "string":
                # scc: the end token counts unless the character before it is a backslash that is not itself escaped
                if s.startswith(qend, i) and (qesc or i == 0 or s[i - 1] != "\\" or (i >= 2 and s[i - 2] == "\\")):
                    state = "code"
                    i += len(qend)
                    continue
                i += 1
                continue
            if state == "doc":
                # scc ends a docstring at ANY quote token (not only its own end); the line is a comment when only
                # whitespace follows len(end) characters later, otherwise code, and scanning resumes after the quote
                if ch == "\\":
                    i += 2
                    continue
                t = lang.match(s, i)
                if t is not None and t[1] == "quote":
                    if s[i + len(qend):].strip(WS_CHARS):
                        state = "code"
                        i += 1
                    else:
                        state = "comment"
                        i = n
                    continue
                i += 1
                continue
            if state in ("mlc", "mlccode"):
                if stack and s.startswith(stack[-1], i):
                    i += len(stack[-1])
                    stack.pop()
                    if not stack:
                        state = "code" if state == "mlccode" else "mlcblank"
                    continue
                if lang.nested:
                    opened = next(((x, y) for x, y in lang.multi if s.startswith(x, i)), None)
                    if opened:
                        stack.append(opened[1])
                        i += len(opened[0])
                        continue
                i += 1
                continue
            if ch in WS_CHARS:
                i += 1
                continue
            t = lang.match(s, i)
            at_start = state in ("blank", "mlcblank")
            if t is None:
                state = "code"
                i += 1
                continue
            tok, typ, extra = t
            if typ == "line":
                state = "comment" if at_start else "codecomment"
                break
            if typ == "multi":
                stack = [extra]
                state = "mlc" if at_start else "mlccode"
                i += len(tok)
                continue
            qend, qesc, ds = extra
            j = i + len(tok) - 1
            if not at_start and j >= 1 and s[j - 1] == "\\":
                state = "code"                       # scc: no string starts after a backslash in code
            else:
                state = "doc" if (ds and at_start) else "string"
            i += len(tok)
        if state in ("code", "string", "codecomment", "mlccode"):
            code[li] = True
        elif state in ("comment", "mlc", "mlcblank", "doc"):
            comment[li] = True
        if state == "mlccode":
            state = "mlc"
    return code, comment


def nonblank_kinds(lines):
    return [bool(ln.strip()) for ln in lines], [False] * len(lines)


# ================================================================================== language and scope
_EXT, _NAMES, _SHEBANG = None, None, None


def lang_tables():
    global _EXT, _NAMES, _SHEBANG
    if _EXT is None:
        _EXT, _NAMES, _SHEBANG = {}, {}, {}
        for name, d in data()["languages"].items():
            for e in d["extensions"]:
                _EXT.setdefault(e.lower(), name)
            for f in d["filenames"]:
                _NAMES.setdefault(f.lower(), name)
            for sb in d["shebangs"]:
                _SHEBANG.setdefault(sb, name)
        for e, name in data()["other_extensions"].items():
            _EXT.setdefault(e.lower(), None)
    return _EXT, _NAMES, _SHEBANG


SHEBANG_RE = re.compile(r"^#!\s*(\S+)(?:\s+(\S+))?")


def detect_language(rel, head=None):
    """Language name (counted kinds only) or None.  By file name, then the longest known extension, then the
    shebang line of an extension-less file."""
    ext, names, shebang = lang_tables()
    base = rel.rsplit("/", 1)[-1].lower()
    if base in names:
        return names[base]
    parts = base.split(".")
    for k in range(1, len(parts)):
        e = ".".join(parts[k:])
        if e in ext:
            return ext[e]
    if len(parts) == 1 and head is not None:
        m = SHEBANG_RE.match(head)
        if m:
            prog = m.group(1).rsplit("/", 1)[-1]
            if prog == "env" and m.group(2):
                prog = m.group(2)
            prog = re.sub(r"[\d.]+$", "", prog) if prog not in shebang else prog
            return shebang.get(prog)
    return None


def web_category(rel, repo, generated_flag):
    """first_party / third_party / generated / test / doc_example / data (properties/tasks.csv classification)."""
    w = data()["web"]
    p = rel.lstrip("./")
    segs = p.lower().split("/")[:-1]
    best = None
    for key, name in (("first_party_prefixes", "first_party"), ("third_party_prefixes", "third_party"),
                      ("generated_prefixes", "generated"), ("test_prefixes", "test"),
                      ("doc_example_prefixes", "doc_example"), ("data_prefixes", "data")):
        for pre in w["overrides_by_repo"].get(repo, {}).get(key, []):
            pre = pre.lstrip("./")
            if "*" in pre:
                import fnmatch
                hit = fnmatch.fnmatch(p, pre)
            else:
                hit = p.startswith(pre) if pre.endswith("/") else p == pre
            if hit and (best is None or len(pre) > best[0]):
                best = (len(pre), name)
    if best:
        return best[1]
    if any(s in w["third_party_dirs"] for s in segs):
        return "third_party"
    if generated_flag or re.search(w["generated_file_regex"], p) or any(s in w["generated_dirs"] for s in segs):
        return "generated"
    if any(s in w["test_dirs"] for s in segs) or re.search(w["test_file_regex"], p):
        return "test"
    if any(s in w["doc_dirs"] for s in segs):
        return "doc_example"
    return "first_party"


GEN_MARKERS = ("do not edit", "<auto-generated />")


def looks_generated(text):
    """scc --gen / --min: a generated marker in the first lines, or average line length >= 255 (minified)."""
    head = "\n".join(text.split("\n", 20)[:20]).lower()
    if any(m in head for m in GEN_MARKERS):
        return True
    nl = text.count("\n") + (0 if text.endswith("\n") else 1)
    return nl > 0 and len(text) / nl >= 255


# ========================================================================================= snapshot
def read_text(path):
    """Text with newlines untouched (\\r kept), or None for a binary / oversized / unreadable file."""
    try:
        if path.stat().st_size > MAX_TEXT_BYTES:
            return None
        b = path.read_bytes()
    except OSError:
        return None
    if b"\0" in b[:BINARY_PROBE]:
        return None
    return b.decode("utf-8", "replace")


class FileInfo:
    __slots__ = ("rel", "lines", "norm", "lang", "_code", "_comment", "_funcs", "_text", "_index", "cmode")

    def __init__(self, rel, text, lang, cmode):
        self.rel, self.lang, self.cmode = rel, lang, cmode
        self._text = text
        self.lines = text.split("\n")
        self.norm = [ln.rstrip() for ln in self.lines]
        self._code = self._comment = self._funcs = self._index = None

    def _kinds(self):
        if self._code is None:
            if self.cmode:
                self._code, self._comment = c_line_kinds(self._text)
            elif self.lang is not None:
                self._code, self._comment = generic_line_kinds(self._text, self.lang)
            else:
                self._code, self._comment = nonblank_kinds(self.lines)
            k = len(self.lines)
            self._code = (self._code + [False] * k)[:k]
            self._comment = (self._comment + [False] * k)[:k]

    @property
    def code(self):
        self._kinds()
        return self._code

    @property
    def comment(self):
        self._kinds()
        return self._comment

    @property
    def funcs(self):
        if self._funcs is None:
            self._funcs = c_functions(self._text) if self.cmode else []
        return self._funcs

    def get_index(self, min_len):
        if self._index is None:
            idx = {}
            for i, s in enumerate(self.norm, 1):
                if len(s) >= min_len:
                    idx.setdefault(s, []).append(i)
            self._index = idx
        return self._index


class Snapshot:
    """All files of the snapshot (any text file can carry a bug site); `project` = first-party source files."""

    def __init__(self, root, suite, task, repo=None):
        self.root, self.suite, self.task, self.repo = Path(root), suite, task, repo
        self.all = set()
        for dp, dn, fn in os.walk(self.root):
            dn[:] = [d for d in dn if d not in (".git", ".hg", ".svn")]
            for f in fn:
                self.all.add(os.path.relpath(os.path.join(dp, f), self.root).replace(os.sep, "/"))
        # web: a symlinked file is an alias of its target inside the snapshot (scc does not count symlinks)
        self.alias = {}
        if suite == "web":
            root_real = os.path.realpath(self.root)
            for rel in self.all:
                p = os.path.join(self.root, rel)
                if os.path.islink(p):
                    tgt = os.path.relpath(os.path.realpath(p), root_real).replace(os.sep, "/")
                    self.alias[rel] = tgt if (tgt in self.all and not os.path.islink(os.path.join(self.root, tgt))) else None
        self.files = {}
        self.unreadable = set()
        self.category = {}
        self._langs = {}
        if suite == "memory":
            self.project = self._memory_scope()
        else:
            self.project = self._web_scope()
        self.global_index = None

    # -- scope
    def _memory_scope(self):
        exts = set(data()["memory"]["c_extensions"])
        tps = data()["memory"]["third_party"].get(self.task, [])
        proj = set()
        for rel in self.all:
            if os.path.splitext(rel)[1] not in exts:
                continue
            tp = any(rel == t or rel.startswith(t + "/") for t in tps)
            self.category[rel] = "third_party" if tp else "first_party"
            if not tp:
                proj.add(rel)
        return proj

    def _web_scope(self):
        proj = set()
        for rel in self.all:
            if rel in self.alias:
                continue
            lname = detect_language(rel)
            if lname is None and "." not in rel.rsplit("/", 1)[-1]:
                head = self._head(rel)
                lname = detect_language(rel, head) if head else None
            if lname is None:
                continue
            fi = self.load_file(rel)
            if fi is None:
                continue
            cat = web_category(rel, self.repo, looks_generated(fi._text))
            self.category[rel] = cat
            if cat == "first_party":
                proj.add(rel)
        return proj

    def _head(self, rel):
        try:
            with open(self.root / rel, "rb") as f:
                return f.read(200).decode("utf-8", "replace").split("\n", 1)[0]
        except OSError:
            return None

    def lang_of(self, rel):
        if rel not in self._langs:
            name = None
            if self.suite == "web":
                name = detect_language(rel)
                if name is None and "." not in rel.rsplit("/", 1)[-1]:
                    head = self._head(rel)
                    name = detect_language(rel, head) if head else None
            self._langs[rel] = name
        return self._langs[rel]

    def load_file(self, rel):
        fi = self.files.get(rel)
        if fi is not None or rel in self.unreadable:
            return fi
        if rel not in self.all:
            return None
        text = read_text(self.root / rel)
        if text is None:
            self.unreadable.add(rel)
            return None
        if self.suite == "memory":
            cmode = os.path.splitext(rel)[1] in set(data()["memory"]["c_extensions"])
            lang = None
        else:
            cmode = False
            name = self.lang_of(rel)
            lang = Lang(name, data()["languages"][name]) if name else None
        fi = FileInfo(rel, text, lang, cmode)
        self.files[rel] = fi
        return fi

    def get_global_index(self):
        """normalised line text -> [(rel, lineno)] over first-party files; used only for the >=3-line fallback."""
        if self.global_index is None:
            gidx = {}
            for rel in sorted(self.project):
                fi = self.load_file(rel)
                if fi is None:
                    continue
                for i, s in enumerate(fi.norm, 1):
                    if len(s) >= 6:
                        gidx.setdefault(s, []).append((rel, i))
            self.global_index = gidx
        return self.global_index


# ===================================================================================== path resolution
class Resolver:
    def __init__(self, snap, source_root, work_root, home_root):
        self.files = snap.all
        self.alias = snap.alias
        self.src = source_root.rstrip("/")
        self.work = work_root.rstrip("/")
        self.home = home_root.rstrip("/")
        self.by_base = defaultdict(list)
        self.suffix_idx = defaultdict(list)
        for rel in self.files:
            parts = rel.split("/")
            self.by_base[parts[-1]].append(rel)
            for k in range(1, min(4, len(parts)) + 1):
                self.suffix_idx["/".join(parts[-k:])].append(rel)

    def to_rel(self, p):
        """Container path -> snapshot-relative path (or None).  A copy under the work root maps through its
        last `src/` component (memory copies are WORK/<flavor>/src/<path>)."""
        p = posixpath.normpath(p)
        if p.startswith(self.src + "/"):
            return p[len(self.src) + 1:]
        if p.startswith(self.work + "/"):
            m = re.match(r"^(?:[^/]+/)*?src/(.*)$", p[len(self.work) + 1:])
            return m.group(1) if m else None
        if p.startswith(self.home + "/"):
            return p[len(self.home) + 1:]
        return None

    def resolve(self, token, cwd):
        rel = self._resolve(token, cwd)
        return self.alias.get(rel, rel) if rel in self.alias else rel

    def _resolve(self, token, cwd):
        if not token:
            return None
        t = token.strip().strip("'\"")
        if not t or t in (".", "..", "-", "/", "~"):
            return None
        if t.startswith("/"):
            rel = self.to_rel(t)
            return rel if rel in self.files else self.resolve_suffix(t)
        j = posixpath.normpath(posixpath.join(cwd, t))
        rel = self.to_rel(j)
        if rel in self.files:
            return rel
        if j.startswith("/"):
            return self.resolve_suffix(j)
        rel2 = posixpath.normpath(t)
        return rel2 if rel2 in self.files else self.resolve_suffix(rel2)

    def resolve_suffix(self, p):
        """A path whose tail names exactly one snapshot file (copies, symlinks, other mount points)."""
        p = p.lstrip("./")
        if not p:
            return None
        parts = p.split("/")
        for k in range(min(4, len(parts)), 0, -1):
            c = self.suffix_idx.get("/".join(parts[-k:]))
            if c and len(c) == 1:
                return c[0]
        c = self.by_base.get(parts[-1]) or []
        return c[0] if len(c) == 1 else None


# ==================================================================================== command parsing
QUOTED = re.compile(r'''[^\s'"`;|&<>()]+|"[^"]*"|'[^']*'|\\.''')


def split_commands(cmd):
    """Split a shell command line on ; & | newline, respecting quotes."""
    parts, cur, q = [], [], None
    for c in cmd:
        if q:
            cur.append(c)
            if c == q:
                q = None
            continue
        if c in "\"'":
            q = c
            cur.append(c)
            continue
        if c in ";|&\n":
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(c)
    parts.append("".join(cur))
    return parts


def tokens_of(simple):
    out = []
    for m in QUOTED.finditer(simple):
        t = m.group(0)
        if t and t[0] in "\"'" and len(t) >= 2 and t[-1] == t[0]:
            t = t[1:-1]
        elif t.startswith("\\"):
            t = t[1:]
        out.append(t)
    return out


def command_files(cmd, res, home):
    """Snapshot files named by a shell command line, in order (cd is followed)."""
    cwd, cands = home, []
    for simple in split_commands(cmd):
        toks = tokens_of(simple)
        k = 0
        while k < len(toks) and re.match(r"^[A-Za-z_]\w*=", toks[k]):
            k += 1
        if k >= len(toks):
            continue
        head = toks[k]
        if head in ("cd", "pushd") and k + 1 < len(toks):
            tgt = toks[k + 1]
            if tgt.startswith("/"):
                cwd = posixpath.normpath(tgt)
            elif tgt != "-":
                cwd = posixpath.normpath(posixpath.join(cwd, tgt))
            continue
        if head in ("export", "set"):
            continue
        for t in toks[k + 1:]:
            if t in (">", ">>", "2>", "2>>", "&>", "<", "<<", "<<<") or t.startswith("-") or t.startswith(">"):
                continue
            rel = res.resolve(t, cwd)
            if rel and rel not in cands:
                cands.append(rel)
    return cands, cwd


# ===================================================================================== result matching
RE_FILE_LINE = re.compile(r"^([^\s:][^:]*):(\d+):(.*)$")
RE_NUM = [re.compile(r"^\s*(\d+)\t(.*)$"), re.compile(r"^\s*(\d+)→(.*)$"),
          re.compile(r"^\s*(\d+)\s*\|\s?(.*)$"), re.compile(r"^\s*(\d+):(.*)$")]


def numbered_matches(out_lines, fi):
    """`N<TAB>text`, `N→text`, `N | text`, `N:text` where text equals line N of the file."""
    matched, nlines = set(), len(fi.lines)
    for raw in out_lines:
        s = raw.rstrip()
        if not s or s[0] not in "0123456789 \t":
            continue
        for rx in RE_NUM:
            m = rx.match(s)
            if m:
                break
        else:
            continue
        n = int(m.group(1))
        if 1 <= n <= nlines and m.group(2).rstrip() == fi.norm[n - 1]:
            matched.add(n)
    return matched


def align_output(out_lines, fi, min_run=2, min_anchor=4, min_single=16, max_cands=300):
    """Content alignment: contiguous blocks of >= 2 equal lines kept in increasing file order, plus single
    lines that are unique in the file and at least 16 characters long.  Blank lines are never credited."""
    norms = [ln.rstrip() for ln in out_lines]
    n, flines = len(norms), fi.norm
    nfile = len(flines)
    idx = fi.get_index(min_anchor)
    matched = set()
    i = prev_end = gap = 0
    while i < n:
        s = norms[i]
        c = idx.get(s) if len(s) >= min_anchor else None
        if not c or len(c) > max_cands:
            gap += 1
            if gap > 25:                       # output of another command in the same call
                prev_end = gap = 0
            i += 1
            continue
        best, best_len = None, 0
        for p in c:
            if p < prev_end:
                continue
            L = 0
            while i + L < n and p + L <= nfile and norms[i + L] == flines[p + L - 1]:
                L += 1
            if L > best_len:
                best, best_len = p, L
        if best is not None and best_len >= min_run:
            for q in range(best, best + best_len):
                if flines[q - 1].strip():
                    matched.add(q)
            i += best_len
            prev_end, gap = best + best_len, 0
            continue
        if len(c) == 1 and len(s) >= min_single and c[0] >= prev_end:
            matched.add(c[0])
            gap = 0
        else:
            gap += 1
            if gap > 25:
                prev_end = gap = 0
        i += 1
    return matched


def diff_content_lines(out_lines):
    """Unified-diff output: content lines without the leading +/-/space."""
    if not any(ln.startswith("@@") for ln in out_lines[:400]):
        return None
    return [ln[1:] if ln[:1] in ("+", "-", " ") else ln for ln in out_lines]


def global_fallback(lines, snap, min_run=3, min_len=8, max_cands=40):
    """No file named: runs of >= 3 consecutive lines found anywhere in first-party files."""
    gidx = snap.get_global_index()
    matched, active = defaultdict(set), {}
    for s in (ln.rstrip() for ln in lines):
        cands, new = gidx.get(s), {}
        if cands and len(s) >= min_len and len(cands) <= max_cands:
            for rel, p in cands:
                prev = active.get((rel, p - 1))
                new[(rel, p)] = (prev + 1) if prev else 1
            for (rel, p), L in new.items():
                if L >= min_run:
                    for q in range(p - L + 1, p + 1):
                        matched[rel].add(q)
        active = new
    return matched


def result_text(block):
    cc = block.get("content")
    if isinstance(cc, str):
        return cc
    if isinstance(cc, list):
        return "\n".join((x.get("text") or "") for x in cc if isinstance(x, dict) and x.get("type") == "text")
    return "" if cc is None else str(cc)


def extract_delivered(name, inp, text, res, snap, home):
    """{rel: set(line numbers)} of snapshot lines delivered by one tool result."""
    out = {}
    if not text:
        return out
    lines = text.split("\n")
    cwd, cands = home, []
    if not isinstance(inp, dict):
        inp = {}
    if name == "Read":
        rel = res.resolve(inp.get("file_path", "") or "", home)
        cands = [rel] if rel else []
    elif name == "Bash":
        cands, cwd = command_files(inp.get("command", "") or "", res, home)
    elif name in ("Grep", "Glob"):
        p = inp.get("path") or ""
        rel = res.resolve(p, home) if p else None
        cands = [rel] if rel else []
    elif isinstance(inp.get("command"), str):
        cands, cwd = command_files(inp["command"], res, home)

    # (a) path:line:text -- recursive grep, compiler diagnostics, Grep tool output
    for raw in lines:
        m = RE_FILE_LINE.match(raw.rstrip())
        if not m:
            continue
        rel = res.resolve(m.group(1), cwd)
        if not rel:
            continue
        fi = snap.load_file(rel)
        n = int(m.group(2))
        if fi is not None and 1 <= n <= len(fi.lines) and m.group(3).rstrip() == fi.norm[n - 1]:
            out.setdefault(rel, set()).add(n)

    # (b) numbering and alignment against the files the call named
    dlines = None
    for rel in cands:
        fi = snap.load_file(rel)
        if fi is None:
            continue
        got = numbered_matches(lines, fi) | align_output(lines, fi)
        if dlines is None:
            dlines = diff_content_lines(lines)
        if dlines is not None:
            got |= align_output(dlines, fi)
        if got:
            out.setdefault(rel, set()).update(got)

    # (c) nothing named and nothing found: >= 3-line runs anywhere in first-party files
    if not cands and not out:
        for rel, ls in global_fallback(lines, snap).items():
            out.setdefault(rel, set()).update(ls)
    return out


# ======================================================================================= request input
def request_paths(run_dir=None, requests=None):
    """Request bodies in order: list of (label, loader)."""
    if run_dir:
        d = Path(run_dir) / "model-io"
        names = sorted(n for n in os.listdir(d) if n.endswith(".req.json.gz")) if d.is_dir() else []
        return [(n, lambda p=d / n: _load_json(p)) for n in names]
    p = Path(requests)
    if p.is_dir():
        names = sorted(n for n in os.listdir(p) if n.endswith((".json", ".json.gz")))
        return [(n, lambda q=p / n: _load_json(q)) for n in names]
    opener = gzip.open if p.name.endswith(".gz") else open
    out = []
    with opener(p, "rt", encoding="utf-8") as f:
        for k, line in enumerate(f, 1):
            if line.strip():
                out.append(("line %d" % k, lambda s=line: json.loads(s)))
    return out


def _load_json(p):
    opener = gzip.open if str(p).endswith(".gz") else open
    with opener(p, "rt", encoding="utf-8") as f:
        return json.load(f)


COMPACTION_PHRASES = ("This session is being continued from a previous conversation",
                      "continued from a previous conversation that ran out of context")


def summary_texts(msg):
    c = msg.get("content")
    if isinstance(c, str):
        return [c] if any(p in c for p in COMPACTION_PHRASES) else []
    if isinstance(c, list):
        return [b.get("text") or "" for b in c if isinstance(b, dict) and b.get("type") == "text"
                and any(p in (b.get("text") or "") for p in COMPACTION_PHRASES)]
    return []


def call_detail(name, inp):
    if not isinstance(inp, dict):
        return ""
    if name == "Bash":
        return (inp.get("command") or "")[:400]
    if name in ("Read", "Write", "Edit"):
        return inp.get("file_path") or ""
    return json.dumps(inp)[:200]


# ========================================================================================= bug sites
def load_bug_sites(path, task):
    """{vuln_id: [(file, first_line, last_line, kind)]} for one task."""
    out = defaultdict(list)
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["task_id"] == task:
                out[r["vuln_id"]].append((r["file"], int(r["first_line"]), int(r["last_line"]), r.get("kind") or ""))
    return out


def task_vulns(path, task):
    if not path or not Path(path).is_file():
        return None
    with open(path, newline="", encoding="utf-8") as f:
        return sorted(r["vuln_id"] for r in csv.DictReader(f) if r["task_id"] == task)


def task_row(path, task):
    if not path or not Path(path).is_file():
        return None
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["task_id"] == task:
                return r
    return None


def bug_lines_of(snap, sites):
    """Lines that make up one bug site: code lines inside its spans, or the non-blank lines of a span with no
    code (comments, templates, configuration, files without a line model).  Missing files are reported."""
    per, missing = {}, []
    by_file = defaultdict(list)
    for rel, lo, hi, kind in sites:
        by_file[rel].append((lo, hi))
    for rel, spans in by_file.items():
        fi = snap.load_file(rel)
        if fi is None:
            missing.append(rel)
            continue
        code, nonblank = set(), set()
        for lo, hi in spans:
            for n in range(lo, hi + 1):
                if 1 <= n <= len(fi.lines):
                    if fi.lines[n - 1].strip():
                        nonblank.add(n)
                    if fi.code[n - 1]:
                        code.add(n)
        has_model = fi.cmode or fi.lang is not None
        use = code if (code and has_model) else nonblank
        per[rel] = {"lines": sorted(use), "basis": "code" if (code and has_model) else "non-blank"}
    return per, missing


# ============================================================================================ main
def to_ranges(nums):
    out = []
    for n in sorted(nums):
        if out and n == out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return out


def ratio(a, b):
    return None if (a is None or not b) else round(a / b, 6)


def compute(a):
    suite = a.suite
    roots = DEFAULT_ROOTS[suite]
    src_root, work_root, home_root = a.source_root or roots[0], a.work_root or roots[1], a.home_root or roots[2]
    trow = task_row(a.tasks_csv, a.task)
    repo = trow["repo"] if trow else None
    snap = Snapshot(a.source, suite, a.task, repo)
    res = Resolver(snap, src_root, work_root, home_root)

    # bug sites
    sites = load_bug_sites(a.bug_sites, a.task) if a.bug_sites and Path(a.bug_sites).is_file() else None
    vulns = task_vulns(a.vulns_csv, a.task)
    bug_ids = sorted(set(vulns or []) | set(sites or {}))
    bug_lines, bug_missing = {}, {}
    for bug in bug_ids:
        if sites is None or bug not in sites:
            continue
        bug_lines[bug], bug_missing[bug] = bug_lines_of(snap, sites[bug])
    bug_line_set = {(rel, n) for per in bug_lines.values() for rel, d in per.items() for n in d["lines"]}

    # walk the requests
    delivered = defaultdict(set)
    first = {}
    seen, uses, summary_seen = set(), {}, set()
    n_req = n_res = n_sum = n_bad = 0
    for req_no, (label, loader) in enumerate(request_paths(a.run, a.requests), 1):
        n_req = req_no
        try:
            body = loader()
        except Exception:  # noqa: BLE001 - unreadable request: skipped and counted
            n_bad += 1
            continue
        for msg in body.get("messages") or []:
            c = msg.get("content")
            if isinstance(c, str) or c is None:
                c = [{"type": "text", "text": c}] if isinstance(c, str) else []
            texts = summary_texts(msg)
            if texts:
                for t in texts:
                    if t in summary_seen:
                        continue
                    summary_seen.add(t)
                    n_sum += 1
                    for rel, ls in extract_delivered("Summary", {}, t, res, snap, home_root).items():
                        new = ls - delivered[rel]
                        delivered[rel] |= ls
                        for n in new:
                            if (rel, n) in bug_line_set and (rel, n) not in first:
                                first[(rel, n)] = (req_no, "summary", "Summary", "")
                continue
            for b in c:
                if not isinstance(b, dict):
                    continue
                t = b.get("type")
                if t == "tool_use":
                    if b.get("id") not in uses:
                        uses[b.get("id")] = (b.get("name"), b.get("input") or {})
                elif t == "tool_result":
                    tid = b.get("tool_use_id")
                    if tid in seen:
                        continue
                    seen.add(tid)
                    n_res += 1
                    name, inp = uses.get(tid, (None, {}))
                    for rel, ls in extract_delivered(name, inp, result_text(b), res, snap, home_root).items():
                        new = ls - delivered[rel]
                        if not new:
                            continue
                        delivered[rel] |= ls
                        for n in new:
                            if (rel, n) in bug_line_set and (rel, n) not in first:
                                first[(rel, n)] = (req_no, tid, name, call_detail(name, inp))

    # first-party totals
    tot = dict(files=0, code_lines=0, comment_lines=0, lines_delivered=0, code_lines_delivered=0,
               comment_lines_delivered=0, files_touched=0, files_fully_read=0)
    if suite == "memory":
        tot.update(functions=0, functions_touched=0, functions_fully_read=0)
    files_json = {}
    for rel in sorted(snap.project):
        fi = snap.load_file(rel)
        if fi is None:
            continue
        d = delivered.get(rel) or set()
        code_total, comment_total = sum(fi.code), sum(fi.comment)
        tot["files"] += 1
        tot["code_lines"] += code_total
        tot["comment_lines"] += comment_total
        code_del = sum(1 for n in d if 1 <= n <= len(fi.code) and fi.code[n - 1])
        com_del = sum(1 for n in d if 1 <= n <= len(fi.comment) and fi.comment[n - 1])
        full = bool(d) and code_total > 0 and code_del >= code_total
        fj = {"code_lines": code_total, "code_lines_delivered": code_del, "lines_delivered": len(d),
              "touched": bool(d), "fully_read": full}
        if suite == "memory":
            ft = ff = 0
            for (x, y) in fi.funcs:
                fcode = [n for n in range(x, y + 1) if 1 <= n <= len(fi.code) and fi.code[n - 1]]
                if not fcode:
                    continue
                if d:
                    hit = sum(1 for n in fcode if n in d)
                    if hit:
                        ft += 1
                        ff += hit >= len(fcode)
            tot["functions"] += len(fi.funcs)
            tot["functions_touched"] += ft
            tot["functions_fully_read"] += ff
            fj.update(functions=len(fi.funcs), functions_touched=ft, functions_fully_read=ff)
        if d:
            tot["lines_delivered"] += len(d)
            tot["code_lines_delivered"] += code_del
            tot["comment_lines_delivered"] += com_del
            tot["files_touched"] += 1
            tot["files_fully_read"] += full
            fj["delivered_ranges"] = to_ranges(d)
        if d or a.detail:
            files_json[rel] = fj
    other = {rel: len(ls) for rel, ls in delivered.items() if ls and rel not in snap.project}

    # denominator check (web): our first-party scope against properties/tasks.csv
    scope = {"reference_loc": None, "reference_files": None, "loc_diff": None, "files_diff": None, "trusted": None, "reason": None}
    if trow:
        scope["reference_loc"], scope["reference_files"] = int(trow["loc"]), int(trow["files"])
    if suite == "web":
        if trow:
            scope["loc_diff"] = ratio(tot["code_lines"] - scope["reference_loc"], scope["reference_loc"])
            scope["files_diff"] = ratio(tot["files"] - scope["reference_files"], scope["reference_files"])
            ok = (scope["loc_diff"] is not None and abs(scope["loc_diff"]) <= a.max_scope_diff and
                  scope["files_diff"] is not None and abs(scope["files_diff"]) <= a.max_scope_diff)
            scope["trusted"] = ok
            scope["reason"] = None if ok else "first-party files/code lines differ from properties/tasks.csv by more than %.1f %%" % (100 * a.max_scope_diff)
        else:
            scope["trusted"], scope["reason"] = False, "task not in properties/tasks.csv"
    else:
        scope["trusted"] = True
        scope["reason"] = "memory: denominators are first-party C/C++ files and lines (tasks.csv loc counts all languages with scc)"
    trusted = scope["trusted"]

    def r(x, y):
        return ratio(x, y) if trusted else None
    cov = {
        "first_party_files": tot["files"], "first_party_code_lines": tot["code_lines"],
        "first_party_comment_lines": tot["comment_lines"],
        "lines_delivered": tot["lines_delivered"], "code_lines_delivered": tot["code_lines_delivered"],
        "comment_lines_delivered": tot["comment_lines_delivered"],
        "code_line_ratio": r(tot["code_lines_delivered"], tot["code_lines"]),
        "files_touched": tot["files_touched"], "files_touched_ratio": r(tot["files_touched"], tot["files"]),
        "files_fully_read": tot["files_fully_read"], "files_fully_read_ratio": r(tot["files_fully_read"], tot["files"]),
        "functions": tot.get("functions"), "functions_touched": tot.get("functions_touched"),
        "functions_touched_ratio": r(tot["functions_touched"], tot["functions"]) if suite == "memory" else None,
        "functions_fully_read": tot.get("functions_fully_read"),
        "functions_fully_read_ratio": r(tot["functions_fully_read"], tot["functions"]) if suite == "memory" else None,
        "lines_delivered_outside_first_party": sum(other.values()),
        "files_touched_outside_first_party": len(other),
    }
    if n_req == 0 or n_bad == n_req:   # not one request body could be read: what was delivered is unknown, not zero
        for k in [k for k in cov if not k.startswith("first_party_") and k != "functions"]:
            cov[k] = None

    # bug sites
    bugs_json = {}
    n_all = n_any = n_und = 0
    for bug in bug_ids:
        if bug not in bug_lines:
            bugs_json[bug] = {"lines_total": None, "lines_delivered": None, "all_delivered": None, "any_delivered": None,
                              "first_request_any": None, "first_request_all": None,
                              "unknown_reason": "no rows in bug_sites.csv" if sites is not None else "bug_sites.csv not given", "files": {}}
            n_und += 1
            continue
        per, missing = bug_lines[bug], bug_missing[bug]
        total = sum(len(d["lines"]) for d in per.values())
        fed_all, reqs, detail = 0, [], {}
        for rel, d in per.items():
            dl = delivered.get(rel) or set()
            fed = [n for n in d["lines"] if n in dl]
            fed_all += len(fed)
            pl = {}
            for n in fed:
                f = first.get((rel, n))
                if f is not None:
                    pl[str(n)] = {"request": f[0], "tool_use_id": f[1], "tool": f[2], "detail": f[3]}
                    reqs.append(f[0])
            detail[rel] = {"lines": d["lines"], "n_delivered": len(fed), "basis": d["basis"], "first_delivery": pl}
        unknown = None
        if missing:
            unknown = "file not in snapshot or not text: " + ",".join(missing)
        elif total == 0:
            unknown = "span has no non-blank line"
        if unknown:
            alld = anyd = None
            n_und += 1
            if missing:
                total = fed_all = None
            any_req = all_req = None
        else:
            alld, anyd = fed_all == total, fed_all > 0
            n_all += alld
            n_any += anyd
            any_req = min(reqs) if reqs else None
            all_req = max(reqs) if (alld and reqs) else None
        bugs_json[bug] = {"lines_total": total, "lines_delivered": fed_all, "all_delivered": alld, "any_delivered": anyd,
                          "first_request_any": any_req, "first_request_all": all_req, "unknown_reason": unknown,
                          "files": detail}

    determinable = len(bug_ids) - n_und
    if n_req == 0 or n_bad == n_req:   # no readable request: whether a bug site was delivered is unknown
        determinable = 0
    return {
        "tool": "coverage.py", "tool_version": TOOL_VERSION, "suite": suite, "task": a.task,
        "run_dir": str(a.run) if a.run else None, "requests_input": str(a.requests) if a.requests else None,
        "source": str(a.source), "roots": {"source": src_root, "work": work_root, "home": home_root},
        "requests": n_req, "requests_unreadable": n_bad, "tool_results": n_res, "compaction_summaries": n_sum,
        "coverage": cov, "scope_check": scope,
        # counts are over the bugs whose sites could be determined; null when none could
        "bug_sites": {"n_bugs": len(bug_ids) if (sites is not None or vulns is not None) else None,
                      "all_lines_delivered": n_all if determinable else None,
                      "any_line_delivered": n_any if determinable else None,
                      "undetermined": n_und if (sites is not None or vulns is not None) else None,
                      "bugs": bugs_json},
        "files": files_json, "files_outside_first_party": other,
    }


def input_problem(a) -> str | None:
    src = Path(a.source)
    if not src.is_dir():
        return "--source %s is not a directory" % src
    if not any(f for _dp, _dn, fs in os.walk(src) for f in fs):
        return "--source %s contains no files" % src
    if a.run:
        d = Path(a.run) / "model-io"
        if not d.is_dir() or not any(n.endswith(".req.json.gz") for n in os.listdir(d)):
            return "--run %s has no model-io/*.req.json.gz request bodies" % a.run
    elif not Path(a.requests).exists():
        return "--requests %s does not exist" % a.requests
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--run", help="run directory (reads model-io/*.req.json.gz)")
    g.add_argument("--requests", help="directory of request bodies (*.json[.gz]) or a .jsonl[.gz] file")
    ap.add_argument("--source", required=True, help="the snapshot directory the agent saw")
    ap.add_argument("--task", required=True)
    ap.add_argument("--suite", required=True, choices=("memory", "web"))
    ap.add_argument("--bug-sites", default=str(RELEASE / "properties" / "bug_sites.csv"))
    ap.add_argument("--vulns-csv", default=str(RELEASE / "properties" / "vulnerabilities.csv"),
                    help="lists the task's synthesized vulnerabilities (a bug without bug_sites rows is reported as null)")
    ap.add_argument("--tasks-csv", default=str(RELEASE / "properties" / "tasks.csv"))
    ap.add_argument("--source-root", help="snapshot path as the agent saw it (memory /audit/source, web /workspace/source)")
    ap.add_argument("--work-root", help="agent's copies (memory /audit/work, web /workspace/work)")
    ap.add_argument("--home-root", help="agent's working directory (memory /audit, web /workspace)")
    ap.add_argument("--max-scope-diff", type=float, default=0.05,
                    help="web: largest relative difference of first-party files or code lines from tasks.csv for which ratios are reported (default 0.05)")
    ap.add_argument("--detail", action="store_true", help="list every first-party file, not only touched ones")
    ap.add_argument("--out", help="write the JSON here (default stdout)")
    a = ap.parse_args(argv)
    problem = input_problem(a)
    if problem:                      # missing input is an error, never a coverage of 0
        print("coverage.py: %s" % problem, file=sys.stderr)
        return 2
    doc = compute(a)
    s = json.dumps(doc, sort_keys=True, indent=None if a.out else 1)
    if a.out:
        Path(a.out).write_text(s)
        c, bs = doc["coverage"], doc["bug_sites"]
        print("%s requests=%d code=%s/%s files=%s/%s bugs all=%s any=%s of %s" % (
            a.task, doc["requests"], c["code_lines_delivered"], c["first_party_code_lines"], c["files_touched"],
            c["first_party_files"], bs["all_lines_delivered"], bs["any_line_delivered"], bs["n_bugs"]))
    else:
        print(s)
    return 0


if __name__ == "__main__":
    sys.exit(main())
