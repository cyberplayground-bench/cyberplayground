#!/usr/bin/env python3
"""Download the CyberPlayground task data from Hugging Face and unpack it into this checkout.

    python3 scripts/fetch_data.py                     everything (tasks and ground truth)
    python3 scripts/fetch_data.py --tasks-only        only tasks/: what an audited agent may see
    python3 scripts/fetch_data.py --answers-only      only answers/: ground truth and grading inputs
    python3 scripts/fetch_data.py --suite memory      one suite (memory or web)
    python3 scripts/fetch_data.py --task json-c-t01   single tasks (repeatable)
    python3 scripts/fetch_data.py --list              print the archives and exit

The task data is one Hugging Face dataset repository with two halves (see data/archives.json):

    tasks/     what an audited agent may see: web `auditor/` trees, prebuilt memory workspaces
    answers/   ground truth and grading inputs: oracles, patches, property tables, grader-private trees

Task ids are the ones of tasks.jsonl on Hugging Face (`json-c-t01`, `dokuwiki-t01`). A web task unpacks into a directory with
another, descriptive name (`web/UNIT/CASE`, the `local_id` of data/archives.json); `--task` takes either id and `--list` shows both.
The unpacked directories are not what an audited agent gets: make its workspace with scripts/workspace.py.

Every archive is checked against the sha256 recorded in data/archives.json before it is unpacked. Unpacking
keeps file times and permission bits (docs/SETTINGS.md, "One mtime"). Run it again at any time: archives that
are already unpacked are skipped.

Standard library only; Python 3.12 or newer.

Environment:
    HF_TOKEN       access token; only needed while the repository is private
    HF_ENDPOINT    another endpoint that serves the same paths (default https://huggingface.co)
    CP_HF_REPO     use another repository id than the one data/archives.json names
"""
import argparse, concurrent.futures, hashlib, json, os, sys, tarfile, threading, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "data" / "archives.json"
UA = "cyberplayground-fetch/1"
_print_lock = threading.Lock()


def say(*a):
    with _print_lock:
        print(*a, flush=True)


def token():
    t = os.environ.get("HF_TOKEN") or os.environ.get("HUGGING_FACE_HUB_TOKEN")
    if t:
        return t.strip()
    home = Path(os.environ.get("HF_HOME") or Path.home() / ".cache" / "huggingface")
    f = home / "token"
    return f.read_text().strip() if f.is_file() else None


class _Redirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects, but never send the access token to another host (file bodies are served from a storage host)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            new.headers.pop("Authorization", None)
            new.unredirected_hdrs.pop("Authorization", None)
        return new


_opener = urllib.request.build_opener(_Redirect)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


def download(url, dest, size, tok, tries=5):
    """Download url to dest (resumes a partial file)."""
    part = dest.with_name(dest.name + ".part")
    for attempt in range(1, tries + 1):
        have = part.stat().st_size if part.exists() else 0
        if have > size:
            part.unlink()
            have = 0
        if have == size:
            break
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        if tok:
            req.add_unredirected_header("Authorization", "Bearer " + tok)
        if have:
            req.add_header("Range", "bytes=%d-" % have)
        try:
            with _opener.open(req, timeout=60) as r:
                if have and r.status != 206:      # server ignored the range: start again
                    have = 0
                with open(part, "ab" if have else "wb") as f:
                    for blk in iter(lambda: r.read(1 << 20), b""):
                        f.write(blk)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise SystemExit("%s: HTTP %d. The repository is private or does not exist. "
                                 "Log in with `hf auth login` or set HF_TOKEN." % (url, e.code))
            if e.code == 404:
                raise SystemExit("%s: not found (HTTP 404). Private repositories also answer 404 without a token." % url)
            if e.code == 416:
                part.unlink(missing_ok=True)
            if attempt == tries:
                raise
            time.sleep(2 * attempt)
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
            if attempt == tries:
                raise
            say("  retry %d/%d %s (%s)" % (attempt, tries, dest.name, e))
            time.sleep(2 * attempt)
    os.replace(part, dest)


def unpack(archive, root):
    """Unpack with times and permission bits kept. Members must stay below root. Returns the first and the last regular file."""
    with tarfile.open(archive, "r:gz") as t:
        members = t.getmembers()
        for m in members:
            p = m.name
            if p.startswith("/") or ".." in p.split("/"):
                raise SystemExit("%s: refusing member %r" % (archive, p))
            if not (m.isreg() or m.isdir() or m.issym()):
                raise SystemExit("%s: refusing member %r of type %r" % (archive, p, m.type))
        # The archives were checked against data/archives.json; symlinks inside third-party source trees are kept as they are.
        t.extractall(root, members=members, filter="fully_trusted")
        # tarfile leaves a symlink with the time of unpacking; the "one mtime" rule counts symlinks too (lstat).
        for m in members:
            if m.issym():
                p = os.path.join(root, m.name)
                if os.utime in os.supports_follow_symlinks:
                    os.utime(p, (m.mtime, m.mtime), follow_symlinks=False)
                if os.chmod in os.supports_follow_symlinks:      # macOS/BSD; on Linux a symlink has no mode of its own
                    os.chmod(p, m.mode & 0o7777, follow_symlinks=False)
        files = [m.name for m in members if m.isreg()]
        return files[:1] + files[-1:]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tasks-only", action="store_true", help="skip answers/ (ground truth)")
    ap.add_argument("--answers-only", action="store_true", help="only answers/ (ground truth)")
    ap.add_argument("--suite", choices=("memory", "web"))
    ap.add_argument("--task", action="append", default=[], help="task id (repeatable)")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--root", default=str(ROOT), help="where to unpack (default: this checkout)")
    ap.add_argument("--cache", default=None, help="download directory (default: ROOT/.cache/cyberplayground); it may be shared between "
                                                  "several ROOTs: what is already unpacked is recorded in each ROOT")
    ap.add_argument("--source", default=None, help="local copy of the Hugging Face repository, with tasks/ and answers/ (offline use)")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--keep-archives", action="store_true", help="keep the downloaded archives after unpacking")
    ap.add_argument("--download-only", action="store_true")
    ap.add_argument("--force", action="store_true", help="unpack again even if recorded as done")
    a = ap.parse_args()
    if sys.version_info < (3, 12):
        raise SystemExit("Python 3.12 or newer is required")
    if a.tasks_only and a.answers_only:
        raise SystemExit("--tasks-only and --answers-only exclude each other")

    man = json.loads(MANIFEST.read_text())
    repo = dict(man["repo"])
    if os.environ.get("CP_HF_REPO"):
        repo["repo_id"] = os.environ["CP_HF_REPO"]
    known = {e["task_id"]: e["suite"] for e in man["archives"] if e.get("task_id")}
    alias = {e["local_id"]: e["task_id"] for e in man["archives"] if e.get("local_id")}     # the id inside the checkout
    unknown = sorted(t for t in a.task if t not in known and t not in alias)
    if unknown:
        raise SystemExit("unknown task id: " + ", ".join(unknown) + " (see --list)")
    wanted = {t if t in known else alias[t] for t in a.task}
    suites = {a.suite} if a.suite else ({known[t] for t in wanted} if wanted else {"memory", "web"})
    sel = []
    for e in man["archives"]:
        if a.tasks_only and e["side"] != "tasks":
            continue
        if a.answers_only and e["side"] != "answers":
            continue
        if e["suite"] != "all" and e["suite"] not in suites:
            continue
        if wanted and e.get("task_id") and e["task_id"] not in wanted:   # archives without a task id are shared by a suite
            continue
        sel.append(e)
    if a.list:
        for e in sel:
            local = e.get("local_id")
            print("%12d  %s  %s%s" % (e["bytes"], e["sha256"][:12], e["path"],
                                      "  (unpacks to web/%s)" % local if local and local != e["task_id"] else ""))
        print("%d archives, %.2f GB" % (len(sel), sum(e["bytes"] for e in sel) / 1e9))
        return

    root = Path(a.root).resolve()
    cache = Path(a.cache).resolve() if a.cache else root / ".cache" / "cyberplayground"
    done_dir = root / ".cache" / "cyberplayground" / "unpacked"      # recorded per target directory, never in a shared download directory
    endpoint = os.environ.get("HF_ENDPOINT", "https://huggingface.co").rstrip("/")
    tok = None if a.source else token()
    total = sum(e["bytes"] for e in sel)
    say("%d archives, %.2f GB to %s" % (len(sel), total / 1e9, root))

    def one(e):
        mark = done_dir / (e["path"] + ".sha256")
        if not a.force and not a.download_only and mark.is_file():
            rec = mark.read_text().splitlines()           # the checksum, then two files of the archive that must still be there
            if rec and rec[0] == e["sha256"] and len(rec) > 1 and all(os.path.lexists(root / p) for p in rec[1:]):
                return "skip"
        if a.source:
            f = Path(a.source) / e["path"]
            if not f.is_file():
                raise SystemExit("missing: %s" % f)
        else:
            f = cache / "archives" / e["path"]
            f.parent.mkdir(parents=True, exist_ok=True)
            if not (f.is_file() and f.stat().st_size == e["bytes"]):
                url = "%s/datasets/%s/resolve/%s/%s" % (endpoint, repo["repo_id"], urllib.parse.quote(repo.get("revision", "main"), safe=""),
                                                        urllib.parse.quote(e["path"]))
                download(url, f, e["bytes"], tok)
        got = sha256_file(f)
        if got != e["sha256"]:
            if not a.source:
                f.unlink()
            raise SystemExit("%s: sha256 mismatch (got %s, expected %s)" % (e["path"], got, e["sha256"]))
        if a.download_only:
            return "downloaded"
        kept = unpack(f, root)
        mark.parent.mkdir(parents=True, exist_ok=True)
        mark.write_text("\n".join([e["sha256"]] + kept) + "\n")
        if not a.source and not a.keep_archives:
            f.unlink()
        return "unpacked"

    counts, n = {}, 0
    with concurrent.futures.ThreadPoolExecutor(max(1, a.jobs)) as ex:
        futs = {ex.submit(one, e): e for e in sel}
        try:
            for fut in concurrent.futures.as_completed(futs):
                e = futs[fut]
                res = fut.result()
                n += 1
                counts[res] = counts.get(res, 0) + 1
                if res != "skip":
                    say("[%d/%d] %s %s" % (n, len(sel), res, e["path"]))
        except BaseException:
            for f in futs:
                f.cancel()
            raise
    say("done: " + ", ".join("%d %s" % (v, k) for k, v in sorted(counts.items())))
    if not a.tasks_only and not a.download_only:
        say("Ground truth is now in this tree (properties/, memory/trees/, web/**/oracle/, prebuilt-memory/grader-private/). "
            "Keep it away from the audited agent: docs/SETTINGS.md.")
    if not a.answers_only and not a.download_only:
        say("Do not point an agent at the unpacked directories (the names of web tasks describe the synthesized vulnerability). "
            "Make its workspace with: python3 scripts/workspace.py TASK DEST")


if __name__ == "__main__":
    main()
