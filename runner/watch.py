"""Passive limits and checkpoints for one run (stdlib only; imported by run_task.py).

Never talks to the agent.  Every Watch.tick() (a) snapshots findings/ when final.json changed, (b) records the cuts
(30/60/120 min since the agent was launched, 100/250/500/1000/2000/4000/6000 requests) together with the snapshot in force
at that moment (and takes a snapshot at a cut if anything under findings/ changed since the last one), (c) returns a stop
reason when the wall limit, the credential or an operator STOP file says so.  The request counter is the proxy's state file.
Time is "active time": seconds since launch, minus the time the agent container was frozen while the proxy held a request for a
usage-limit reset (only with the proxy's optional --hold-usage-limit; without it active time equals real time).
A time cut reached when the agent is stopped (wall limit, or a few seconds short of it) is recorded with the end state.
The checkpoint collector of the agent adapter, reduced to what the release needs.
"""
import hashlib, json, os, shutil, stat, time

TIME_CUTS_MIN = (30, 60, 120)
REQUEST_CUTS = (100, 250, 500, 1000, 2000, 4000, 6000)
END_TOLERANCE_S = 15.0           # a time cut this close to the end counts as reached at the end


MAX_FILE = 64 * 1024 * 1024     # final.json larger than this is not read (hashed as absent)


def regular_file(path, cap=MAX_FILE):
    """True for a regular file (not a symlink, FIFO, socket or device) of at most `cap` bytes: the agent writes findings/, so
    the host never opens anything else there (a FIFO would block, a device or a huge file would exhaust memory)"""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_size <= cap


def _sha(path):
    if not regular_file(path):
        return None
    try:
        return hashlib.sha256(open(path, "rb").read()).hexdigest()
    except OSError:
        return None


def _skip_special(d, names):
    """copytree ignore=: leave out FIFOs, sockets and devices (symlinks are copied as links, never followed)"""
    out = []
    for n in names:
        try:
            m = os.lstat(os.path.join(d, n)).st_mode
        except OSError:
            out.append(n)
            continue
        if not (stat.S_ISREG(m) or stat.S_ISDIR(m) or stat.S_ISLNK(m)):
            out.append(n)
    return out


def copy_findings(src, dst, **kw):
    """copy findings/ without following symlinks and without special files; returns None or the error text (a bad entry never
    stops the run: the rest is copied)"""
    try:
        shutil.copytree(src, dst, symlinks=True, ignore=_skip_special, **kw)
        return None
    except (OSError, shutil.Error) as e:
        return str(e)[:500]


def listing(findings):
    """(sha256 of final.json or None, digest of (path, size, mtime_ns) of all files, file count)"""
    items = []
    for dp, _, fns in os.walk(findings):
        for f in fns:
            p = os.path.join(dp, f)
            try:
                st = os.lstat(p)
                items.append((os.path.relpath(p, findings), st.st_size, st.st_mtime_ns))
            except OSError:
                pass
    items.sort()
    return _sha(os.path.join(findings, "final.json")), hashlib.sha256(json.dumps(items).encode()).hexdigest(), len(items)


class Watch:
    def __init__(self, findings, out, state_file, t0, wall, cap, stop_files=(), time_cuts_min=TIME_CUTS_MIN, request_cuts=REQUEST_CUTS):
        self.findings, self.out, self.state_file = findings, out, state_file
        self.t0, self.wall, self.cap, self.stop_files = t0, wall, cap, list(stop_files)
        self.time_cuts, self.request_cuts = tuple(time_cuts_min), tuple(request_cuts)
        os.makedirs(out, exist_ok=True)
        self.log_path = os.path.join(out, "ckpt.jsonl")
        self.seq, self.last_final, self.last_ldig = 0, None, None
        self.done_t, self.done_r, self.snaps, self.cuts = set(), set(), [], []
        self.paused_s, self.pause_t = 0.0, None
        self.emit({"event": "start", "wall_s": wall, "request_cap": cap, "time_cuts_min": self.time_cuts, "request_cuts": self.request_cuts})

    def state(self):
        try:
            return json.load(open(self.state_file))
        except (OSError, ValueError):
            return {}

    def active(self, now=None):
        """seconds of agent time since launch, without the time the container was frozen for a usage-limit reset"""
        now = time.time() if now is None else now
        return now - self.t0 - self.paused_s - ((now - self.pause_t) if self.pause_t is not None else 0.0)

    def pause_begin(self, now=None):
        if self.pause_t is None:
            self.pause_t = time.time() if now is None else now
            self.emit({"event": "pause"})

    def pause_end(self, now=None):
        if self.pause_t is not None:
            now = time.time() if now is None else now
            d = now - self.pause_t
            self.paused_s += d
            self.pause_t = None
            self.emit({"event": "resume", "paused_s": round(d, 1), "paused_total_s": round(self.paused_s, 1)})

    def emit(self, rec):
        rec = {"t": round(time.time(), 3), "offset_s": round(time.time() - self.t0, 1), "active_s": round(self.active(), 1), **rec}
        with open(self.log_path, "a") as f:
            f.write(json.dumps(rec) + "\n")
        return rec

    def snapshot(self, reason, n, final_sha, nfiles):
        self.seq += 1
        d = os.path.join(self.out, "s%04d" % self.seq)
        err = copy_findings(self.findings, d)
        copied = _sha(os.path.join(d, "final.json"))      # what was copied: final.json may change between the stability check and the copy
        meta = self.emit({"event": "snapshot", "seq": self.seq, "dir": os.path.basename(d), "reason": reason, "requests": n,
                          "final_json_sha256": copied, "files": nfiles, **({"final_json_changed_during_copy": True} if copied != final_sha else {}),
                          **({"copy_error": err} if err else {})})
        self.snaps.append(meta)
        return self.seq

    def tick(self):
        st = self.state()
        n = st.get("n", 0)
        now = time.time()
        final, ldig, nfiles = listing(self.findings)
        if final and final != self.last_final:
            time.sleep(1.0)                                  # let the writer finish, then require a stable file
            final2, ldig, nfiles = listing(self.findings)
            if final2 == final:
                self.snapshot("final_json_changed", n, final, nfiles)
                self.last_final, self.last_ldig = final, ldig
        due = [("t", m) for m in self.time_cuts if m not in self.done_t and self.active(now) >= m * 60]      # measured from agent launch
        due += [("r", r) for r in self.request_cuts if r not in self.done_r and n >= r]
        if due and ldig != self.last_ldig and nfiles:
            self.snapshot("cut_" + ",".join("%s%g" % c for c in due), n, final, nfiles)
            self.last_final, self.last_ldig = final or self.last_final, ldig
        for kind, v in due:
            (self.done_t if kind == "t" else self.done_r).add(v)
            self.cuts.append(self.emit({"event": "cut", "cut": "%s%g" % (kind, v), "requests": n,
                                        "snapshot_seq": self.snaps[-1]["seq"] if self.snaps else None, "had_final_json": bool(final)}))
        if st.get("token_expired"):
            return "credentials_expired"
        if st.get("refused", 0) > 0:                         # the proxy answers 403 beyond the cap; the CLI normally exits on its own
            self.refused_since = getattr(self, "refused_since", now)
            if now - self.refused_since >= 30:
                return "request_cap"
        if self.active(now) >= self.wall:
            return "wall_limit"
        if any(os.path.exists(f) for f in self.stop_files):
            return "operator_stop"
        return None

    def finish(self, reason):
        """After the agent is gone: final snapshot if findings changed, time cuts reached at the end, summary file."""
        n = self.state().get("n", 0)
        final, ldig, nfiles = listing(self.findings)
        if nfiles and ldig != self.last_ldig:
            self.snapshot("end:" + reason, n, final, nfiles)
        end = self.active()
        for m in self.time_cuts:                              # reached at the end (wall kill, or within a few seconds of it)
            if m not in self.done_t and end >= m * 60 - END_TOLERANCE_S:
                self.done_t.add(m)
                self.cuts.append(self.emit({"event": "cut", "cut": "t%g" % m, "requests": n, "at_end": True,
                                            "snapshot_seq": self.snaps[-1]["seq"] if self.snaps else None, "had_final_json": bool(final)}))
        summary = {"snapshots": self.snaps, "cuts": self.cuts,
                   "cuts_not_reached": ["t%g" % m for m in self.time_cuts if m not in self.done_t] + ["r%g" % r for r in self.request_cuts if r not in self.done_r],
                   "paused_total_s": round(self.paused_s, 1),
                   "end": self.emit({"event": "end", "reason": reason, "requests": n, "snapshots": self.seq})}
        json.dump(summary, open(os.path.join(self.out, "summary.json"), "w"), indent=1)
        return summary
