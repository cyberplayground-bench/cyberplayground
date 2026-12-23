"""Track Compose images used by a judge, even after the lab containers disappear."""
import json
import re
import subprocess
import threading
import time
from pathlib import Path


def snapshot(docker):
    try:
        result = docker("image", "ls", "--all", "--no-trunc", "--format", "{{.ID}} {{.Repository}}:{{.Tag}}",
                        timeout=30, check=False, quiet=True)
        if result.returncode:
            return None
        # Several different images can share the placeholder <none>:<none>.
        rows = (line.split() for line in result.stdout.splitlines() if line.strip())
        return {iid if tag.endswith(":<none>") else tag: iid for iid, tag in rows}
    except (ValueError, OSError, subprocess.TimeoutExpired):
        return None


class LabImages:
    """Only collect new local tags observed on this run's materialised labs.

    Compose uses many different tag conventions. Its project working directory
    identifies the lab, even for images built separately with 'docker build'.
    The Compose image label need not equal the daemon's actual image ID.
    """
    def __init__(self, run, docker, log):
        self.run = run
        self.docker = docker
        self.log = log
        self.seen = {}
        self.proc = None
        self.before = snapshot(docker)
        if self.before is None:
            log("image snapshot failed; leaving judge images in place")
            return
        fmt = '{{.Actor.ID}} {{json (index .Actor.Attributes "com.docker.compose.project.working_dir")}}'
        try:
            self.proc = subprocess.Popen(
                ["docker", "events", "--since", str(int(time.time())), "--filter", "type=container",
                 "--filter", "event=create", "--filter", "label=com.docker.compose.project.working_dir",
                 "--format", fmt], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        except OSError as exc:
            log("cannot watch lab images: %s" % exc)
            return
        self.reader = threading.Thread(target=self._collect, daemon=True)
        self.reader.start()

    def _collect(self):
        with self.proc.stdout as stream:
            for line in stream:
                try:
                    cid, directory = line.split(" ", 1)
                    self.observe(cid, Path(json.loads(directory)))
                except (ValueError, TypeError, OSError, subprocess.TimeoutExpired):
                    continue  # no proof of ownership

    def observe(self, cid, directory):
        if not directory.is_relative_to(self.run):
            return
        parts = directory.relative_to(self.run).parts
        # Compose may run in a subdirectory of the materialized lab.
        if ("lab" not in parts[1:3] or ".." in parts
                or not re.fullmatch(r"judge(?:-retry[0-9]+)?", parts[0])):
            return
        p = self.docker("container", "inspect", "--format", "{{.Image}} {{.Config.Image}}", cid,
                        timeout=10, check=False, quiet=True)
        if p.returncode:
            return
        iid, tag = p.stdout.strip().split()
        # Do not touch registry paths, pinned dependencies, existing tags or existing image IDs.
        if ("/" in tag or "@" in tag or tag.startswith("sha256:")
                or re.fullmatch("[0-9a-f]{12,64}", tag)):
            return
        if ":" not in tag:
            tag += ":latest"
        if tag not in self.before and iid not in self.before.values():
            self.seen[tag] = iid

    def finish(self):
        if self.proc is None:
            return {}
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        else:
            self.log("lab image event stream ended early; unobserved images will be retained")
        self.reader.join(timeout=12)
        return {} if self.reader.is_alive() else self.seen
