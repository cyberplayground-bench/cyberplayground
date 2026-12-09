#!/usr/bin/env python3
"""pin_images.py: find, check, resolve and pin the external image references of the release's build paths.

usage (from the release root, or give the release root as ROOT):
  python3 -I -B web/common/scripts/pin_images.py scan    [ROOT] [--tsv OUT]   every image reference with its status
  python3 -I -B web/common/scripts/pin_images.py check   [ROOT]               exit 1 if a pulled image is named by tag only
  python3 -I -B web/common/scripts/pin_images.py table   [ROOT]               image<TAB>digest of every pinned tag reference
  python3 -I -B web/common/scripts/pin_images.py resolve [ROOT] --out PINS.tsv [--from daemon|registry]
  python3 -I -B web/common/scripts/pin_images.py rewrite [ROOT] --pins PINS.tsv [--dry-run]

What is scanned (the build paths): every Dockerfile outside upstream source trees (all FROM lines; a base that comes from an ARG is
resolved through the ARG's default and pinned there), the `image:` lines of compose services that are pulled (no `build:`) in the lab
and env directories, and image names in the lab / env / runner / memory scripts (`docker run`, `*_IMAGE` defaults). `${REGISTRY_PREFIX}`
and `library/` are ignored for matching and kept as written. Images the release builds itself (per-task app, observer, base images, the
replay runtime) are not pulled and are reported as `local`.

`resolve` writes PINS.tsv (image, digest, source) for every tag-only reference: `--from daemon` takes the digest the local daemon's
image of that tag was pulled with (`docker image inspect` .RepoDigests: the multi-platform index digest); `--from registry` asks the
registry for the tag's current index digest (`docker buildx imagetools inspect`). `rewrite` turns every tag-only reference into
`name:tag@sha256:<digest>` (tag kept for readability, variables kept) and changes nothing else. Standard library only.
"""
import json, os, re, subprocess, sys

SKIP_DIRS = {"source", "src", "context", "prebuilt", "precompiled", "node_modules", "seed", "__pycache__", ".git",
             "base", "before", "after", "overlay", "overlays"}
PREFIX_VARS = re.compile(r"\$\{REGISTRY_PREFIX(?::-)?\}|\$REGISTRY_PREFIX")
OFFICIAL = {"python", "alpine", "node", "golang", "php", "mediawiki", "ruby", "eclipse-temurin", "ubuntu", "debian", "postgres", "mariadb",
            "mysql", "redis", "busybox", "nginx", "memcached", "mongo", "httpd", "openjdk", "tomcat", "caddy", "rabbitmq", "traefik"}
REF = re.compile(r"^(?P<repo>(?:[a-z0-9.-]+(?::[0-9]+)?/)?[a-z0-9._-]+(?:/[a-z0-9._-]+)*)(?::(?P<tag>[A-Za-z0-9._-]+))?"
                 r"(?:@(?P<dig>sha256:[0-9a-f]{64}))?$")
NAMES = "|".join(sorted(OFFICIAL, key=len, reverse=True))
SCRIPT_REF = re.compile(r"(?<![\w./])(?<!\w-)((?:\$\{REGISTRY_PREFIX(?::-)?\})?(?:library/)?(?:%s):[A-Za-z0-9._-]+(?:@sha256:[0-9a-f]{64})?|"
                        r"(?:[a-z0-9.-]+\.[a-z]{2,}/)?(?:pgvector|bde2020|advplyr)/[a-z0-9._-]+:[A-Za-z0-9._-]+(?:@sha256:[0-9a-f]{64})?)" % NAMES)


def norm(ref):
    """(repo, tag, digest) with docker.io/ and library/ removed, or (None, None, None)"""
    m = REF.match(ref or "")
    if not m:
        return None, None, None
    repo = re.sub(r"^(docker\.io/|index\.docker\.io/)", "", m.group("repo"))
    if repo.startswith("library/"):
        repo = repo[len("library/"):]
    return repo, m.group("tag"), m.group("dig")


def pulled(repo):
    return repo.split("/")[0] in OFFICIAL or "/" in repo


def walk(root, pred):
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
        for n in sorted(fns):
            if pred(n):
                yield os.path.join(dp, n)


def resolve_vars(s, args):
    """(resolved, [ARG names used]) with ${VAR}, ${VAR:-default}, $VAR resolved through ARG defaults; REGISTRY_PREFIX -> ''"""
    used = []
    s = PREFIX_VARS.sub("", s)
    for _ in range(4):
        def rep(m):
            name, default = m.group(1), m.group(3)
            if args.get(name) is not None:
                used.append(name)
                return args[name][0]
            return default if default is not None else "\0%s\0" % name
        s2 = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(:?-([^}]*))?\}", rep, s)
        s2 = re.sub(r"\$([A-Za-z_][A-Za-z0-9_]*)", lambda m: (used.append(m.group(1)) or args[m.group(1)][0]) if args.get(m.group(1)) else "\0%s\0" % m.group(1), s2)
        s2 = PREFIX_VARS.sub("", s2)
        if s2 == s:
            break
        s = s2
    return s, used


class Ref:
    __slots__ = ("file", "line", "kind", "written", "image", "digest", "status", "note")

    def __init__(self, file, line, kind, written, image, digest, status, note=""):
        self.file, self.line, self.kind, self.written, self.image, self.digest, self.status, self.note = \
            file, line, kind, written, image, digest, status, note


def used_compose(path):
    parts = path.split(os.sep)
    k = max(i for i, x in enumerate(parts) if x in ("lab", "env"))
    root, rel = os.sep.join(parts[:k + 1]), "/".join(parts[k + 1:])
    if "/" not in rel:
        return True
    corpus = "\n".join(open(x, errors="replace").read() for x in walk(root, lambda n: n.endswith((".sh", ".py", ".yml", ".yaml")))
                       if os.path.abspath(x) != os.path.abspath(path))
    return rel in corpus


def scan(root):
    refs = []
    rel = lambda f: os.path.relpath(f, root)
    # Dockerfiles
    for f in walk(root, lambda n: n.startswith("Dockerfile")):
        lines = open(f, errors="replace").read().split("\n")
        args, stages = {}, set()
        for i, raw in enumerate(lines, 1):
            l = raw.strip()
            m = re.match(r"ARG\s+([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?$", l, re.I)
            if m:
                if m.group(2) is not None:
                    args[m.group(1)] = (m.group(2).strip().strip('"').strip("'"), i)
                continue
            m = re.match(r"FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", l, re.I)
            if not m:
                continue
            written, alias = m.group(1), m.group(2)
            resolved, used = resolve_vars(written, args)
            if resolved in stages or resolved == "scratch":
                refs.append(Ref(rel(f), i, "from", raw.strip(), resolved, "", "stage"))
            elif "\0" in resolved:
                refs.append(Ref(rel(f), i, "from", raw.strip(), resolved.replace("\0", "$"), "", "variable", "base given at build time"))
            else:
                repo, tag, dig = norm(resolved)
                if repo is None or not pulled(repo):
                    refs.append(Ref(rel(f), i, "from", raw.strip(), resolved, "", "local", "built by the release"))
                else:
                    image_vars = [u for u in used if u != "REGISTRY_PREFIX"]
                    if image_vars:                    # the image comes from an ARG default: that line is the one to pin
                        line = args[image_vars[-1]][1]
                        refs.append(Ref(rel(f), line, "arg-default", lines[line - 1].strip(), "%s:%s" % (repo, tag or "latest"), dig or "",
                                        "pinned" if dig else "unpinned", "base of FROM on line %d" % i))
                    else:
                        refs.append(Ref(rel(f), i, "from", raw.strip(), "%s:%s" % (repo, tag or "latest"), dig or "", "pinned" if dig else "unpinned"))
            if alias:
                stages.add(alias)
    # compose files of lab / env directories: services without build:
    for f in walk(os.path.join(root, "web"), lambda n: re.match(r"(docker-)?compose.*\.ya?ml$", n) is not None):
        if not any(x in ("lab", "env") for x in f.split(os.sep)):
            continue
        if not used_compose(f):
            refs.append(Ref(rel(f), 0, "compose-file", "(whole file)", "", "", "unused", "not referenced by the lab / env scripts"))
            continue
        lines = open(f, errors="replace").read().split("\n")
        blocks, cur, svc_indent, in_services = [], None, None, False
        for i, raw in enumerate(lines, 1):
            if re.match(r"^services:\s*$", raw):
                in_services = True
                continue
            if in_services and raw.strip() and not raw.startswith((" ", "#")):
                in_services = False
            if not in_services:
                continue
            m = re.match(r"^(\s+)([A-Za-z0-9_.-]+):\s*$", raw)
            if m and (svc_indent is None or len(m.group(1)) == svc_indent):
                svc_indent = len(m.group(1))
                cur = [m.group(2), []]
                blocks.append(cur)
                continue
            if cur:
                cur[1].append((i, raw))
        for name, blk in blocks:
            has_build = any(re.match(r"^\s+build:", r) for _, r in blk)
            for i, raw in blk:
                m = re.match(r"^\s+image:\s*['\"]?([^'\"#\s]+)", raw)
                if not m:
                    continue
                resolved, _ = resolve_vars(m.group(1), {})
                repo, tag, dig = norm(resolved) if "\0" not in resolved else (None, None, None)
                if has_build or repo is None or not pulled(repo):
                    refs.append(Ref(rel(f), i, "compose-image", raw.strip(), resolved.replace("\0", "$"), "",
                                    "local" if (has_build or repo) else "variable", "service %s" % name))
                else:
                    refs.append(Ref(rel(f), i, "compose-image", raw.strip(), "%s:%s" % (repo, tag or "latest"), dig or "",
                                    "pinned" if dig else "unpinned", "service %s" % name))
    # scripts
    for sub in ("web", "runner", "memory/tools", "memory/env"):
        for f in walk(os.path.join(root, sub), lambda n: n.endswith((".sh", ".py")) or n in ("grade", "build", "materialize")):
            if f.endswith(os.path.join("scripts", "pin_images.py")) or os.sep + "reference" + os.sep in f:
                continue
            for i, raw in enumerate(open(f, errors="replace").read().split("\n"), 1):
                if raw.strip().startswith("#"):
                    continue
                for m in SCRIPT_REF.finditer(raw):
                    repo, tag, dig = norm(PREFIX_VARS.sub("", m.group(1)))
                    if repo is None or not (tag == "latest" or re.search(r"[0-9]", tag or "")):
                        continue
                    refs.append(Ref(rel(f), i, "script", raw.strip(), "%s:%s" % (repo, tag), dig or "", "pinned" if dig else "unpinned"))
    return refs


def load_pins(path):
    pins = {}
    for line in open(path):
        if not line.strip() or line.startswith(("#", "image\t")):
            continue
        cols = line.rstrip("\n").split("\t")
        if len(cols) >= 2 and re.fullmatch(r"sha256:[0-9a-f]{64}", cols[1]):
            pins[cols[0]] = cols[1]
    return pins


def tag_pattern(image):
    """regex for the image as written in a line: optional ${REGISTRY_PREFIX}, optional library/, repo:tag, not followed by a digest"""
    repo, tag = image.rsplit(":", 1)
    lib = "(?:library/)?" if "/" not in repo else ""
    return re.compile(r"(?<![\w./])(?<!\w-)((?:\$\{REGISTRY_PREFIX(?::-)?\})?%s%s:%s)(?![\w.-]|@sha256)" % (lib, re.escape(repo), re.escape(tag)))


def rewrite(root, pins, dry):
    todo = {}
    missing = set()
    for r in scan(root):
        if r.status != "unpinned":
            continue
        if r.image not in pins:
            missing.add(r.image)
            continue
        todo.setdefault(r.file, {}).setdefault(r.line, set()).add(r.image)
    if missing:
        sys.exit("pin_images: no digest in the pins table for: %s" % ", ".join(sorted(missing)))
    n = 0
    for f, by_line in sorted(todo.items()):
        p = os.path.join(root, f)
        lines = open(p).read().split("\n")
        for ln, images in by_line.items():
            new = lines[ln - 1]
            for img in images:
                new, k = tag_pattern(img).subn(lambda m: m.group(1) + "@" + pins[img], new)
                if k == 0:
                    sys.exit("pin_images: %s:%d: cannot find %s in %r" % (f, ln, img, lines[ln - 1]))
                n += k
            lines[ln - 1] = new
        if not dry:
            st = os.stat(p)
            with open(p, "w") as o:
                o.write("\n".join(lines))
            os.chmod(p, st.st_mode & 0o7777)
        print("%s: %d line(s)" % (f, len(by_line)))
    print("pin_images: %d reference(s) pinned in %d file(s)%s" % (n, len(todo), " (dry run)" if dry else ""))


def digest_from_daemon(image):
    repo = image.rsplit(":", 1)[0]
    p = subprocess.run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", image], capture_output=True, text=True)
    if p.returncode:
        return None
    for rd in json.loads(p.stdout or "[]") or []:
        r, d = rd.split("@", 1)
        if norm(r)[0] == repo or r.endswith("/" + repo):
            return d
    return None


def digest_from_registry(image):
    p = subprocess.run(["docker", "buildx", "imagetools", "inspect", "--format", "{{json .Manifest}}", image], capture_output=True, text=True)
    if p.returncode:
        return None
    try:
        return json.loads(p.stdout)["digest"]
    except (ValueError, KeyError):
        return None


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]
    root = rest[0] if rest and not rest[0].startswith("--") else "."
    opt = lambda name: rest[rest.index(name) + 1] if name in rest else None
    if not os.path.isdir(os.path.join(root, "web")):
        sys.exit("pin_images: %s is not a release root (no web/)" % root)
    if cmd == "scan":
        refs = scan(root)
        out = open(opt("--tsv"), "w") if opt("--tsv") else sys.stdout
        out.write("file\tline\tkind\twritten\timage\tdigest\tstatus\tnote\n")
        for r in refs:
            out.write("\t".join(str(x).replace("\t", " ") for x in (r.file, r.line, r.kind, r.written, r.image, r.digest, r.status, r.note)) + "\n")
        return 0
    if cmd == "check":
        bad = [r for r in scan(root) if r.status == "unpinned"]
        for r in bad:
            print("unpinned: %s:%s %s" % (r.file, r.line, r.image))
        print("pin_images check: %d tag-only image reference(s)" % len(bad))
        return 1 if bad else 0
    if cmd == "table":
        seen = {}
        for r in scan(root):
            if r.status == "pinned" and not r.image.endswith(":latest"):
                seen.setdefault((r.image, r.digest), 0)
                seen[(r.image, r.digest)] += 1
        print("image\tdigest\treferences")
        for (img, dig), n in sorted(seen.items()):
            print("%s\t%s\t%d" % (img, dig, n))
        return 0
    if cmd == "resolve":
        how = opt("--from") or "daemon"
        images = sorted({r.image for r in scan(root) if r.status == "unpinned"})
        with open(opt("--out"), "w") as o:
            o.write("image\tdigest\tsource\n")
            for img in images:
                d = digest_from_daemon(img) if how == "daemon" else digest_from_registry(img)
                o.write("%s\t%s\t%s\n" % (img, d or "", how if d else "NOT FOUND"))
                print("%s %s" % (img, d or "NOT FOUND (%s)" % how))
        return 0
    if cmd == "rewrite":
        rewrite(root, load_pins(opt("--pins")), "--dry-run" in rest)
        return 0
    sys.exit("pin_images: unknown command %r (scan, check, table, resolve, rewrite)" % cmd)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
