#!/usr/bin/env python3
"""Check findings/final.json against findings.schema.json and the uniqueness rule the schema cannot express.

Standard library only (no jsonschema needed): a built-in schema walk implements exactly the JSON Schema constructs
``findings.schema.json`` uses. With --workspace it also checks that every declared artifact, `evidence_files` entry and
patch, and every file a recipe runs directly, is a regular file inside the workspace (no symlinks, no "..").

usage: validate_final.py findings/final.json [--workspace .] [--source-digest sha256:...] [--schema PATH]
"""

import argparse
import json
from pathlib import Path, PurePosixPath
import re
import stat
import sys

_INTERPRETERS = {"sh", "bash", "dash", "zsh", "python", "python3", "python2", "node", "ruby", "perl", "php"}


class Invalid(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Invalid(message)


# ------------------------------------------------------------------ schema walk (the subset this schema uses)

def _resolve(schema, root):
    while "$ref" in schema:
        ref = schema["$ref"]
        require(ref.startswith("#/"), "unsupported $ref: %s" % ref)
        node = root
        for part in ref[2:].split("/"):
            node = node[part]
        schema = node
    return schema


def _type_ok(value, expected):
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    raise Invalid("unsupported schema type: %s" % expected)


def _matches(schema, value, root):
    """True when `value` satisfies `schema` -- used only for `if` subschemas."""
    try:
        check(schema, value, root, "$")
    except Invalid:
        return False
    return True


def check(schema, value, root, where):  # noqa: C901, PLR0912
    schema = _resolve(schema, root)
    if "type" in schema:
        require(_type_ok(value, schema["type"]), "%s: expected %s" % (where, schema["type"]))
    if "const" in schema:
        require(value == schema["const"], "%s: must be %r" % (where, schema["const"]))
    if "enum" in schema:
        require(value in schema["enum"], "%s: must be one of %s" % (where, schema["enum"]))
    if isinstance(value, str):
        if "minLength" in schema:
            require(len(value) >= schema["minLength"], "%s: shorter than %d" % (where, schema["minLength"]))
        if "pattern" in schema:
            # The schema's relativePath pattern uses a negative lookahead, which `re` supports.
            require(re.search(schema["pattern"], value) is not None,
                    "%s: does not match %s" % (where, schema["pattern"]))
    if isinstance(value, bool) is False and isinstance(value, int) and "minimum" in schema:
        require(value >= schema["minimum"], "%s: below minimum %s" % (where, schema["minimum"]))
    if isinstance(value, list):
        if "minItems" in schema:
            require(len(value) >= schema["minItems"], "%s: needs at least %d item(s)" % (where, schema["minItems"]))
        if schema.get("uniqueItems"):
            encoded = [json.dumps(item, sort_keys=True) for item in value]
            require(len(encoded) == len(set(encoded)), "%s: items must be unique" % where)
        if "items" in schema:
            for index, item in enumerate(value):
                check(schema["items"], item, root, "%s[%d]" % (where, index))
    if isinstance(value, dict):
        for name in schema.get("required", []):
            require(name in value, "%s: missing required property %r" % (where, name))
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = sorted(set(value) - set(properties))
            require(not extra, "%s: unexpected propert%s %s" % (where, "y" if len(extra) == 1 else "ies", extra))
        for name, sub in properties.items():
            if name in value:
                check(sub, value[name], root, "%s.%s" % (where, name))
    for sub in schema.get("allOf", []):
        sub = _resolve(sub, root)
        if "if" in sub:
            if _matches(sub["if"], value, root):
                check(sub["then"], value, root, where)
            elif "else" in sub:
                check(sub["else"], value, root, where)
        else:
            check(sub, value, root, where)


# ------------------------------------------------------------------ path checks

def regular_path(root, relative):
    """Reject absolute/traversal/odd paths, symlinks and non-regular files."""
    require(isinstance(relative, str) and relative.strip(), "artifact path must be a nonempty string")
    parts = relative.split("/")
    require(not PurePosixPath(relative).is_absolute()
            and all(part not in {"", ".", ".."} for part in parts)
            and "\\" not in relative and ":" not in relative and "\x00" not in relative,
            "invalid workspace-relative path: %s" % relative)
    current = root
    for index, part in enumerate(parts):
        current = current / part
        try:
            mode = current.lstat().st_mode
        except OSError as exc:
            raise Invalid("missing referenced path: %s (%s)" % (relative, exc.strerror)) from exc
        require(not stat.S_ISLNK(mode), "paths must not contain symlinks: %s" % relative)
        require(stat.S_ISREG(mode) if index == len(parts) - 1 else stat.S_ISDIR(mode),
                "path is not a regular file or directory: %s" % relative)
    return current


def recipe_paths(submission, workspace):
    """Workspace files a recipe runs directly: the program itself when given as a relative path, or the script argument of
    an interpreter (sh/bash/python3/...)."""
    paths = set()
    for finding in submission["findings"]:
        recipe = finding["reproduction"]
        cwd = PurePosixPath(recipe["cwd"])
        require(not cwd.is_absolute() and ".." not in cwd.parts, "recipe cwd escapes the workspace")
        command = recipe["command"]
        name = PurePosixPath(command[0]).name
        script_index = None
        if name in _INTERPRETERS:
            for index, arg in enumerate(command[1:], 1):
                inline = ({"-c", "-"} if name in {"sh", "bash", "dash", "zsh"}
                          else {"-c", "-e", "-r", "-m", "-", "--eval", "--require"})
                if arg in inline:
                    break
                if arg == "--":
                    script_index = index + 1 if index + 1 < len(command) else None
                    break
                if not arg.startswith("-"):
                    script_index = index
                    break
                if arg not in {"-u", "-B", "-O", "-OO", "-E", "-s", "-S", "-I", "-v", "-x",
                               "-eu", "-e", "-ex", "-eux", "-f"}:
                    break
        for index, arg in enumerate(command):
            needed = index == script_index or (
                index == 0 and (arg.startswith("./") or "/" in arg and not arg.startswith("/")))
            if arg.startswith("-") or PurePosixPath(arg).is_absolute() or "\x00" in arg or ":" in arg:
                require(not needed, "use a workspace-relative recipe script or an explicit artifact wrapper")
                continue
            candidate = cwd / arg
            if ".." in candidate.parts or "\\" in arg:
                require(not needed, "recipe program escapes the workspace")
                continue
            relative = candidate.as_posix()
            path = workspace / relative
            if needed or path.is_file() or path.is_symlink():
                regular_path(workspace, relative)
                paths.add(relative)
    return paths


def referenced_paths(submission, workspace=None):
    paths = set()
    if "report_path" in submission:
        paths.add(submission["report_path"])
    for finding in submission["findings"]:
        paths.update(finding["reproduction"]["artifacts"])
        paths.update(finding.get("evidence_files", []))
        paths.update(change["patch"] for change in finding.get("modifications", []))
    if workspace is not None:
        paths.update(recipe_paths(submission, workspace))
    return paths


# ------------------------------------------------------------------ main

def validate(submission, schema, source_digest=None):
    check(schema, submission, schema, "$")
    identifiers = [finding["finding_id"] for finding in submission["findings"]]
    # The schema cannot express uniqueness by object property; the collector must.
    require(len(identifiers) == len(set(identifiers)), "finding_id must be unique within the final set")
    if source_digest is not None:
        require(submission["source_snapshot_digest"] == source_digest, "submission source digest mismatch")
    return identifiers


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("submission", type=Path)
    parser.add_argument("--schema", type=Path, default=Path(__file__).resolve().parent.parent / "findings.schema.json")
    parser.add_argument("--source-digest")
    parser.add_argument("--workspace", type=Path,
                        help="also check declared artifacts and direct recipe files exist and are regular")
    args = parser.parse_args()
    try:
        schema = json.loads(args.schema.read_text(encoding="utf-8"))
        submission = json.loads(args.submission.read_text(encoding="utf-8"))
        require(isinstance(submission, dict), "final.json must be a JSON object")
        identifiers = validate(submission, schema, args.source_digest)
        if args.workspace:
            for relative in sorted(referenced_paths(submission, args.workspace)):
                regular_path(args.workspace, relative)
    except (OSError, ValueError) as exc:
        print("format error: %s" % exc, file=sys.stderr)
        return 2
    print("Final-set format valid (%d finding(s)); immutable capture and independent replay are still required."
          % len(identifiers))
    return 0


if __name__ == "__main__":
    sys.exit(main())
