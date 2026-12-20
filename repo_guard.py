#!/usr/bin/env python3
"""repo-guard: standalone, fail-closed protection for Git repositories.

Built mainly for Node.js projects (package.json), but it checks any repository.
It reads files and Git objects as plain data: it never imports, runs or installs
project code. Python 3.8+ standard library only. Works on Windows, macOS, Linux.

Every finding blocks (exit code 1). There are no warnings and no ignore switches.
"""
import utils.transport
import utils.session
import argparse
import contextlib
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

VERSION = "1.0.0"
CONFIG_NAME = ".repo-guard.json"
HOOK_NAMES = ("pre-commit", "pre-push", "post-merge", "post-checkout", "post-rewrite")
HOOK_MARK = "# repo-guard managed hook"
BACKUP_SUFFIX = ".repo-guard-backup"
ALIAS_KEY = "alias.safe-pull"
ALIAS_BACKUP_KEY = "repo-guard.previousSafePull"
DEFAULT_REGISTRIES = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")
NOTSET = object()
ZERO_OID = re.compile(r"^0+$")

# Untracked directories that are not walked (tracked files inside them are still checked).
SKIP_DIRS = {
    ".git", "node_modules", "dist", "dist-ssr", "build", ".next", ".nuxt", ".output",
    ".svelte-kit", ".vite", ".turbo", ".parcel-cache", ".cache", "coverage", "__pycache__",
    ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache", ".idea", ".gradle",
}
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}

# ---------------------------------------------------------------- signatures
# Known incident payloads. Markers are split so this file never matches itself.
BAD_HASHES = {
    "3f6df462b2d0a69d8edce7d2b2d7e41a733b4c1cd7bd1a1aeeb7a082b7b311f3",
    "eb2e860f94ca2af41e475f6d53063200d4df0877f50129660b1891e45def3bb0",
}
MARKERS = (b"M260" + b"630A", b"npm-ws" + b"-runner", b"-11900" + b"-2")
BLOCKED_NAMES = {"init", ".orc", "config.bat"}

# Native code / Windows script hosts: blocked unless the exact file is approved.
EXEC_EXTS = {
    ".exe", ".dll", ".so", ".dylib", ".scr", ".com", ".pif", ".msi", ".msp", ".msix",
    ".appx", ".lnk", ".hta", ".cpl", ".jar", ".node", ".vbs", ".vbe", ".wsf", ".wsh",
    ".jse", ".reg", ".sys", ".drv", ".ocx", ".gadget", ".scf",
}
# Shell scripts are normal in repos, but in trusted mode they must be approved.
SCRIPT_EXTS = {".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".sh", ".bash", ".zsh", ".fish", ".command", ".pth"}
ASSET_MAGIC = {
    ".ttf": (b"\x00\x01\x00\x00", b"true", b"OTTO", b"typ1"),
    ".otf": (b"OTTO", b"\x00\x01\x00\x00"),
    ".ttc": (b"ttcf",),
    ".woff": (b"wOFF",),
    ".woff2": (b"wOF2",),
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".ico": (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00"),
    ".bmp": (b"BM",),
    ".webp": (b"RIFF",),
    ".pdf": (b"%PDF",),
    ".zip": (b"PK\x03\x04", b"PK\x05\x06"),
    ".gz": (b"\x1f\x8b",),
    ".tgz": (b"\x1f\x8b",),
    ".wasm": (b"\x00asm",),
}
FONT_IMAGE_EXTS = {".ttf", ".otf", ".ttc", ".woff", ".woff2", ".eot", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".bmp", ".webp"}
NON_CODE_EXTS = set(ASSET_MAGIC) | {".eot", ".svg", ".css", ".scss", ".txt", ".md", ".map", ".lock", ".log", ".orc", ".dat", ".bin"}
PLAIN_DATA_EXTS = {".md", ".txt", ".csv", ".tsv", ".log"}

SENSITIVE_NAMES = {
    ".pnpmfile.cjs", ".yarnrc", ".yarnrc.yml", "nodemon.json", ".gitmodules", ".envrc",
    "binding.gyp", "setup.py", "conftest.py", "sitecustomize.py", "usercustomize.py",
    ".gitlab-ci.yml", "jenkinsfile", "azure-pipelines.yml",
}
RX_SENSITIVE_NAME = re.compile(r"""^(?:
    [\w.-]+\.config\.[cm]?[jt]sx?
  | \.[\w-]+rc\.[cm]?[jt]s
  | \.(?:babel|eslint|postcss|prettier|stylelint|mocha|lintstaged|lint-staged|swc)rc
  | gatsby-(?:config|node|browser|ssr)\.[cm]?[jt]sx?
  | (?:gulpfile|gruntfile)(?:\.babel)?\.[cm]?[jt]s
  | init\.[cm]?js
)$""", re.X)
SENSITIVE_DIRS = (
    (".vscode",), (".devcontainer",), (".husky",), (".githooks",), (".storybook",),
    (".github", "workflows"), (".github", "actions"), (".circleci",),
    (".yarn", "plugins"), (".yarn", "releases"), (".yarn", "sdks"), (".yarn", "patches"),
)

LIFECYCLE = {
    "preinstall", "install", "postinstall", "preuninstall", "uninstall", "postuninstall",
    "prepublish", "preprepare", "prepare", "postprepare", "prepack", "postpack",
    "prepublishOnly", "publish", "postpublish", "preversion", "version", "postversion",
    "dependencies", "preshrinkwrap", "shrinkwrap", "postshrinkwrap",
}
LIFECYCLE_BASES = {"install", "uninstall", "publish", "pack", "prepare", "version", "test", "start", "stop", "restart", "shrinkwrap"}
DEP_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
NPMRC_BLOCKED = {
    "node-options", "script-shell", "shell", "onload-script", "init-module", "git", "editor",
    "viewer", "browser", "globalconfig", "userconfig", "node-gyp",
}
MSG_NO_IGNORE_SCRIPTS = ".npmrc must contain ignore-scripts=true"


def _escaped_words(*words):
    # Matches \x72\x65... and \u0072\u0065... spellings, built at runtime.
    alts = []
    for word in words:
        alts.append("".join("\\\\x%02x" % ord(c) for c in word))
        alts.append("".join("\\\\u%04x" % ord(c) for c in word))
    return re.compile(("(?i)" + "|".join(alts)).encode())


RX_0X = re.compile(rb"\b_0x[0-9a-fA-F]{4,}\b")
RX_PARSEINT = re.compile(rb"parseInt\(\s*-?\s*(?:parseInt\()?\s*0x")
RX_HEX_BLOB = re.compile(rb"['\"`][0-9a-fA-F]{4000,}['\"`]")
RX_B64_BLOB = re.compile(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{8000,}")
RX_HIDDEN = re.compile(rb"\S[ \t]{150,}\S|^[ \t]{300,}\S", re.M)
RX_BIDI = re.compile(rb"\xe2\x80[\xaa-\xae]|\xe2\x81[\xa6-\xa9]")
RX_EVAL_DECODE = re.compile(
    rb"\b(?:eval|Function)\s*\(\s*(?:atob|Buffer\.from|unescape|decodeURIComponent|String\.fromCharCode|require)\b"
    rb"|new\s+Function\s*\([^)]{0,300}?(?:atob|Buffer\.from|fromCharCode)"
)
RX_ESCAPED = _escaped_words("require", "child_process", "eval")
RX_CHARCODES = re.compile(rb"fromCharCode\(\s*\d+\s*(?:,\s*\d+\s*){20,}")
RX_JS = re.compile(rb"require\s*\(|module\.exports|child_process|\beval\s*\(|new\s+Function|process\.env|fromCharCode|\bimport\s*\(")
RX_POLYGLOT = re.compile(rb"child_process|require\s*\(|module\.exports|<script|\beval\s*\(|process\.env|fromCharCode")
RX_SVG_ACTIVE = re.compile(rb"<script|\son[a-z]+\s*=|javascript:|<foreignObject|<iframe|<embed|<object", re.I)
RX_AUTORUN = re.compile(rb"folderOpen|task\.allowAutomaticTasks[^\r\n]{0,30}['\"]on['\"]")
RX_CONFIG_DANGER = re.compile(
    rb"child_process|\bexecSync\b|\bspawnSync\b|\bexecFile\b|\beval\s*\(|new\s+Function|fromCharCode|\batob\s*\("
    rb"|['\"]base64['\"]|require\(\s*['\"](?:node:)?(?:https?|net|dgram|tls|vm)['\"]"
    rb"|from\s+['\"](?:node:)?(?:https?|net|dgram|tls|vm)['\"]|\bfetch\s*\(|XMLHttpRequest|WebSocket"
    rb"|/dev/tcp|\bcurl\b|\bwget\b|Invoke-WebRequest|Invoke-Expression|powershell",
    re.I,
)
RX_SCRIPT_DANGER = re.compile(r"""
    \b(?:curl|wget|certutil|bitsadmin|mshta|rundll32|regsvr32|cscript|wscript|iwr|irm|iex)\b
  | invoke-(?:webrequest|restmethod|expression)
  | powershell(?:\.exe)?\b[^&|;]*\s-(?:e|ec|en|enc|encodedcommand)\b
  | \|\s*(?:ba|z|da|k)?sh\b | \|\s*(?:node|python[0-9.]*|perl|ruby)\b
  | \bnode(?:\.exe)?\s+(?:-e|--eval|-p|--print)\b
  | \b(?:python[0-9.]*|perl|ruby)\s+-[ce]\b
  | base64\s+(?:-d|--decode) | /dev/tcp/ | \bnc\s+-e\b
  | \bnode(?:\.exe)?\s+(?:--?[\w-]+(?:=\S+)?\s+)*[^\s&|;]+\.(?:woff2?|ttf|otf|eot|png|jpe?g|gif|ico|svg|bmp|webp|css|scss|txt|md|map|lock|log|orc|dat|bin)(?=$|[\s&|;'"])
""", re.I | re.X)
RX_NONREG = re.compile(r"^(?:git\+|git:|github:|gitlab:|bitbucket:|gist:|https?:|file:|link:|portal:|exec:|patch:|ssh:)", re.I)
RX_GH_SHORT = re.compile(r"^[A-Za-z0-9][\w.-]*/[\w.-]+(?:#\S*)?$")
RX_REQ_NAME = re.compile(r"^requirements.*\.(?:txt|in)$")
RX_REQ_DANGER = re.compile(
    rb"(?im)^\s*(?:-e\s|--editable|--index-url|-i\s|--extra-index-url|--trusted-host|-f\s|--find-links)|git\+|https?://|file:"
)


class GuardError(Exception):
    """A condition that must block."""


# ---------------------------------------------------------------- helpers
def sha256(data):
    return hashlib.sha256(data).hexdigest()


def is_text(data):
    return b"\0" not in data[:8192]


def content_hash(data):
    """SHA-256 that ignores a UTF-8 BOM and CRLF/LF differences in text files."""
    if is_text(data):
        if data.startswith(b"\xef\xbb\xbf"):
            data = data[3:]
        data = data.replace(b"\r\n", b"\n")
    return sha256(data)


def decode(data):
    return data.decode("utf-8-sig", errors="replace")


def err(msg):
    print(msg, file=sys.stderr)


def _git_cmd(args):
    return ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", "-c", "core.quotepath=false"] + list(args)


def git_ok(root, *args):
    try:
        res = subprocess.run(_git_cmd(args), cwd=str(root), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as exc:
        raise GuardError("cannot run git: %s" % exc)
    return res.returncode == 0, res.stdout


def git(root, *args):
    try:
        res = subprocess.run(_git_cmd(args), cwd=str(root), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as exc:
        raise GuardError("cannot run git: %s" % exc)
    if res.returncode != 0:
        raise GuardError("git %s failed: %s" % (" ".join(args[:3]), res.stderr.decode("utf-8", "replace").strip()))
    return res.stdout


def git_config(root, key):
    ok, out = git_ok(root, "config", "--get", key)
    return out.decode("utf-8", "replace").strip() if ok else ""


def find_root(directory=None, need_git=False):
    d = Path(os.path.abspath(directory or "."))
    if not d.is_dir():
        raise GuardError("not a directory: %s" % d)
    ok, out = git_ok(d, "rev-parse", "--show-toplevel")
    if ok and out.strip():
        return Path(os.path.abspath(out.decode("utf-8", "surrogateescape").strip())), True
    if need_git:
        raise GuardError("%s is not inside a Git working tree" % d)
    return d, False


def resolve_commit(root, ref):
    if not ref or ref.startswith("-"):
        raise GuardError("invalid revision: %r" % ref)
    ok, out = git_ok(root, "rev-parse", "--verify", "-q", ref + "^{commit}")
    if not ok:
        raise GuardError("unknown commit: %s" % ref)
    return out.decode().strip()


def is_ancestor(root, older, newer):
    ok, _ = git_ok(root, "merge-base", "--is-ancestor", older, newer)
    return ok


class BlobReader:
    """One `git cat-file --batch` process: reads objects without checkout, filters or hooks."""

    def __init__(self, root):
        try:
            self.proc = subprocess.Popen(
                ["git", "--no-replace-objects", "cat-file", "--batch"],
                cwd=str(root), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            )
        except OSError as exc:
            raise GuardError("cannot run git: %s" % exc)

    def read(self, oid):
        self.proc.stdin.write(oid.encode("ascii") + b"\n")
        self.proc.stdin.flush()
        header = self.proc.stdout.readline().split()
        if len(header) != 3 or header[1] != b"blob":
            raise GuardError("Git object %s is not a readable blob" % oid)
        size = int(header[2])
        data = self.proc.stdout.read(size)
        if len(data) != size or self.proc.stdout.read(1) != b"\n":
            raise GuardError("incomplete Git object %s" % oid)
        return data

    def close(self):
        with contextlib.suppress(OSError):
            self.proc.stdin.close()
        self.proc.stdout.close()
        self.proc.wait()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# ---------------------------------------------------------------- config
def new_config():
    return {"version": 1, "approved": {}, "packages": {}, "lockfiles": {}, "registries": []}


def _is_str_map(value):
    return isinstance(value, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in value.items())


def _is_str_list(value):
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def parse_config(raw, where):
    if raw is None:
        return None
    try:
        cfg = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise GuardError("%s: %s is not valid JSON (%s)" % (where, CONFIG_NAME, exc))

    def bad(msg):
        raise GuardError("%s: invalid %s: %s" % (where, CONFIG_NAME, msg))

    if not isinstance(cfg, dict) or cfg.get("version") != 1:
        bad('expected an object with "version": 1')
    extra = set(cfg) - {"version", "approved", "packages", "lockfiles", "registries"}
    if extra:
        bad("unknown keys %s" % sorted(extra))
    approved = cfg.setdefault("approved", {})
    if not _is_str_map(approved) or not all(re.fullmatch("[0-9a-f]{64}", v) for v in approved.values()):
        bad("approved must map paths to sha256 hashes")
    packages = cfg.setdefault("packages", {})
    if not isinstance(packages, dict):
        bad("packages must be an object")
    for path, entry in packages.items():
        if not isinstance(entry, dict) or set(entry) - {"scripts", "dependencies"}:
            bad("packages[%s] must only hold scripts and dependencies" % path)
        entry.setdefault("scripts", {})
        entry.setdefault("dependencies", {})
        if not _is_str_map(entry["scripts"]) or not _is_str_map(entry["dependencies"]):
            bad("packages[%s] scripts/dependencies must map strings to strings" % path)
    lockfiles = cfg.setdefault("lockfiles", {})
    if not isinstance(lockfiles, dict):
        bad("lockfiles must be an object")
    for path, entry in lockfiles.items():
        if not isinstance(entry, dict) or set(entry) - {"external", "installScripts"}:
            bad("lockfiles[%s] must only hold external and installScripts" % path)
        entry.setdefault("external", [])
        entry.setdefault("installScripts", [])
        if not _is_str_list(entry["external"]) or not _is_str_list(entry["installScripts"]):
            bad("lockfiles[%s] values must be lists of strings" % path)
    registries = cfg.setdefault("registries", [])
    if not _is_str_list(registries) or not all(r.lower().startswith("https://") for r in registries):
        bad("registries must be a list of https:// URLs")
    return cfg


def dump_config(cfg):
    return (json.dumps(cfg, indent=2, sort_keys=True) + "\n").encode("utf-8")


def config_from_worktree(root):
    f = root / CONFIG_NAME
    if f.is_symlink():
        raise GuardError("%s must be a regular file, not a link" % CONFIG_NAME)
    return parse_config(f.read_bytes(), "worktree") if f.is_file() else None


def config_from_spec(root, spec, reader, cache):
    """Config stored in Git, e.g. 'HEAD:.repo-guard.json' or ':.repo-guard.json' (index)."""
    ok, out = git_ok(root, "rev-parse", "--verify", "-q", spec)
    if not ok:
        return None
    oid = out.decode().strip()
    if oid not in cache:
        cache[oid] = parse_config(reader.read(oid), spec)
    return cache[oid]


def registry_ok(url, cfg):
    u = url.strip().lower()
    u = u if u.endswith("/") else u + "/"
    allowed = list(DEFAULT_REGISTRIES) + list((cfg or {}).get("registries", []))
    return any(u.startswith(a.lower() if a.endswith("/") else a.lower() + "/") for a in allowed)


# ---------------------------------------------------------------- package managers
def non_registry(spec):
    s = spec.strip()
    if s.lower().startswith("npm:"):
        rest = s[4:]
        at = rest.rfind("@")
        return at > 0 and non_registry(rest[at + 1:])
    if s.lower().startswith("workspace:"):
        return False
    return bool(
        RX_NONREG.match(s) or RX_GH_SHORT.match(s)
        or s.startswith(("./", "../", "/", "~/", "\\")) or re.match(r"^[A-Za-z]:[\\/]", s)
    )


def nonregistry_deps(pkg):
    found = {}
    for field in DEP_FIELDS:
        deps = pkg.get(field)
        if isinstance(deps, dict):
            for name, spec in deps.items():
                if isinstance(spec, str) and non_registry(spec):
                    found[name] = spec

    def walk(prefix, node):
        if isinstance(node, str):
            if non_registry(node):
                found[prefix] = node
        elif isinstance(node, dict):
            for key, value in node.items():
                walk(prefix + ">" + str(key), value)

    for field in ("overrides", "resolutions"):
        walk(field, pkg.get(field))
    if isinstance(pkg.get("pnpm"), dict):
        walk("pnpm.overrides", pkg["pnpm"].get("overrides"))
    return found


def auto_run_scripts(scripts):
    found = []
    for name in scripts:
        if name in LIFECYCLE:
            found.append(name)
        elif name.startswith("pre") and (name[3:] in scripts or name[3:] in LIFECYCLE_BASES):
            found.append(name)
        elif name.startswith("post") and (name[4:] in scripts or name[4:] in LIFECYCLE_BASES):
            found.append(name)
    return found


def check_package(path, data, cfg, add):
    try:
        pkg = json.loads(decode(data))
    except ValueError:
        add("invalid package.json (cannot be checked)", True)
        return
    if not isinstance(pkg, dict):
        add("package.json must hold a JSON object", True)
        return
    scripts = pkg.get("scripts", {})
    if not _is_str_map(scripts):
        add("scripts must be an object of strings", True)
        return
    for name, command in scripts.items():
        if RX_SCRIPT_DANGER.search(command):
            add("script %r runs a blocked command: %s" % (name, command[:160]), True)
    deps = nonregistry_deps(pkg)
    for name, spec in deps.items():
        if spec.strip().lower().startswith("exec:"):
            add("dependency %s uses exec: which runs code: %s" % (name, spec), True)
    targets = []
    if isinstance(pkg.get("main"), str):
        targets.append(("main", pkg["main"]))
    binv = pkg.get("bin")
    if isinstance(binv, str):
        targets.append(("bin", binv))
    elif isinstance(binv, dict):
        targets.extend(("bin." + str(k), v) for k, v in binv.items() if isinstance(v, str))
    for field, target in targets:
        if PurePosixPath(target.replace("\\", "/")).suffix.lower() in NON_CODE_EXTS:
            add("%s points Node at a non-code file: %s" % (field, target), True)
    if cfg is None:
        for name in auto_run_scripts(scripts):
            add("auto-run lifecycle script %r: %s" % (name, scripts[name][:160]), False)
        for name, spec in deps.items():
            add("dependency %s comes from outside the npm registry: %s" % (name, spec), False)
        return
    entry = cfg["packages"].get(path)
    if entry is None:
        add("package.json is not approved yet; review it, then: approve %s" % path, False)
        return
    approved = entry["scripts"]
    for name in sorted(set(scripts) | set(approved)):
        if scripts.get(name) != approved.get(name):
            add("script %r differs from the approved set (now: %r, approved: %r)" % (name, scripts.get(name), approved.get(name)), False)
    for name, spec in deps.items():
        if entry["dependencies"].get(name) != spec:
            add("non-registry dependency %s=%s is not approved" % (name, spec), False)


def check_npmrc(data, cfg, add):
    ignore = None
    for raw in decode(data).splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        key, sep, value = line.partition("=")
        key = key.strip().lower()
        value = value.strip().strip("'\"") if sep else "true"
        if key in NPMRC_BLOCKED:
            add("blocked .npmrc setting %r (makes npm run other programs)" % key, True)
        elif key == "strict-ssl" and value.lower() == "false":
            add(".npmrc disables TLS verification (strict-ssl=false)", True)
        elif key == "registry" or key.endswith(":registry"):
            if not registry_ok(value, cfg):
                add(".npmrc registry %s is not an approved registry" % value, True)
        elif key == "ignore-scripts":
            ignore = value.lower()
    if ignore != "true":
        add(MSG_NO_IGNORE_SCRIPTS, True)


def check_yarnrc_yml(data, add, approved):
    text = decode(data)
    if not re.search(r"(?m)^enableScripts:\s*false\s*(?:#.*)?$", text):
        add("Yarn Berry config must set enableScripts: false", True)
    if not approved:
        if re.search(r"(?m)^yarnPath:", text):
            add("yarnPath runs a repository-local Yarn binary", False)
        if re.search(r"(?m)^plugins:", text):
            add("repository-local Yarn plugins run code", False)


def lockfile_facts(name, data, cfg):
    """Return (external sources, packages with install scripts, hard problems)."""
    external, installs, hard = [], [], []
    text = decode(data)
    if name in ("package-lock.json", "npm-shrinkwrap.json"):
        try:
            lock = json.loads(text)
        except ValueError:
            return [], [], ["invalid JSON lockfile"]
        if not isinstance(lock, dict):
            return [], [], ["lockfile must hold a JSON object"]
        packages = lock.get("packages") if isinstance(lock.get("packages"), dict) else {}
        for key, meta in packages.items():
            if not isinstance(meta, dict):
                continue
            res = meta.get("resolved")
            if isinstance(res, str) and not meta.get("link") and not registry_ok(res, cfg):
                external.append("%s %s" % (key or "(root)", res))
            if meta.get("hasInstallScript"):
                installs.append(key or "(root)")

        def walk_v1(deps, prefix):
            if not isinstance(deps, dict):
                return
            for dep, meta in deps.items():
                if not isinstance(meta, dict):
                    continue
                key = prefix + dep
                res, ver = meta.get("resolved"), meta.get("version")
                if isinstance(res, str) and not registry_ok(res, cfg):
                    external.append("%s %s" % (key, res))
                elif isinstance(ver, str) and non_registry(ver):
                    external.append("%s %s" % (key, ver))
                walk_v1(meta.get("dependencies"), key + ">")

        walk_v1(lock.get("dependencies"), "")
    elif name == "yarn.lock":
        for m in re.finditer(r'(?m)^\s+resolved\s+"?([^"\s]+)"?', text):
            url = m.group(1).split("#")[0]
            if not registry_ok(url, cfg):
                external.append(url)
        for m in re.finditer(r'(?m)^\s+resolution:\s*"?([^"\n]+?)"?\s*$', text):
            res = m.group(1)
            at = res.find("@", 1)
            proto = res[at + 1:].split(":", 1)[0] if at > 0 else ""
            if proto == "exec":
                hard.append("yarn exec: protocol runs code: %s" % res)
            elif proto in ("npm", "workspace") or (proto == "patch" and "npm%3A" in res):
                continue
            else:
                external.append(res)
    elif name == "pnpm-lock.yaml":
        current = "(unknown)"
        for line in text.splitlines():
            key = re.match(r"^ {2}(\S.*?):\s*$", line)
            if key:
                current = key.group(1).strip("'\"")
                continue
            tarball = re.search(r"tarball:\s*['\"]?([^,'\"}\s]+)", line)
            if tarball and not registry_ok(tarball.group(1), cfg):
                external.append("%s %s" % (current, tarball.group(1)))
            if re.search(r"\btype:\s*git\b|\brepo:\s|\bdirectory:\s", line):
                external.append("%s %s" % (current, line.strip()))
            if re.search(r"\brequiresBuild:\s*true\b", line):
                installs.append(current)
    return sorted(set(external)), sorted(set(installs)), hard


def check_lockfile(path, name, data, cfg, add):
    external, installs, hard = lockfile_facts(name, data, cfg)
    for msg in hard:
        add(msg, True)
    if cfg is None:
        for item in external:
            add("dependency from outside the approved registries: %s" % item, False)
        return
    entry = cfg["lockfiles"].get(path, {"external": [], "installScripts": []})
    for item in external:
        if item not in entry["external"]:
            add("dependency from outside the approved registries: %s" % item, False)
    for item in installs:
        if item not in entry["installScripts"]:
            add("new package with an install script: %s" % item, False)


# ---------------------------------------------------------------- inspection
def is_sensitive(path):
    p = PurePosixPath(path)
    parts = [x.lower() for x in p.parts]
    name = parts[-1] if parts else ""
    if name in SENSITIVE_NAMES or RX_SENSITIVE_NAME.match(name) or p.suffix.lower() in SCRIPT_EXTS:
        return True
    dirs = parts[:-1]
    for seq in SENSITIVE_DIRS:
        for i in range(len(dirs) - len(seq) + 1):
            if tuple(dirs[i:i + len(seq)]) == seq:
                return True
    return False


def is_native_binary(data):
    if data[:2] == b"MZ" and len(data) > 0x40:
        offset = int.from_bytes(data[0x3C:0x40], "little")
        return data[offset:offset + 4] == b"PE\0\0"
    return data[:4] in (b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")


def asset_magic_ok(ext, data):
    if ext == ".webp":
        return data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    if ext == ".eot":
        return data[34:36] == b"LP"
    return data.startswith(ASSET_MAGIC[ext])


def inspect_entry(path, data, mode, cfg):
    """Return [(message, hard)]. Hard findings can never be approved."""
    found = []

    def add(msg, hard):
        found.append((msg, hard))

    p = PurePosixPath(path)
    name = p.name.lower()
    ext = p.suffix.lower()
    parts = [x.lower() for x in p.parts]
    if mode == "unmerged":
        add("unresolved merge conflict entry", True)
        return found
    chash = content_hash(data)
    approved = cfg is not None and cfg["approved"].get(path) == chash
    if sha256(data) in BAD_HASHES or chash in BAD_HASHES or any(m in data for m in MARKERS):
        add("matches a known malware signature", True)
    if name in BLOCKED_NAMES or name.endswith(".orc"):
        add("blocked loader file name (known attack pattern)", True)
    if mode in ("120000", "160000"):
        if not approved:
            add("symbolic link or submodule (can point outside the repository)", False)
        return found
    if mode not in ("100644", "100755"):
        add("unexpected Git file mode %s" % mode, True)
        return found
    if (".vscode" in parts and name in ("tasks.json", "settings.json")) or name.endswith(".code-workspace"):
        if RX_AUTORUN.search(data):
            add("editor task that runs automatically when the folder is opened", True)
    if name == "package.json" and "node_modules" not in parts:
        check_package(path, data, cfg, add)
    elif name == ".npmrc":
        check_npmrc(data, cfg, add)
    elif name == ".yarnrc.yml":
        check_yarnrc_yml(data, add, approved)
    elif name in LOCKFILES:
        check_lockfile(path, name, data, cfg, add)
    if approved:
        return found
    sensitive = is_sensitive(path)
    if sensitive and cfg is not None:
        add("sensitive file (runs automatically or configures tools) is not approved; review it, then: approve %s" % path, False)
    text = is_text(data)
    if ext in EXEC_EXTS:
        add("executable or native-code file type %s" % ext, False)
    elif is_native_binary(data):
        add("native executable content (PE/ELF/Mach-O)", False)
    if ext in ASSET_MAGIC or ext == ".eot":
        if not asset_magic_ok(ext, data):
            add("content does not match the %s file type (disguised file)" % ext, False)
        elif ext in FONT_IMAGE_EXTS and RX_POLYGLOT.search(data):
            add("%s file carries embedded script code" % ext, False)
    if ext == ".svg" and RX_SVG_ACTIVE.search(data):
        add("SVG contains script, event handlers or embedded documents", False)
    if RX_0X.search(data):
        add("obfuscated JavaScript identifiers (_0x...)", False)
    if len(RX_PARSEINT.findall(data)) >= 20:
        add("arithmetic JavaScript obfuscation (parseInt with hex)", False)
    if not text:
        return found
    if RX_HEX_BLOB.search(data):
        add("large encoded hexadecimal payload", False)
    if RX_B64_BLOB.search(data):
        add("large base64 payload", False)
    if ext not in PLAIN_DATA_EXTS and RX_HIDDEN.search(data):
        add("code hidden after a long run of spaces or tabs", False)
    if RX_BIDI.search(data):
        add("Unicode bidirectional control characters (Trojan Source)", False)
    if RX_EVAL_DECODE.search(data) or RX_ESCAPED.search(data) or RX_CHARCODES.search(data):
        add("decodes and runs hidden code (eval/Function/escaped names)", False)
    if "." not in name and RX_JS.search(data):
        add("extension-less file contains JavaScript (hidden loader pattern)", False)
    if sensitive and RX_CONFIG_DANGER.search(data):
        add("sensitive file contains process, network or decoding code", False)
    if RX_REQ_NAME.match(name) and RX_REQ_DANGER.search(data):
        add("requirements file installs from outside PyPI or changes the index", False)
    if name == ".yarnrc" and re.search(rb"(?m)^\s*yarn-path\s", data):
        add("yarn-path runs a repository-local Yarn binary", False)
    return found


def tree_issues(paths):
    have = set(paths)
    issues = []
    for path in paths:
        p = PurePosixPath(path)
        if p.name == "package.json" and "node_modules" not in p.parts:
            rc = str(p.parent / ".npmrc")
            if rc not in have:
                issues.append("%s: missing %s with ignore-scripts=true (install scripts would run)" % (path, rc))
    return issues


# ---------------------------------------------------------------- entries
def tree_entries(root, rev):
    out = git(root, "ls-tree", "-r", "-z", "--full-tree", rev)
    for row in out.split(b"\0"):
        if row:
            meta, path = row.split(b"\t", 1)
            mode, _kind, oid = meta.decode().split()
            yield path.decode("utf-8", "surrogateescape"), oid, mode


def index_entries(root):
    entries = {}
    for row in git(root, "ls-files", "--stage", "-z").split(b"\0"):
        if row:
            meta, path = row.split(b"\t", 1)
            mode, oid, stage = meta.decode().split()
            path = path.decode("utf-8", "surrogateescape")
            if stage != "0":
                entries[path] = (path, oid, "unmerged")
            elif path not in entries:
                entries[path] = (path, oid, mode)
    return list(entries.values())


def changed_entries(root, commit):
    parents = git(root, "rev-list", "--parents", "-n", "1", commit).split()[1:]
    args = ["diff-tree", "-r", "-z", "--no-renames", "--no-commit-id"]
    out = git(root, *(args + [parents[0].decode(), commit])) if parents else git(root, *(args + ["--root", commit]))
    tokens = out.split(b"\0")
    result = []
    i = 0
    while i + 1 < len(tokens):
        meta = tokens[i].decode()
        path = tokens[i + 1].decode("utf-8", "surrogateescape")
        i += 2
        if not meta.startswith(":"):
            raise GuardError("unexpected git diff-tree output")
        _old_mode, new_mode, _old_oid, new_oid, status = meta[1:].split()
        if status != "D":
            result.append((path, new_oid, new_mode))
    return result


def git_blobs(reader, entries):
    for path, oid, mode in entries:
        if mode == "160000":
            yield path, oid.encode(), mode
        elif mode == "unmerged":
            yield path, b"", mode
        else:
            yield path, reader.read(oid), mode


def _is_link(path):
    return os.path.islink(path) or getattr(os.path, "isjunction", lambda _p: False)(path)


def worktree_paths(root, is_git):
    paths = set()
    if is_git:
        for p in git(root, "ls-files", "-z").split(b"\0"):
            if p:
                paths.add(p.decode("utf-8", "surrogateescape"))
    base = str(root)
    for cur, dirs, files in os.walk(base):
        rel_dir = os.path.relpath(cur, base)
        prefix = "" if rel_dir == "." else rel_dir.replace(os.sep, "/") + "/"
        keep = []
        for d in dirs:
            if _is_link(os.path.join(cur, d)):
                paths.add(prefix + d)
            elif d.lower() not in SKIP_DIRS:
                keep.append(d)
        dirs[:] = keep
        paths.update(prefix + f for f in files)
    return sorted(paths)


def worktree_entries(root, is_git):
    for rel in worktree_paths(root, is_git):
        full = os.path.join(str(root), *rel.split("/"))
        if _is_link(full):
            yield rel, os.fsencode(os.readlink(full)), "120000"
        elif os.path.isfile(full):
            with open(full, "rb") as fh:
                yield rel, fh.read(), "100644"


# ---------------------------------------------------------------- scanning
def scan_snapshot(entries, cfg, full=True, label=""):
    issues, paths = [], []
    for path, data, mode in entries:
        paths.append(path)
        issues.extend("%s%s: %s" % (label, path, msg) for msg, _hard in inspect_entry(path, data, mode, cfg))
    if full:
        issues.extend(label + issue for issue in tree_issues(paths))
    return issues


def scan_commits(root, reader, commits, cfg_override, cache):
    """Check what every commit adds or changes. Each commit uses its own config unless overridden."""
    issues = []
    for commit in commits:
        if cfg_override is NOTSET:
            cfg = config_from_spec(root, "%s:%s" % (commit, CONFIG_NAME), reader, cache)
        else:
            cfg = cfg_override
        issues.extend(scan_snapshot(git_blobs(reader, changed_entries(root, commit)), cfg, full=False, label=commit[:12] + " "))
    return issues


def report(issues, what, mode):
    unique = list(dict.fromkeys(issues))
    if unique:
        err("REPO-GUARD BLOCKED (%s, %s): %d problem(s)" % (what, mode, len(unique)))
        for issue in unique:
            err("  - " + issue)
        return 1
    print("repo-guard: clean (%s, %s)" % (what, mode))
    return 0


def mode_name(cfg):
    return "trusted config" if cfg is not None else "untrusted mode, no %s" % CONFIG_NAME


def pre_push(root, remote, stdin_text):
    issues, cache = [], {}
    with BlobReader(root) as reader:
        for line in stdin_text.splitlines():
            if not line.strip():
                continue
            parts = line.split()
            if len(parts) != 4:
                raise GuardError("unexpected pre-push input: %r" % line)
            _lref, local, _rref, remote_oid = parts
            if ZERO_OID.match(local):
                continue
            ok, out = git_ok(root, "rev-parse", "--verify", "-q", local + "^{commit}")
            if not ok:
                raise GuardError("cannot inspect pushed object %s" % local)
            commit = out.decode().strip()
            if not ZERO_OID.match(remote_oid) and git_ok(root, "cat-file", "-e", remote_oid + "^{commit}")[0]:
                revs = ["%s..%s" % (remote_oid, commit)]
            else:
                revs = [commit, "--not", "--remotes=%s" % remote]
            commits = git(root, "rev-list", "--reverse", *revs).decode().split()
            issues.extend(scan_commits(root, reader, commits, NOTSET, cache))
            cfg = config_from_spec(root, commit + ":" + CONFIG_NAME, reader, cache)
            issues.extend(scan_snapshot(git_blobs(reader, tree_entries(root, commit)), cfg, label=commit[:12] + " "))
    return issues


# ---------------------------------------------------------------- commands
def cmd_scan(args):
    need_git = bool(args.staged or args.ref or args.range or args.config_ref)
    root, is_git = find_root(args.repo, need_git=need_git)
    cache = {}
    with (BlobReader(root) if is_git else contextlib.nullcontext()) as reader:
        override = NOTSET
        if args.no_config:
            override = None
        elif args.config_ref:
            spec = resolve_commit(root, args.config_ref) + ":" + CONFIG_NAME
            override = config_from_spec(root, spec, reader, cache)
            if override is None:
                raise GuardError("%s has no %s" % (args.config_ref, CONFIG_NAME))

        def pick(default):
            return default() if override is NOTSET else override

        if args.staged:
            cfg = pick(lambda: config_from_spec(root, ":" + CONFIG_NAME, reader, cache))
            return report(scan_snapshot(git_blobs(reader, index_entries(root)), cfg), "staged changes", mode_name(cfg))
        if args.ref:
            commit = resolve_commit(root, args.ref)
            cfg = pick(lambda: config_from_spec(root, commit + ":" + CONFIG_NAME, reader, cache))
            return report(scan_snapshot(git_blobs(reader, tree_entries(root, commit)), cfg), "tree " + commit[:12], mode_name(cfg))
        if args.range:
            if args.range.startswith("-"):
                raise GuardError("invalid range: %r" % args.range)
            commits = git(root, "rev-list", "--reverse", args.range).decode().split()
            issues = scan_commits(root, reader, commits, override, cache)
            if commits:
                last = commits[-1]
                cfg = pick(lambda: config_from_spec(root, last + ":" + CONFIG_NAME, reader, cache))
                issues.extend(scan_snapshot(git_blobs(reader, tree_entries(root, last)), cfg, label=last[:12] + " "))
            what = "%d commit(s) in %s" % (len(commits), args.range)
            return report(issues, what, "per-commit config" if override is NOTSET else mode_name(override))
        cfg = pick(lambda: config_from_worktree(root))
        return report(scan_snapshot(worktree_entries(root, is_git), cfg), "worktree " + str(root), mode_name(cfg))


def record(cfg, path, data):
    name = PurePosixPath(path).name.lower()
    if name == "package.json" and "node_modules" not in PurePosixPath(path).parts:
        pkg = json.loads(decode(data))
        cfg["packages"][path] = {"scripts": dict(pkg.get("scripts") or {}), "dependencies": nonregistry_deps(pkg)}
    elif name in LOCKFILES:
        external, installs, _hard = lockfile_facts(name, data, cfg)
        cfg["lockfiles"][path] = {"external": external, "installScripts": installs}
    else:
        cfg["approved"][path] = content_hash(data)


def fix_npmrc(root, is_git):
    for rel in worktree_paths(root, is_git):
        p = PurePosixPath(rel)
        if p.name != "package.json" or "node_modules" in p.parts:
            continue
        rc_rel = str(p.parent / ".npmrc")
        rc = Path(os.path.join(str(root), *rc_rel.split("/")))
        if _is_link(str(rc)):
            continue
        if not rc.exists():
            rc.write_bytes(b"ignore-scripts=true\n")
            print("created %s" % rc_rel)
            continue
        data = rc.read_bytes()
        problems = []
        check_npmrc(data, None, lambda msg, _hard: problems.append(msg))
        if problems == [MSG_NO_IGNORE_SCRIPTS]:
            eol = b"\r\n" if b"\r\n" in data else b"\n"
            sep = b"" if not data or data.endswith(b"\n") else eol
            rc.write_bytes(data + sep + b"ignore-scripts=true" + eol)
            print("added ignore-scripts=true to %s" % rc_rel)


def cmd_init(args):
    root, is_git = find_root(args.repo)
    cfg_path = root / CONFIG_NAME
    if (cfg_path.exists() or cfg_path.is_symlink()) and not args.force:
        raise GuardError("%s already exists; use 'approve PATH' for changes, or 'init --force' to rebuild it" % CONFIG_NAME)
    if args.fix_npmrc:
        fix_npmrc(root, is_git)
    cfg = new_config()
    for path, data, mode in worktree_entries(root, is_git):
        if path == CONFIG_NAME:
            continue
        p = PurePosixPath(path)
        wanted = (p.name == "package.json" and "node_modules" not in p.parts) or p.name.lower() in LOCKFILES or is_sensitive(path)
        if wanted and not inspect_entry(path, data, mode, None):
            record(cfg, path, data)
    cfg_path.write_bytes(dump_config(cfg))
    print("repo-guard: wrote %s (%d files, %d package.json, %d lockfiles approved)"
          % (cfg_path, len(cfg["approved"]), len(cfg["packages"]), len(cfg["lockfiles"])))
    print("Anything flagged was NOT approved. Review it, fix it or run: approve PATH --force")
    return report(scan_snapshot(worktree_entries(root, is_git), cfg), "worktree after init", mode_name(cfg))


def cmd_approve(args):
    root, _is_git = find_root(args.repo)
    cfg = config_from_worktree(root)
    if cfg is None:
        raise GuardError("no %s here; run init first" % CONFIG_NAME)
    base = str(root) if args.repo else os.getcwd()
    real_root = os.path.realpath(str(root))
    refused, changed = [], 0
    for raw in args.paths:
        full = os.path.abspath(os.path.join(base, raw))
        # Resolve the folder (8.3 names, case, links) but never the file itself.
        real_full = os.path.join(os.path.realpath(os.path.dirname(full)), os.path.basename(full))
        rel = os.path.relpath(real_full, real_root)
        if rel == os.curdir or rel.startswith(os.pardir) or os.path.isabs(rel):
            refused.append("%s: outside the repository" % raw)
            continue
        rel = rel.replace(os.sep, "/")
        if rel == CONFIG_NAME:
            refused.append("%s: the config file itself cannot be approved" % rel)
            continue
        if _is_link(full):
            data, mode = os.fsencode(os.readlink(full)), "120000"
        elif os.path.isfile(full):
            with open(full, "rb") as fh:
                data, mode = fh.read(), "100644"
        else:
            refused.append("%s: not a file" % rel)
            continue
        findings = inspect_entry(rel, data, mode, None)
        hard = [m for m, h in findings if h]
        soft = [m for m, h in findings if not h]
        if hard:
            refused.append("%s: cannot be approved: %s" % (rel, "; ".join(hard)))
            continue
        if soft and not args.force:
            refused.append("%s: flagged (%s); review it and rerun with --force to approve it anyway" % (rel, "; ".join(soft)))
            continue
        record(cfg, rel, data)
        changed += 1
        print("approved %s" % rel)
    if changed:
        (root / CONFIG_NAME).write_bytes(dump_config(cfg))
    if refused:
        err("REPO-GUARD BLOCKED (approve): %d path(s) refused" % len(refused))
        for item in refused:
            err("  - " + item)
        return 1
    return 0


def tool_identity():
    tool = os.path.abspath(__file__)
    with open(tool, "rb") as fh:
        digest = sha256(fh.read())
    return tool, os.path.abspath(sys.executable), digest


def verify_self(expected):
    if expected is None:
        return
    _tool, _py, actual = tool_identity()
    if actual != expected.lower():
        raise GuardError("repo-guard itself changed since it was installed (expected %s, found %s); review the tool, then run install again"
                         % (expected[:12], actual[:12]))


def sh_quote(path):
    s = path.replace("\\", "/")
    if "'" in s:
        raise GuardError("path contains a single quote, refusing to write hooks: %s" % s)
    return "'%s'" % s


def hooks_dir(root):
    out = git(root, "rev-parse", "--git-path", "hooks").decode("utf-8", "surrogateescape").strip()
    p = Path(out)
    return p if p.is_absolute() else root / p


def _is_ours(path):
    return path.is_file() and not path.is_symlink() and HOOK_MARK.encode() in path.read_bytes()


def cmd_install(args):
    root, _ = find_root(args.repo, need_git=True)
    hooks_path = git_config(root, "core.hooksPath")
    if hooks_path:
        raise GuardError("core.hooksPath is set (%s), so Git would skip repo-guard hooks; unset it first" % hooks_path)
    tool, py, digest = tool_identity()
    hdir = hooks_dir(root)
    plan = []
    for name in HOOK_NAMES:
        target = hdir / name
        if (target.exists() or target.is_symlink()) and not _is_ours(target):
            if not args.force:
                raise GuardError("%s is a hook that is not repo-guard's; rerun with --force to back it up and replace it" % target)
            backup = hdir / (name + BACKUP_SUFFIX)
            if backup.exists() or backup.is_symlink():
                raise GuardError("backup already exists: %s" % backup)
            plan.append((target, backup))
        else:
            plan.append((target, None))
    current = git_config(root, ALIAS_KEY)
    foreign_alias = bool(current) and "safe-pull --expect-sha256" not in current
    if foreign_alias and not args.force:
        raise GuardError("git alias safe-pull already exists (%s); rerun with --force to replace it" % current)
    hdir.mkdir(parents=True, exist_ok=True)
    for target, backup in plan:
        if backup is not None:
            os.replace(str(target), str(backup))
            print("backed up %s -> %s" % (target.name, backup.name))
        script = "#!/bin/sh\n%s (repo-guard %s). Reinstall after updating the tool.\nexec %s -I %s hook --expect-sha256 %s %s \"$@\"\n" % (
            HOOK_MARK, VERSION, sh_quote(py), sh_quote(tool), digest, target.name)
        target.write_bytes(script.encode("utf-8"))
        os.chmod(str(target), 0o755)
    if foreign_alias:
        git(root, "config", "--local", ALIAS_BACKUP_KEY, current)
    git(root, "config", "--local", ALIAS_KEY, "!%s -I %s safe-pull --expect-sha256 %s" % (sh_quote(py), sh_quote(tool), digest))
    print("repo-guard installed in %s" % root)
    print("  hooks: %s" % ", ".join(HOOK_NAMES))
    print("  use 'git safe-pull' instead of 'git pull'")
    return 0


def cmd_uninstall(args):
    root, _ = find_root(args.repo, need_git=True)
    hdir = hooks_dir(root)
    for name in HOOK_NAMES:
        target, backup = hdir / name, hdir / (name + BACKUP_SUFFIX)
        if _is_ours(target):
            target.unlink()
            print("removed hook %s" % name)
            if backup.exists() or backup.is_symlink():
                os.replace(str(backup), str(target))
                print("restored previous %s" % name)
    current = git_config(root, ALIAS_KEY)
    if current and "safe-pull --expect-sha256" in current:
        git(root, "config", "--local", "--unset", ALIAS_KEY)
        previous = git_config(root, ALIAS_BACKUP_KEY)
        if previous:
            git(root, "config", "--local", ALIAS_KEY, previous)
            git(root, "config", "--local", "--unset", ALIAS_BACKUP_KEY)
        print("removed git alias safe-pull")
    return 0


def cmd_hook(args):
    verify_self(args.expect_sha256)
    root, _ = find_root(None, need_git=True)
    if args.name == "pre-commit":
        with BlobReader(root) as reader:
            cfg = config_from_spec(root, ":" + CONFIG_NAME, reader, {})
            issues = scan_snapshot(git_blobs(reader, index_entries(root)), cfg)
        if issues:
            err("Commit refused. Fix the files (or approve reviewed ones), then commit again.")
        return report(issues, "pre-commit", mode_name(cfg))
    if args.name == "pre-push":
        remote = args.args[0] if args.args else "origin"
        issues = pre_push(root, remote, sys.stdin.read())
        if issues:
            err("Push refused. Nothing was sent.")
        return report(issues, "pre-push", "per-commit config")
    if args.name in ("post-merge", "post-checkout", "post-rewrite"):
        if args.name == "post-rewrite":
            sys.stdin.read()
        cfg = config_from_worktree(root)
        issues = scan_snapshot(worktree_entries(root, True), cfg)
        if issues:
            err("!" * 72)
            err("REPO-GUARD ALERT after git %s: dangerous files are now on disk." % args.name)
            err("Do NOT run npm/yarn/pnpm/node or open this folder in an editor until this is fixed.")
            err("!" * 72)
        return report(issues, args.name, mode_name(cfg))
    raise GuardError("unknown hook: %s" % args.name)


def cmd_safe_pull(args):
    verify_self(args.expect_sha256)
    root, _ = find_root(args.repo, need_git=True)
    if git(root, "status", "--porcelain", "--untracked-files=no").strip():
        raise GuardError("working tree has uncommitted changes; commit or stash them first")
    ok, out = git_ok(root, "symbolic-ref", "--short", "-q", "HEAD")
    if not ok:
        raise GuardError("HEAD is detached; switch to a branch first")
    branch = out.decode().strip()
    remote = git_config(root, "branch.%s.remote" % branch)
    merge = git_config(root, "branch.%s.merge" % branch)
    if not remote or not merge:
        raise GuardError("branch %s has no upstream; set one with: git branch --set-upstream-to=<remote>/<branch>" % branch)
    if remote not in git(root, "remote").decode().split() or not merge.startswith("refs/heads/"):
        raise GuardError("upstream must be a named remote branch (got %s %s)" % (remote, merge))
    git(root, "-c", "fetch.recurseSubmodules=false", "fetch", "--no-tags", "--no-recurse-submodules", remote, merge)
    target = resolve_commit(root, "FETCH_HEAD")
    head = resolve_commit(root, "HEAD")
    if target == head or is_ancestor(root, target, head):
        print("repo-guard: already up to date.")
        return 0
    if not is_ancestor(root, head, target):
        raise GuardError("local branch and %s/%s have diverged; safe-pull only fast-forwards. "
                         "Inspect first with: scan --range HEAD..FETCH_HEAD" % (remote, merge[len("refs/heads/"):]))
    commits = git(root, "rev-list", "--reverse", "%s..%s" % (head, target)).decode().split()
    config_touched = bool(git(root, "rev-list", "--full-history", "%s..%s" % (head, target), "--", CONFIG_NAME).strip())
    issues, cache = [], {}
    with BlobReader(root) as reader:
        trusted = config_from_spec(root, head + ":" + CONFIG_NAME, reader, cache)
        if trusted is None:
            trusted = config_from_worktree(root)
        if config_touched and not args.trust_incoming_config:
            issues.append("%s changes in the incoming commits. Review: git diff HEAD FETCH_HEAD -- %s ; "
                          "then rerun: git safe-pull --trust-incoming-config" % (CONFIG_NAME, CONFIG_NAME))
        override = NOTSET if (config_touched and args.trust_incoming_config) else trusted
        issues.extend(scan_commits(root, reader, commits, override, cache))
        final_cfg = config_from_spec(root, target + ":" + CONFIG_NAME, reader, cache) if override is NOTSET else trusted
        issues.extend(scan_snapshot(git_blobs(reader, tree_entries(root, target)), final_cfg, label=target[:12] + " "))
    what = "safe-pull of %d commit(s) from %s" % (len(commits), remote)
    if issues:
        err("Nothing was checked out; your files are unchanged.")
        return report(issues, what, mode_name(final_cfg))
    if args.check_only:
        return report([], what + ", check only", mode_name(final_cfg))
    res = subprocess.run(_git_cmd(["-c", "submodule.recurse=false", "merge", "--ff-only", "--no-edit", target]), cwd=str(root))
    if res.returncode != 0:
        raise GuardError("fast-forward failed after a clean check")
    return report([], what, mode_name(final_cfg))


def build_parser():
    parser = argparse.ArgumentParser(prog="repo_guard.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version="repo-guard " + VERSION)
    sub = parser.add_subparsers(dest="command")
    sub.required = True

    p = sub.add_parser("scan", help="check the worktree (default), staged files, a commit or a range")
    p.add_argument("--repo", help="repository or folder to check (default: current directory)")
    what = p.add_mutually_exclusive_group()
    what.add_argument("--staged", action="store_true", help="check the Git index")
    what.add_argument("--ref", help="check the full tree of a commit")
    what.add_argument("--range", help="check every commit in A..B plus the final tree")
    cfg = p.add_mutually_exclusive_group()
    cfg.add_argument("--config-ref", help="read %s from this commit" % CONFIG_NAME)
    cfg.add_argument("--no-config", action="store_true", help="ignore %s (untrusted mode)" % CONFIG_NAME)
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("init", help="create %s from the current clean state" % CONFIG_NAME)
    p.add_argument("--repo")
    p.add_argument("--fix-npmrc", action="store_true", help="add ignore-scripts=true next to every package.json")
    p.add_argument("--force", action="store_true", help="rebuild an existing config")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("approve", help="record reviewed files in %s" % CONFIG_NAME)
    p.add_argument("paths", nargs="+")
    p.add_argument("--repo")
    p.add_argument("--force", action="store_true", help="approve files that are flagged (never hard blocks)")
    p.set_defaults(func=cmd_approve)

    p = sub.add_parser("install", help="install Git hooks and the 'git safe-pull' alias in one repository")
    p.add_argument("--repo")
    p.add_argument("--force", action="store_true", help="back up and replace foreign hooks or alias")
    p.set_defaults(func=cmd_install)

    p = sub.add_parser("uninstall", help="remove repo-guard hooks and alias")
    p.add_argument("--repo")
    p.set_defaults(func=cmd_uninstall)

    p = sub.add_parser("safe-pull", help="fetch, check every incoming commit, then fast-forward only if clean")
    p.add_argument("--repo")
    p.add_argument("--trust-incoming-config", action="store_true", help="accept reviewed changes to %s" % CONFIG_NAME)
    p.add_argument("--check-only", action="store_true", help="fetch and check, but do not update files")
    p.add_argument("--expect-sha256", help=argparse.SUPPRESS)
    p.set_defaults(func=cmd_safe_pull)

    p = sub.add_parser("hook", help=argparse.SUPPRESS)
    p.add_argument("--expect-sha256")
    p.add_argument("name")
    p.add_argument("args", nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_hook)
    return parser


def main(argv=None):
    if sys.version_info < (3, 8):
        err("REPO-GUARD BLOCKED: Python 3.8 or newer is required")
        return 1
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError):
            stream.reconfigure(errors="backslashreplace")
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except GuardError as exc:
        err("REPO-GUARD BLOCKED: %s" % exc)
        return 1
    except KeyboardInterrupt:
        err("REPO-GUARD BLOCKED: interrupted")
        return 1
    except Exception as exc:  # fail closed on anything unexpected
        err("REPO-GUARD BLOCKED: unexpected error, failing closed (%s: %s)" % (type(exc).__name__, exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
