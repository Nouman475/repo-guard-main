# repo-guard

Standalone, fail-closed protection for Git repositories. It is built mainly for
Node.js projects (anything with a `package.json`), and it checks any repository.

- **One file**: `repo_guard.py`. It needs Python 3.8+ (standard library only) and Git 2.x.
- **Cross-platform**: Windows (Git for Windows), macOS and Linux.
- **Reads, never runs**: files and Git objects are read as plain data. It never
  imports project code, never runs npm, and never checks out incoming code before checking it.
- **Blocks, never warns**: every finding gives exit code 1. There are no warning
  levels and no skip switches. The only way past a finding is to fix it, or to
  approve that exact file after reviewing it (hard findings can never be approved).

## Quick start (per repository, only when you decide to)

```sh
python -I /path/to/repo_guard.py scan                 # check a repo (current folder)
python -I /path/to/repo_guard.py init --fix-npmrc     # record the reviewed state in .repo-guard.json
python -I /path/to/repo_guard.py install              # add Git hooks + the `git safe-pull` alias
git safe-pull                                         # use this instead of `git pull`
```

Commit `.repo-guard.json` so your team shares the same approvals.

## Commands

| Command | What it does |
|---|---|
| `scan` | Checks the working folder, including ignored files on disk. Works without Git too. |
| `scan --staged` / `--ref REV` / `--range A..B` | Checks the index, the full tree of a commit, or every commit in a range plus the final tree. |
| `scan --config-ref REV` / `--no-config` | Uses the config from a commit, or ignores the config (untrusted mode). |
| `init [--fix-npmrc] [--force]` | Creates `.repo-guard.json` from the current state. It approves only files that have **no** findings. `--fix-npmrc` adds `ignore-scripts=true` next to every `package.json`. |
| `approve PATH... [--force]` | Records reviewed files. Flagged files need `--force`. Hard findings are always refused. |
| `install [--force]` | Writes the `pre-commit`, `pre-push`, `post-merge`, `post-checkout` and `post-rewrite` hooks and the `git safe-pull` alias into that one repo. It refuses foreign hooks unless you pass `--force`, which backs them up. |
| `uninstall` | Removes only repo-guard hooks and alias, and restores any backups. |
| `safe-pull [--check-only] [--trust-incoming-config]` | Fetches objects only, checks every incoming commit and the final tree, and fast-forwards only if everything is clean. |

## How trust works

- **Untrusted mode** (no `.repo-guard.json`): strict pattern checks.
  - Lifecycle scripts, non-registry dependencies and external lockfile entries all block.
- **Trusted mode** (with `.repo-guard.json`):
  - npm scripts must equal the approved set.
  - Sensitive files must match their approved SHA-256.
  - Non-registry dependencies, external lockfile entries and packages with install scripts must have been approved.
  - Hashes ignore the BOM and CRLF/LF differences, so Windows checkouts match.
- **Hooks pin the tool**: each hook stores the tool's SHA-256. If `repo_guard.py`
  changes, every hook blocks until you run `install` again.
- **safe-pull trusts only your HEAD config**:
  - An incoming change to `.repo-guard.json` blocks.
  - To accept it, review it with `git diff HEAD FETCH_HEAD -- .repo-guard.json`, then run `git safe-pull --trust-incoming-config`.
  - Each commit is checked separately, so a payload that is added and then deleted is still caught.

## What blocks

**Hard: these can never be approved**
- Known incident signatures (file hashes and markers).
- Loader names: an extension-less `init`, `*.orc`, `config.bat`.
- VS Code tasks that run when the folder is opened, and automatic tasks switched on.
- npm scripts that download or decode and run code:
  - download tools (curl, wget, certutil, bitsadmin);
  - PowerShell download/expression cmdlets and encoded commands;
  - piping into a shell or interpreter;
  - inline node or python code;
  - node pointed at a font, image or other asset.
- `package.json` `main`/`bin` pointing at a non-code file.
- `.npmrc` problems:
  - missing `ignore-scripts=true`;
  - settings that start programs (`node-options`, `script-shell`, `onload-script`, `git`, `editor`, and others);
  - `strict-ssl=false`;
  - unapproved registries.
- A `package.json` with no `.npmrc` next to it.
- Yarn Berry: `.yarnrc.yml` without `enableScripts: false`, and the `exec:` protocol.
- Unresolved merge entries, and invalid `package.json` or lockfiles.

**Flagged: these can be approved per exact file after review**
- Obfuscation:
  - long `_0x` identifiers;
  - heavy parseInt-with-hex math;
  - large hex or base64 blobs;
  - code hidden after long runs of spaces;
  - Trojan Source bidi characters;
  - decode-then-run patterns and escaped `require`.
- Disguised files:
  - fonts or images whose bytes do not match their extension;
  - assets carrying script code;
  - native executables under any name;
  - extension-less files containing JavaScript.
- SVG with script or event handlers.
- Symlinks and submodules.
- Executable types (`.exe`, `.dll`, `.vbs`, `.jar`, `.node`, and others).
- Lifecycle and pre/post scripts.
- `git`/`github:`/`file:`/URL dependencies.
- Lockfile entries from outside the registries.
- New packages with install scripts.
- Sensitive auto-run files: in trusted mode they must be approved, and they are always checked for process, network and decoding code. They are:
  - `*.config.js|ts|mjs|cjs` (vite, postcss, tailwind, next, webpack, eslint...);
  - `.*rc.js`, `.pnpmfile.cjs`, `.yarnrc*`, `nodemon.json`, `binding.gyp`, `.gitmodules`, `.envrc`;
  - shell scripts;
  - `.vscode`, `.devcontainer`, `.husky`, `.github/workflows`, `.github/actions`, `.yarn/plugins|releases|sdks|patches`;
  - Python auto-run files (`setup.py`, `conftest.py`, `*.pth`).
- `requirements*.txt` that install from URLs or change the package index.

## Notes

- **Each `package.json` needs a committed `.npmrc`** containing `ignore-scripts=true`. This is what stops install scripts from running.
- **`post-*` hooks can only alert**, because Git has already written the files. Use `git safe-pull`, never plain `git pull`.
- **Install is refused when `core.hooksPath` is set**, because Git would ignore the hooks.
- **Run the tests** (they use temporary repositories only): `python -I test_repo_guard.py`
