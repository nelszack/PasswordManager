#!/usr/bin/env python3
"""Regenerate, check and audit the patched crates under vendor/.

Each crate in vendor/upstream.toml is a pinned crates.io release plus the patch
series in vendor/patches/<crate>/ (applied in file-name order). The trees under
vendor/<crate>/ are generated from those two inputs and checked in, so a normal
`cargo build` needs neither network access nor this script.

    sync   [CRATE...]       rewrite vendor/<crate> from upstream + patches
    check  [CRATE...]       fail if a checked-in tree differs from upstream + patches
                            (contents, file vs. symlink, and executable bits on POSIX)
    record CRATE NAME       save edits made in vendor/<crate> as the next patch
    audit  [CARGO-AUDIT-ARGS...]
                            run `cargo audit` against the upstream releases,
                            which the lockfile cannot show (Cargo records the
                            patched crates as path packages)

Generation: download the .crate (or reuse Cargo's download cache), verify its
SHA-256 against the manifest, unpack it, convert CRLF line endings to LF (the
repository checks text out with LF), drop the packaged Cargo.lock (Cargo ignores
a dependency's lockfile), then `git apply` each patch. See vendor/README.md.
"""

import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENDOR = ROOT / "vendor"
MANIFEST = VENDOR / "upstream.toml"
PATCHES = VENDOR / "patches"
DOWNLOAD_URL = "https://static.crates.io/crates/{name}/{name}-{version}.crate"
REGISTRY_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
# Packaging metadata removed from every unpacked crate.
DROPPED = ("Cargo.lock",)


def manifest():
    with MANIFEST.open("rb") as file:
        crates = tomllib.load(file)
    for name, entry in crates.items():
        if set(entry) != {"version", "checksum"}:
            sys.exit(f"{MANIFEST.relative_to(ROOT)}: [{name}] needs exactly version and checksum")
    return crates


def selected(crates, names):
    unknown = [name for name in names if name not in crates]
    if unknown:
        sys.exit(f"not in {MANIFEST.relative_to(ROOT)}: {', '.join(unknown)}")
    return names or list(crates)


def cached_crate(name, version):
    """The .crate from Cargo's download cache, if a build already fetched it."""
    cargo_home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
    for path in sorted((cargo_home / "registry" / "cache").glob(f"*/{name}-{version}.crate")):
        return path.read_bytes()
    return None


def fetch(name, entry):
    version, checksum = entry["version"], entry["checksum"]
    data = cached_crate(name, version)
    if data is None or hashlib.sha256(data).hexdigest() != checksum:
        request = urllib.request.Request(
            DOWNLOAD_URL.format(name=name, version=version),
            headers={"User-Agent": "vendor_crates.py (patched-crate regeneration)"},
        )
        with urllib.request.urlopen(request, timeout=60) as response:
            data = response.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != checksum:
        sys.exit(f"{name} {version}: SHA-256 {digest} does not match the manifest's {checksum}")
    return data


def unpack(name, entry, destination):
    """Unpack the pristine release into `destination` (which must not exist)."""
    prefix = f"{name}-{entry['version']}/"
    with tarfile.open(fileobj=io.BytesIO(fetch(name, entry)), mode="r:gz") as archive:
        members = archive.getmembers()
        if not all(member.name.startswith(prefix) for member in members):
            sys.exit(f"{name}: unexpected path layout in the .crate")
        with tempfile.TemporaryDirectory() as scratch:
            archive.extractall(scratch, members=members, filter="data")
            shutil.move(Path(scratch) / prefix, destination)
    for dropped in DROPPED:
        (destination / dropped).unlink(missing_ok=True)
    for path in sorted(destination.rglob("*")):
        if path.is_file():
            data = path.read_bytes()
            if b"\0" not in data and b"\r\n" in data:
                path.write_bytes(data.replace(b"\r\n", b"\n"))


def patches(name):
    return sorted((PATCHES / name).glob("*.patch"))


def git(args, cwd):
    result = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if result.returncode not in (0, 1) or (result.returncode == 1 and args[0] != "diff"):
        sys.exit(f"git {' '.join(args)} failed in {cwd}:\n{result.stderr}")
    return result.stdout


def apply(tree, series):
    # A throwaway repository makes `git apply` resolve paths from the crate root
    # wherever the temporary directory is.
    git(["init", "-q"], tree)
    for patch in series:
        # Write LF as the repository checks it out, whatever core.autocrlf says
        # (Git for Windows defaults it to true).
        result = subprocess.run(
            ["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf",
             "apply", "--whitespace=nowarn", str(patch)],
            cwd=tree, capture_output=True, text=True,
        )
        if result.returncode != 0:
            sys.exit(f"{patch.relative_to(ROOT)} does not apply:\n{result.stderr}")
    shutil.rmtree(tree / ".git")


def generate(name, entry, destination):
    unpack(name, entry, destination)
    apply(destination, patches(name))


def files(tree):
    """Map each non-directory entry under tree to its path, without following links."""
    found = {}
    for directory, subdirectories, names in os.walk(tree):
        for name in names + [entry for entry in subdirectories
                             if os.path.islink(os.path.join(directory, entry))]:
            path = Path(directory, name)
            found[path.relative_to(tree).as_posix()] = path
    return found


def kind(path):
    """What must match besides contents: a symlink's target, or a file's executable bit."""
    if path.is_symlink():
        return f"symlink to {os.readlink(path)}"
    if not path.is_file():
        return "special file"
    # Windows checkouts carry no mode bits, so only POSIX compares them.
    if os.name == "posix" and path.stat().st_mode & 0o111:
        return "executable file"
    return "file"


def differences(expected, actual):
    want, have = files(expected), files(actual)
    problems = [f"missing {path}" for path in sorted(want.keys() - have.keys())]
    problems += [f"unexpected {path}" for path in sorted(have.keys() - want.keys())]
    for path in sorted(want.keys() & have.keys()):
        wanted, found = kind(want[path]), kind(have[path])
        if wanted != found:
            problems.append(f"differs {path}: {found}, expected {wanted}")
        elif wanted in ("file", "executable file") \
                and want[path].read_bytes() != have[path].read_bytes():
            problems.append(f"differs {path}")
    return problems


def sync(names):
    crates = manifest()
    for name in selected(crates, names):
        with tempfile.TemporaryDirectory() as scratch:
            tree = Path(scratch) / name
            generate(name, crates[name], tree)
            shutil.rmtree(VENDOR / name, ignore_errors=True)
            shutil.copytree(tree, VENDOR / name)
        print(f"vendor/{name}: {name} {crates[name]['version']} + {len(patches(name))} patches")


def check(names):
    crates = manifest()
    failed = False
    for name in selected(crates, names):
        with tempfile.TemporaryDirectory() as scratch:
            tree = Path(scratch) / name
            generate(name, crates[name], tree)
            problems = differences(tree, VENDOR / name)
        if problems:
            failed = True
            print(f"vendor/{name} is not {name} {crates[name]['version']} + vendor/patches/{name}:")
            for problem in problems[:20]:
                print(f"  {problem}")
            if len(problems) > 20:
                print(f"  ... and {len(problems) - 20} more")
        else:
            print(f"vendor/{name}: matches {name} {crates[name]['version']} + {len(patches(name))} patches")
    if failed:
        sys.exit("Regenerate with `python3 scripts/vendor_crates.py sync`, or keep deliberate edits "
                 "with `python3 scripts/vendor_crates.py record CRATE NAME` (see vendor/README.md).")


def record(name, title):
    crates = manifest()
    selected(crates, [name])
    series = patches(name)
    number = int(series[-1].name[:4]) + 1 if series else 1
    patch = PATCHES / name / f"{number:04d}-{title}.patch"
    with tempfile.TemporaryDirectory() as scratch:
        generate(name, crates[name], Path(scratch) / "upstream")
        shutil.copytree(VENDOR / name, Path(scratch) / "vendored")
        # Explicit prefixes override diff.noprefix/diff.mnemonicPrefix settings.
        diff = git(["diff", "--no-index", "--no-color", "--no-renames", "--src-prefix=a/",
                    "--dst-prefix=b/", "--", "upstream", "vendored"], scratch)
    if not diff:
        sys.exit(f"vendor/{name} already matches upstream + patches: nothing to record")
    # Make the paths crate-relative, so the patch applies from the crate root.
    lines = []
    for line in diff.splitlines(keepends=True):
        if line.startswith(("diff --git ", "--- ", "+++ ")):
            for side in ("a/", "b/"):
                for tree in ("upstream/", "vendored/"):
                    line = line.replace(side + tree, side)
        lines.append(line)
    patch.parent.mkdir(parents=True, exist_ok=True)
    patch.write_text("".join(lines), encoding="utf-8", newline="\n")
    try:
        check([name])
    except SystemExit:
        patch.unlink()
        raise SystemExit(f"the recorded patch does not reproduce vendor/{name}; removed {patch.name}")
    print(f"wrote {patch.relative_to(ROOT)}; describe it in vendor/patches/{name}/README.md")


def audit(arguments):
    crates = manifest()
    lockfile = ["# Upstream releases of the patched crates in vendor/ (scripts/vendor_crates.py audit).",
                "version = 4"]
    for name, entry in sorted(crates.items()):
        lockfile += ["", "[[package]]", f'name = "{name}"', f'version = "{entry["version"]}"',
                     f'source = "{REGISTRY_SOURCE}"', f'checksum = "{entry["checksum"]}"']
    with tempfile.TemporaryDirectory() as scratch:
        path = Path(scratch) / "Cargo.lock"
        path.write_text("\n".join(lockfile) + "\n", encoding="utf-8")
        # Run from the root so .cargo/audit.toml's reviewed exceptions apply.
        result = subprocess.run(["cargo", "audit", "--file", str(path), *arguments], cwd=ROOT)
    sys.exit(result.returncode)


def main():
    command, *arguments = sys.argv[1:] or ["--help"]
    if command == "sync":
        sync(arguments)
    elif command == "check":
        check(arguments)
    elif command == "record" and len(arguments) == 2:
        record(*arguments)
    elif command == "audit":
        audit(arguments)
    else:
        print(__doc__)
        sys.exit(0 if command in ("-h", "--help") else 2)


if __name__ == "__main__":
    main()
