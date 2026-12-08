"""Measure Rust edit-compile-test loop times for this workspace.

Each incremental sample starts from a fully built, unmodified tree, makes one
edit to one source file, and times the command. Two edits are measured: `body`
adds a statement to a function the program uses (a typical fix), and `item`
adds a new private function to the file (adding or removing code). Repeated
edits without the rebuild in between are misleading: Rust's incremental cache
then makes a second near-identical edit almost free. Clean cases remove build
output first.

    python3 scripts/measure_build_times.py --output ../build-times/main.json
    python3 scripts/measure_build_times.py --only incremental --runs 3

Results are only comparable between runs on the same machine.
"""
import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKSPACE_PACKAGES = [
    "password_manager", "pm-contracts", "pm-platform", "pm-client", "pm-mobile",
    "pm-core", "pm-service", "pm-desktop",
]

BUILD_GUI = ["cargo", "build", "--locked", "--bin", "pm"]
BUILD_CLI = ["cargo", "build", "--locked", "--no-default-features", "--bin", "pm"]

# Each area: the file edited and the focused test command a contributor runs
# while working there. Paths list the layouts this script has known; the first
# existing one is used.
AREAS = {
    "vault": {
        "files": ["crates/pm-core/src/vault/query.rs", "src/vault/query.rs"],
        "function": "pub(super) fn search_items(&self, filter: &SearchFilter)",
        "test": {
            "crates/pm-core": ["cargo", "test", "--locked", "-p", "pm-core", "--lib",
                                "vault::test::normalized_search"],
            ".": ["cargo", "test", "--locked", "--lib", "vault::test::normalized_search"],
        },
        "builds": {"gui": BUILD_GUI, "cli": BUILD_CLI},
    },
    "server": {
        "files": ["crates/pm-service/src/server/commands.rs", "src/server/commands.rs"],
        "function": "fn handle_command(",
        "test": {
            "crates/pm-service": ["cargo", "test", "--locked", "-p", "pm-service", "--lib",
                                  "server::approvals::tests"],
            ".": ["cargo", "test", "--locked", "--lib", "server::approvals::tests"],
        },
        "builds": {"gui": BUILD_GUI, "cli": BUILD_CLI},
    },
    "gui": {
        "files": ["crates/pm-desktop/src/gui/presentation.rs", "src/gui/presentation.rs"],
        "function": "pub(super) fn theme(&self) -> Theme {",
        "test": {
            "crates/pm-desktop": ["cargo", "test", "--locked", "-p", "pm-desktop", "--lib",
                                  "gui::presentation::tests::themes_keep"],
            ".": ["cargo", "test", "--locked", "--bin", "pm",
                  "gui::presentation::tests::themes_keep"],
        },
        "builds": {"gui": BUILD_GUI},
    },
    "cli": {
        "files": ["src/app/output.rs"],
        "function": "fn cli_error(message: &str) -> String {",
        "test": {},
        "builds": {"gui": BUILD_GUI, "cli": BUILD_CLI},
    },
}


def run(command, log, env=None):
    started = time.monotonic()
    log.parent.mkdir(parents=True, exist_ok=True)
    with open(log, "a", encoding="utf-8") as out:
        out.write(f"\n$ {' '.join(command)}\n")
        out.flush()
        result = subprocess.run(command, cwd=ROOT, stdout=out, stderr=subprocess.STDOUT,
                                env=env)
    elapsed = time.monotonic() - started
    if result.returncode != 0:
        raise SystemExit(f"command failed ({result.returncode}): {' '.join(command)}; see {log}")
    return elapsed


def first_existing(paths):
    for path in paths:
        if (ROOT / path).exists():
            return path
    raise SystemExit(f"none of {paths} exist")


def test_command(area):
    for marker, command in area["test"].items():
        if (ROOT / marker / "Cargo.toml").exists() and (marker != "." or not any(
                (ROOT / other / "Cargo.toml").exists() for other in area["test"] if other != ".")):
            return command
    return None


def edited(original, kind, function, index):
    """`original` with one edit: a statement in `function`'s body, or a new item."""
    text = original.decode("utf-8")
    if kind == "item":
        return (text + f"\n#[allow(dead_code)]\nfn __pm_build_probe() -> u64 {{ {1000 + index} }}\n"
                ).encode()
    signature = text.index(function)
    body = text.index("{\n", signature) + 2
    return (text[:body] + f"    std::hint::black_box({1000 + index}u64);\n" + text[body:]).encode()


def incremental(path, function, kind, command, runs, log):
    source = ROOT / path
    original = source.read_bytes()
    times = []
    try:
        for index in range(runs):
            source.write_bytes(original)
            run(command, log)  # the unmodified tree, fully built
            source.write_bytes(edited(original, kind, function, index))
            times.append(run(command, log))
    finally:
        source.write_bytes(original)
    return times


def summary(times):
    return {"median_s": round(statistics.median(times), 2), "min_s": round(min(times), 2),
            "max_s": round(max(times), 2), "samples": [round(t, 2) for t in times]}


def unit_data(timings_dir):
    """Per-unit compile time from Cargo's timing report (workspace units only)."""
    reports = sorted(timings_dir.glob("cargo-timing-*.html"), key=lambda p: p.stat().st_mtime)
    if not reports:
        return None
    text = reports[-1].read_text(encoding="utf-8")
    match = re.search(r"const UNIT_DATA = (\[.*?\]);", text, re.S)
    total = re.search(r"<td>Total time:</td><td>([0-9.]+)s", text)
    units = json.loads(match.group(1)) if match else []
    ours = sorted(
        ({"unit": f"{u['name']} {u.get('target', '').strip()}".strip(),
          "duration_s": round(u["duration"], 2),
          "rmeta_s": round(u.get("rmeta_time") or 0, 2)}
         for u in units if u["name"] in WORKSPACE_PACKAGES),
        key=lambda u: -u["duration_s"])
    return {"total_s": float(total.group(1)) if total else None, "workspace_units": ours,
            "units": len(units)}


def clean_build(command, log, full, timings_out):
    if full:
        run(["cargo", "clean"], log)
    else:
        present = [p for p in WORKSPACE_PACKAGES if p == "password_manager" or
                   (ROOT / "crates" / p / "Cargo.toml").exists()]
        run(["cargo", "clean", "--locked"] + [arg for p in present for arg in ("-p", p)], log)
    timings = ROOT / "target" / "cargo-timings"
    shutil.rmtree(timings, ignore_errors=True)
    elapsed = run(command + ["--timings"], log)
    data = unit_data(timings)
    if timings_out:
        timings_out.mkdir(parents=True, exist_ok=True)
        for report in timings.glob("cargo-timing-*.html"):
            shutil.copy(report, timings_out / report.name)
    return elapsed, data


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--clean-runs", type=int, default=3)
    parser.add_argument("--only", choices=["incremental", "clean", "full-clean"], action="append")
    parser.add_argument("--areas", nargs="*", default=list(AREAS))
    parser.add_argument("--edits", nargs="*", choices=["body", "item"], default=["body", "item"])
    # Keep results outside target/: the clean cases delete it.
    parser.add_argument("--output", type=Path, default=ROOT.parent / "build-times" / "run.json")
    args = parser.parse_args()
    args.output = args.output.resolve()
    only = set(args.only or ["incremental", "clean", "full-clean"])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    log = args.output.with_suffix(".log")
    log.write_text("", encoding="utf-8")
    head = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                          capture_output=True, text=True).stdout.strip()
    rustc = subprocess.run(["rustc", "--version"], capture_output=True, text=True).stdout.strip()
    results = {"head": head, "rustc": rustc, "platform": sys.platform,
               "cpus": os.cpu_count(), "incremental": {}, "clean": {}}

    def save():
        args.output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    if "full-clean" in only:
        for name, command in (("cli", BUILD_CLI), ("gui", BUILD_GUI),
                              ("cli-check", ["cargo", "check", "--locked",
                                             "--no-default-features", "--bin", "pm"])):
            elapsed, data = clean_build(command, log, True,
                                        args.output.parent / f"timings-full-{name}")
            results["clean"][f"full-{name}"] = {"seconds": round(elapsed, 1), "timings": data}
            print(f"full clean {name}: {elapsed:.1f}s", flush=True)
            save()
    if "clean" in only:
        for name, command in (("cli", BUILD_CLI), ("gui", BUILD_GUI)):
            run(command, log)  # dependencies present
            times, data = [], None
            for _ in range(args.clean_runs):
                elapsed, data = clean_build(command, log, False,
                                            args.output.parent / f"timings-workspace-{name}")
                times.append(elapsed)
            results["clean"][f"workspace-{name}"] = {**summary(times), "timings": data}
            print(f"workspace clean {name}: {summary(times)}", flush=True)
            save()
    if "incremental" in only:
        for area_name in args.areas:
            area = AREAS[area_name]
            path = first_existing(area["files"])
            cases = dict(area["builds"])
            test = test_command(area)
            if test:
                cases["test"] = test
            for case, command in cases.items():
                for kind in args.edits:
                    times = incremental(path, area["function"], kind, command, args.runs, log)
                    key = f"{area_name}/{case}/{kind}"
                    results["incremental"][key] = {"file": path, "command": " ".join(command),
                                                   **summary(times)}
                    print(f"{key}: {summary(times)}", flush=True)
                    save()
    save()
    print(f"wrote {args.output}")


if __name__ == "__main__":
    main()
