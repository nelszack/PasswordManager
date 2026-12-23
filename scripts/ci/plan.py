"""Select CI suites and reuse only a successful, identical-tree PR run."""
import argparse
import io
import json
import os
from pathlib import Path
import subprocess
import urllib.parse
import urllib.request
import zipfile

SUITES = ("rust", "extension", "browser", "cloud", "fuzz", "rust_audit", "npm_audit", "mobile_contract")


# Audited dedicated Rust test modules; new/unrecognized source paths keep the
# conservative production-source rule. Integration fixtures cannot ship either.
RUST_TEST_INPUTS = frozenset((
    "crates/pm-core/src/encryption_tests.rs", "crates/pm-core/src/config_tests.rs",
    "crates/pm-core/src/benchmarks.rs", "crates/pm-core/src/vault_tests.rs",
    "crates/pm-core/src/password_tests.rs", "crates/pm-core/src/vault/mobile_sync_tests.rs",
    "crates/pm-core/src/vault/benchmarks.rs", "crates/pm-service/src/cli_tests.rs",
    "crates/pm-service/src/server_tests.rs", "crates/pm-service/src/native_messaging_tests.rs",
    "crates/pm-bridge/src/mux_tests.rs", "crates/pm-bridge/src/request_tests.rs",
    "crates/pm-bridge/src/test_port.rs",
))


def cache_inputs_changed(paths):
    """Refresh default-branch caches even when identical-tree proofs reuse tests."""
    return paths is None or any(
        Path(path).name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "rust-toolchain")
        or path.startswith((".cargo/", ".github/", "scripts/ci/"))
        for path in paths
    )


def select(paths):
    selected = set()
    for path in paths:
        if (path in ("README.md", "SECURITY.md", "LICENSE", "vendor/README.md",
                     "vendor/fontdb-compat/README.md")
                or path.endswith(".md") and path.startswith(
                    ("docs/", "vendor/patches/", "fuzz/", "sync-server/", "android/"))):
            # Other Markdown under vendor/ is upstream's, so editing it fails the
            # vendor tree check like any other file there.
            continue
        if path.startswith(".github/") or path.startswith("scripts/ci/"):
            return set(SUITES)
        if path in ("Cargo.toml", "Cargo.lock"):
            selected.update(SUITES)
        elif path.startswith("tests/") or path in RUST_TEST_INPUTS:
            selected.add("rust")
        elif (path.startswith(("crates/pm-desktop/", "assets/"))
              and path != "crates/pm-desktop/Cargo.toml"):
            # Only the desktop app compiles these; the CLI used by the browser,
            # cloud, and fuzz jobs is built without it.
            selected.add("rust")
        elif path.startswith("crates/pm-cli/") and path != "crates/pm-cli/Cargo.toml":
            # CLI dispatch: the browser and cloud jobs drive the pm binary; no
            # fuzz target reaches it.
            selected.update(("rust", "browser", "cloud"))
        elif path.startswith("crates/"):
            selected.update(("rust", "browser", "cloud", "fuzz"))
            if path.endswith("/Cargo.toml"):
                selected.add("rust_audit")
        elif path.startswith(("src/", "vendor/")) or path == "scripts/vendor_crates.py":
            selected.update(("rust", "browser", "cloud", "fuzz"))
            if path in ("vendor/upstream.toml", "scripts/vendor_crates.py"):
                # The upstream releases behind vendor/ are audited separately.
                selected.add("rust_audit")
        elif path.startswith("fuzz/"):
            selected.add("fuzz")
            if path == "fuzz/Cargo.toml":
                selected.add("rust_audit")
        elif path.startswith("sync-server/") or path == "scripts/test_cloud_sync.py":
            selected.add("cloud")
            if path == "sync-server/main.go":
                # A Rust test checks its vault size limit against the shared one.
                selected.add("rust")
        elif path.startswith("android/"):
            # Run the existing headless contract consistency test independently
            # of platform/desktop validation. Android builds select themselves.
            if path.endswith(".kt"):
                selected.add("mobile_contract")
            elif path == "android/app/src/test/resources/login_field_rules.json":
                # pm-contracts checks its autofill rules against this fixture.
                selected.add("rust")
        elif path.startswith("extension/"):
            if path.endswith(".test.js") or path in ("extension/test_harness.cjs", "extension/check_unit_coverage.cjs"):
                selected.add("extension")
                continue
            selected.update(("extension", "browser"))
            if path in ("extension/command_contract.js", "extension/command_contract.d.ts",
                        "extension/shared_rules.js"):
                selected.add("rust")
        elif path in ("package.json", "package-lock.json"):
            selected.update(("extension", "browser", "npm_audit"))
        elif path == "playwright.config.cjs":
            selected.add("browser")
        elif path in ("scripts/package_extension.cjs", "scripts/firefox_manifest.cjs"):
            selected.update(("extension", "browser"))
        elif path == "scripts/build_extension.cjs":
            selected.update(("extension", "browser", "rust"))
        elif path == "scripts/validate.cjs":
            selected.update(("extension", "rust"))
        elif path == "scripts/android_instrumentation.sh":
            # Android-only; the separate Android workflow selects itself by path.
            continue
        elif path in ("scripts/test_gui_accessibility.py", "scripts/gui_screenshots.py"):
            selected.add("rust")
        elif path in ("docs/commands.html", "docs/commands.template.html"):
            selected.add("rust")
        else:
            # New build inputs must not silently bypass validation.
            return set(SUITES)
    return selected


def git(*args, quiet=False):
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL if quiet else None)


def ensure_commits(*revisions):
    """Fetch only the endpoint commits a shallow checkout lacks; no history is needed."""
    missing = []
    for revision in revisions:
        try:
            git("cat-file", "-e", f"{revision}^{{commit}}", quiet=True)
        except subprocess.CalledProcessError:
            missing.append(revision)
    if missing:
        git("fetch", "--no-tags", "--depth=1", "origin", *missing)


def changed_paths(event_name, event):
    if event_name == "pull_request":
        pr = event["pull_request"]
        # A pull_request checkout is GitHub's test merge of the head into the
        # current base. Its first-parent diff is exactly what the PR changes in
        # the tested tree, and needs only a depth-2 checkout.
        parents = git("rev-list", "--parents", "-n", "1", "HEAD").decode().split()[1:]
        if len(parents) == 2 and parents[1] == pr["head"]["sha"]:
            revisions = [parents[0], "HEAD"]
        else:
            # Other checkouts compare from the merge base, which needs history.
            revisions = [f'{pr["base"]["sha"]}...{pr["head"]["sha"]}']
    elif event_name == "push" and event.get("before", "").strip("0"):
        ensure_commits(event["before"], event["after"])
        revisions = [event["before"], event["after"]]
    else:
        return None
    # Include both sides of renames and all deletions, without API pagination limits.
    return git("diff", "--no-renames", "--name-only", "-z", *revisions).decode().split("\0")[:-1]


def planner_changed(paths):
    """Whether the selection code or workflows changed, so their own tests must run."""
    return paths is None or any(path.startswith((".github/", "scripts/ci/")) for path in paths)


class ArtifactRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, *args, **kwargs):
        redirected = super().redirect_request(request, *args, **kwargs)
        if redirected is not None:
            redirected.remove_header("Authorization")
        return redirected


class GitHub:
    def __call__(self, route, raw=False):
        request = urllib.request.Request(
            f'{os.environ.get("GITHUB_API_URL", "https://api.github.com")}/{route}',
            headers={"Authorization": f'Bearer {os.environ["GH_TOKEN"]}',
                     "Accept": "application/vnd.github+json"},
        )
        with urllib.request.build_opener(ArtifactRedirect()).open(request, timeout=20) as response:
            data = response.read()
        return data if raw else json.loads(data)


def reusable_run(api, repo, sha, tree, run_id, workflow, required):
    """Only merged, same-repository PRs with an uploaded successful-run proof qualify."""
    prefix = f"repos/{repo}"
    prs = api(f"{prefix}/commits/{sha}/pulls?per_page=100")
    heads = {pr["head"]["sha"] for pr in prs
             if pr.get("merged_at") and pr.get("merge_commit_sha") == sha
             and (pr["head"].get("repo") or {}).get("full_name") == repo}
    if not heads:
        return None
    workflow_id = api(f"{prefix}/actions/runs/{run_id}")["workflow_id"]
    for head in heads:
        query = urllib.parse.urlencode({"event": "pull_request", "status": "success",
                                       "head_sha": head, "per_page": 100})
        runs = api(f"{prefix}/actions/workflows/{workflow_id}/runs?{query}")["workflow_runs"]
        for run in runs:
            if (run["event"] != "pull_request" or run["conclusion"] != "success"
                    or run["head_sha"] != head
                    or (run.get("head_repository") or {}).get("full_name") != repo):
                continue
            artifacts = api(f'{prefix}/actions/runs/{run["id"]}/artifacts?per_page=100')["artifacts"]
            for artifact in artifacts:
                if artifact["name"] != f"{workflow}-tested-tree" or artifact["expired"]:
                    continue
                archive = api(f'{prefix}/actions/artifacts/{artifact["id"]}/zip', raw=True)
                with zipfile.ZipFile(io.BytesIO(archive)) as files:
                    proof = json.loads(files.read("tested-tree.json"))
                tested = proof.pop("suites", [])
                if (required <= set(tested) and proof == {"tree": tree, "run_id": str(run["id"]),
                             "run_attempt": str(run["run_attempt"]), "repository": repo,
                             "workflow": workflow, "event": "pull_request"}):
                    return run["html_url"]
    return None


# Jobs each selected suite requires. Shared helper jobs (such as the CI CLI
# build) are not listed: their failure still fails the result job, and their
# dependents would then be unexpectedly skipped.
WORKFLOW_JOBS = {
    "ci": {"test": "rust", "rust-checks": "rust", "macos-intel": "rust",
           "mobile-contract": "mobile_contract", "extension": "extension", "cloud-sync": "cloud",
           "browser-e2e": "browser", "browser-real": "browser", "browser-coverage": "browser"},
    "security": {"rustsec": "rust_audit", "npm-audit": "npm_audit"},
    "fuzz": {"fuzz": "fuzz"},
}


def check_results(jobs, workflow, event):
    if jobs["plan"]["result"] != "success":
        raise ValueError("CI planning failed")
    selected = jobs["plan"]["outputs"]
    expected = {name for name, suite in WORKFLOW_JOBS[workflow].items()
                if selected[suite] == "true"}
    if workflow == "security" and event == "pull_request" and expected:
        expected.add("dependency-review")
    for name, job in jobs.items():
        allowed = ("success",) if name in expected else ("success", "skipped")
        if job["result"] not in allowed:
            raise ValueError(f"{name}: {job['result']}")
    if expected - jobs.keys():
        raise ValueError(f"Missing checks: {expected - jobs.keys()}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workflow", choices=("ci", "security", "fuzz"), required=True)
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--finish", action="store_true")
    args = parser.parse_args()
    event_name = os.environ["GITHUB_EVENT_NAME"]
    if args.finish:
        check_results(json.loads(os.environ["RESULTS"]), args.workflow, event_name)
        return
    tree = git("rev-parse", "HEAD^{tree}").decode().strip()
    if args.record:
        proof = {"tree": tree, "run_id": os.environ["GITHUB_RUN_ID"],
                 "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
                 "repository": os.environ["GITHUB_REPOSITORY"],
                 "workflow": args.workflow, "event": event_name,
                 "suites": sorted(suite for suite in set(WORKFLOW_JOBS[args.workflow].values())
                                  if json.loads(os.environ["SELECTED"])[suite] == "true")}
        Path("tested-tree.json").write_text(json.dumps(proof) + "\n")
        return
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    try:
        paths = changed_paths(event_name, event)
        selected = select(paths) if paths is not None else set(SUITES)
    except (subprocess.CalledProcessError, KeyError, UnicodeError) as error:
        print(f"Could not determine changed files; running all suites: {error}")
        paths = None
        selected = set(SUITES)
    reused = None
    if event_name == "push" and os.environ["GITHUB_REF"] == "refs/heads/main":
        try:
            required = selected & set(WORKFLOW_JOBS[args.workflow].values())
            reused = reusable_run(GitHub(), os.environ["GITHUB_REPOSITORY"],
                                  os.environ["GITHUB_SHA"], tree,
                                  os.environ["GITHUB_RUN_ID"], args.workflow, required)
        except Exception as error:
            # Unavailable APIs, expired artifacts, and incomplete PR runs run tests.
            print(f"Could not verify prior PR result; running selected tests: {error}")
    if reused:
        selected.clear()
    cache_warm = (event_name == "push" and os.environ["GITHUB_REF"] == "refs/heads/main"
                  and cache_inputs_changed(paths))
    if cache_warm:
        # Main owns the caches future PRs can restore. A successful PR proof
        # does not populate that cache scope, so do not skip these builds.
        if args.workflow == "ci":
            selected.add("rust")
        elif args.workflow == "fuzz":
            selected.add("fuzz")
    outputs = {suite: str(suite in selected).lower() for suite in SUITES}
    outputs["cache_warm"] = str(cache_warm).lower()
    outputs["reused"] = str(bool(reused)).lower()
    outputs["self_test"] = str(planner_changed(paths)).lower()
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        for key, value in outputs.items():
            output.write(f"{key}={value}\n")
    summary = (f"Reused successful PR tests for identical tree `{tree}`: {reused}\n"
               if reused else f"Selected suites: {', '.join(sorted(selected)) or 'none (documentation only)'}\n")
    if cache_warm:
        summary += "Main cache warming required by build-input changes (independent of PR proof reuse).\n"
    print(summary)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as output:
        output.write(summary)


if __name__ == "__main__":
    main()
