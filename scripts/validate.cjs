const fs = require("node:fs");
const path = require("node:path");
const { spawnSync, spawn } = require("node:child_process");

const root = path.resolve(__dirname, "..");
const [major, minor] = process.versions.node.split(".").map(Number);
if (major < 26 || (major === 26 && minor < 7)) throw new Error("Validation requires Node.js 26.7 or newer");
// Debug and test builds on Windows link with the rust-lld that ships with the
// toolchain: an edit-and-rebuild loop is 9-18% faster than with link.exe.
// Release packaging (release.yml) calls cargo directly and keeps the platform
// linker. Set the variable yourself to choose another linker.
const windowsLinker = "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER";
if (process.platform === "win32" && !process.env[windowsLinker]) process.env[windowsLinker] = "rust-lld.exe";
function run(command, args, announce = true, artifacts = null, env = process.env) {
    if (announce) console.log(`\n> ${command} ${args.join(" ")}`);
    const result = spawnSync(command, args, {
        cwd: root,
        env,
        stdio: artifacts ? ["inherit", "pipe", "inherit"] : "inherit",
        encoding: "utf8",
        maxBuffer: 16 * 1024 * 1024
    });
    if (artifacts && result.stdout) {
        for (const line of result.stdout.split("\n")) {
            let message;
            try { message = JSON.parse(line); } catch { /* Test output is plain text. */ }
            if (message?.reason === "compiler-artifact") artifacts.push(message);
            if (!["compiler-artifact", "build-script-executed", "build-finished"].includes(message?.reason)) {
                process.stdout.write(`${line}\n`);
            }
        }
    }
    if (result.error) throw result.error;
    if (result.status !== 0) process.exit(result.status || 1);
}

// Bound process startup concurrency; each file still receives Node's native parser.
async function checkScripts(files) {
    let next = 0;
    const failures = new Map();
    await Promise.all(Array.from({ length: Math.min(4, require("node:os").availableParallelism()) }, async () => {
        while (next < files.length) {
            const file = files[next++];
            await new Promise(resolve => {
                const child = spawn(process.execPath, ["--check", file], { cwd: root, stdio: ["ignore", "pipe", "pipe"] });
                let output = "";
                child.stdout.on("data", data => { output += data; });
                child.stderr.on("data", data => { output += data; });
                child.on("error", error => { failures.set(file, error.message); });
                child.on("close", code => {
                    if (code !== 0 && !failures.has(file)) failures.set(file, output || `exit ${code}`);
                    resolve();
                });
            });
        }
    }));
    for (const file of files) if (failures.has(file)) console.error(`${file}:\n${failures.get(file)}`);
    if (failures.size) throw new Error(`${failures.size} script syntax checks failed`);
}

// A [patch.crates-io] entry whose version no longer matches the resolved crate is
// ignored with only a warning, silently dropping the vendored fix. Cargo records
// such entries as [[patch.unused]] in the lockfile.
function checkPatchesApplied() {
    const lockfile = "Cargo.lock";
    const file = path.join(root, lockfile);
    if (fs.existsSync(file) && fs.readFileSync(file, "utf8").includes("[[patch.unused]]")) {
        throw new Error(`${lockfile} lists [[patch.unused]]: a patched crate under vendor/ no longer `
            + "matches the version the dependency graph resolves, so Cargo is building the unpatched "
            + "registry crate. Move vendor/upstream.toml to the new version and rebase its patches "
            + "(vendor/README.md), or hold back the dependency update that moved past it.");
    }
}

// Coverage mode instruments only workspace crates through cargo-llvm-cov's rustc
// wrapper, so dependencies built by the earlier steps are reused unchanged.
function coverageEnvironment() {
    // Keep instrumented artifacts in their own target directory, so ordinary
    // tests and Clippy never reuse them and dependencies stay built between runs.
    const coverageTarget = path.resolve(root, process.env.CARGO_TARGET_DIR || "target", "coverage");
    const result = spawnSync("cargo", ["llvm-cov", "show-env", "--sh"], {
        cwd: root, encoding: "utf8",
        env: { ...process.env, CARGO_TARGET_DIR: coverageTarget }
    });
    if (result.error) throw result.error;
    if (result.status !== 0) throw new Error(`cargo llvm-cov show-env failed:\n${result.stderr}`);
    const env = { ...process.env, CARGO_TARGET_DIR: coverageTarget };
    for (const line of result.stdout.split("\n").filter(Boolean)) {
        // Values are single-quoted only when they contain shell metacharacters.
        const match = /^export ([A-Za-z_][A-Za-z0-9_]*)=(?:'([^']*)'|([^'"\\\s$`]*))$/.exec(line);
        if (!match) throw new Error(`Unexpected cargo llvm-cov show-env output: ${line}`);
        env[match[1]] = match[2] ?? match[3];
    }
    return env;
}

// The application: the `pm` package and the crates it is built from. The root
// package is the only default workspace member, so name these explicitly.
const cliPackages = ["password_manager", "pm-core", "pm-service", "pm-cli"].flatMap(name => ["-p", name]);
const appPackages = [...cliPackages, "-p", "pm-desktop"];

async function main() {
    const mode = process.argv[2] || "all";
    if (process.argv.length > 3 || !["all", "rust", "rust-tests", "rust-checks", "extension"].includes(mode)) {
        throw new Error("Usage: node scripts/validate.cjs [all|rust|rust-tests|rust-checks|extension]");
    }

    if (mode === "all") {
        const results = await Promise.allSettled(["rust", "extension"].map(lane => new Promise((resolve, reject) => {
            const child = spawn(process.execPath, [__filename, lane], { cwd: root, stdio: "inherit" });
            child.on("error", reject);
            child.on("close", code => code === 0 ? resolve() : reject(new Error(`${lane} validation failed (${code})`)));
        })));
        const failures = results.filter(result => result.status === "rejected");
        if (failures.length) throw new AggregateError(failures.map(result => result.reason),
            failures.map(result => result.reason.message).join("; "));
        return;
    }
    if (mode === "extension") {
        run(process.execPath, ["scripts/build_extension.cjs", "--check"]);
        run(process.execPath, ["scripts/package_extension.cjs", "--check"]);
        // Check every script, including extracted services and browser-test helpers.
        console.log("\n> Check all extension scripts");
        await checkScripts(fs.readdirSync(path.join(root, "extension"), { recursive: true }).sort()
            .filter(entry => /\.(?:js|cjs)$/.test(entry)).map(entry => path.join("extension", entry)));
        run(process.execPath, ["extension/check_unit_coverage.cjs"]);
    }
    if (mode !== "extension") {
        checkPatchesApplied();
        if (mode !== "rust-tests") {
            run("cargo", ["fmt", "--all", "--", "--check"]);
            const python = process.platform === "win32" ? "python" : "python3";
            run(python, ["scripts/check_dependency_boundaries.py"]);
            // The patched crates under vendor/ are upstream releases + vendor/patches.
            run(python, ["scripts/vendor_crates.py", "check"]);
            run("cargo", ["clippy", "--locked", ...appPackages, "-p", "pm-contracts", "-p", "pm-client", "-p", "pm-platform", "-p", "pm-bridge", "--all-targets", "--all-features", "--", "-D", "warnings"]);
            // The CLI/server build without the desktop crate or its renderer.
            run("cargo", ["check", "--locked", "--no-default-features", "--all-targets", ...cliPackages]);
        }
        if (mode === "rust-checks") return;
        // PM_RUST_COVERAGE_LCOV=PATH runs the same tests instrumented, writes an lcov
        // report to PATH, and enforces the line-coverage gate (CI's Linux leg).
        const coverageReport = process.env.PM_RUST_COVERAGE_LCOV;
        const coveredPackages = [...appPackages, "-p", "pm-contracts", "-p", "pm-client", "-p", "pm-platform", "-p", "pm-bridge"];
        const testEnv = coverageReport ? coverageEnvironment() : process.env;
        // Drop earlier counters and workspace test binaries so the report covers only this run.
        if (coverageReport) run("cargo", ["llvm-cov", "clean", "--workspace"], true, null, testEnv);
        const artifacts = [];
        // Exercise the small components independently of the application: their
        // tests must not accidentally rely on features enabled by the full build.
        run("cargo", ["test", "--locked", "-p", "pm-contracts", "-p", "pm-client", "-p", "pm-platform", "-p", "pm-bridge",
            "--features", "pm-platform/clipboard"], true, null, testEnv);
        // These desktop packages share the same resolved dependency features. Build and
        // run their harnesses together rather than resolving the graph for each one.
        const desktopPackages = ["iced_tiny_skia", "iced_winit"];
        if (process.platform === "linux") desktopPackages.push("accesskit_unix");
        run("cargo", ["test", "--locked", ...desktopPackages.flatMap(name => ["-p", name]), "--lib"], true, null, testEnv);
        if (process.platform === "linux") {
            // Keep workspace protocol packages separate: combining them changes their
            // dependency feature sets and stops testing the existing configurations.
            run("cargo", ["test", "--locked", "-p", "atspi-common", "--lib"], true, null, testEnv);
        }
        // Coverage measures the application and extracted libraries together,
        // excluding the vendored protocol crates' own tests.
        run("cargo", ["test", "--locked", "--all-features", ...(coverageReport ? coveredPackages : appPackages),
            "--message-format=json-render-diagnostics"], true, artifacts, testEnv);
        // Cargo reports the exact executable path, including custom target directories
        // and platform suffixes. Reuse it without another build or feature resolution.
        const executable = artifacts.find(artifact => artifact.target.name === "pm"
            && artifact.target.kind.includes("bin") && !artifact.profile.test && artifact.executable)?.executable;
        if (!executable) throw new Error("Cargo did not report the pm integration-test executable");
        run(executable, ["generate-command-reference", "--check"], true, null, testEnv);
        run(executable, ["generate-command-contract", "--check"], true, null, testEnv);
        if (coverageReport) {
            run("cargo", ["llvm-cov", "report", ...coveredPackages, "--lcov", "--output-path", coverageReport,
                "--fail-under-lines", "65"], true, null, testEnv);
        }
    }

}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
