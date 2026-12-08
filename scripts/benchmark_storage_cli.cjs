#!/usr/bin/env node
"use strict";
// Opt-in production-binary benchmark: wall time of `pm add` and `pm update`
// (one CLI process each, through the running server) on a large synthetic
// vault saved as a single file and after `pm storage migrate`. Every process
// uses a synthetic profile in a temporary directory; key files avoid timing
// Argon2id, which both formats share.
//
//   node scripts/benchmark_storage_cli.cjs --items 10000 --samples 25 --output DIR
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const net = require("node:net");
const { spawnSync, execFileSync } = require("node:child_process");
const root = path.resolve(__dirname, "..");
const args = process.argv.slice(2);
const option = (name, fallback) => args.includes(name) ? args[args.indexOf(name) + 1] : fallback;
const samples = Number(option("--samples", "25"));
const items = Number(option("--items", "10000"));
const profile = option("--profile", "release");
if (!Number.isInteger(samples) || samples < 3 || samples > 200 || !Number.isInteger(items) || items < 1 || items > 50000 || !["release", "dev"].includes(profile)) throw Error("Invalid samples, items or profile");
const output = path.resolve(option("--output", `test-results/benchmarks/storage-cli-${Date.now()}`));
fs.mkdirSync(output, { recursive: true });
if (fs.readdirSync(output).length) throw Error("Choose a fresh output directory");
// Short sandbox path: Unix socket paths are limited to 108 bytes. Created
// after the build, which can outlast temporary-directory cleanup.
let sandbox, env = { ...process.env, NO_COLOR: "1" };
delete env.COMPLETE;
function makeSandbox() {
    sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "pmsb-"));
    env = { ...env, PM_DATA_DIR: path.join(sandbox, "d"), PM_CONFIG_DIR: path.join(sandbox, "c") };
}
const binDir = option("--bin-dir");
const binary = path.join(binDir ? path.resolve(binDir) : path.join(root, "target", profile === "dev" ? "debug" : profile), process.platform === "win32" ? "pm.exe" : "pm");
const records = [];
const now = () => process.hrtime.bigint();
function record(name, values) {
    const sorted = [...values].sort((a, b) => a - b);
    const percentile = q => sorted[Math.min(sorted.length - 1, Math.ceil(q * sorted.length) - 1)];
    records.push({ name, unit: "ns/op", median_ns: percentile(.5), p95_ns: percentile(.95), p99_ns: percentile(.99), samples_ns: values });
}
function run(command, argv, input = "", stdio = "pipe", timeout = 600000, cwd = sandbox) {
    const result = spawnSync(command, argv, { cwd: cwd ?? root, env, input, stdio, encoding: "utf8", timeout, maxBuffer: 64 * 1024 * 1024 });
    if (result.error || result.status !== 0) throw Error(`${path.basename(command)} ${argv.join(" ")} failed: ${result.error || result.stderr || result.stdout}`);
    return result.stdout;
}
let port;
const pm = (argv, input) => run(binary, ["--port", String(port), ...argv], input);
async function unusedPort() {
    const listener = net.createServer();
    await new Promise(resolve => listener.listen(0, "127.0.0.1", resolve));
    const value = listener.address().port;
    await new Promise(resolve => listener.close(resolve));
    return value;
}
function timed(argv, input) {
    const started = now();
    pm(argv, input);
    return Number(now() - started);
}
(async () => {
    let serverStarted = false;
    try {
        if (!binDir) run("cargo", ["build", "--locked", "--no-default-features", ...(profile === "release" ? ["--release"] : []), "--bin", "pm"], "", "pipe", 3600000, root);
        makeSandbox();
        port = await unusedPort();
        // Realistic logins: name, site, username and a 20-character password.
        const csv = ["name,url,username,password,notes"];
        for (let i = 0; i < items; i++) csv.push(`Synthetic ${i},https://site-${i}.example.test,user${i}@example.test,Pw-${String(i).padStart(8, "0")}-synthetic,note ${i}`);
        const logins = path.join(sandbox, "logins.csv");
        fs.writeFileSync(logins, csv.join("\n") + "\n");
        run(binary, ["--port", String(port), "start"], "", "ignore");
        serverStarted = true;
        const results = {};
        for (const format of ["single-file", "transaction"]) {
            const key = path.join(sandbox, `${format}.key`);
            const created = JSON.parse(pm(["--json", "new", "--name", format, "--key", key]));
            if (!created.ok) throw Error("vault creation failed");
            pm(["import", "--path", logins]);
            if (format === "transaction") pm(["storage", "migrate", "--key", key, "--yes"]);
            const status = JSON.parse(pm(["--json", "storage", "status"])).data;
            if (status.format !== format) throw Error(`expected ${format}, got ${status.format}`);
            pm(["--password-stdin", "add", "--name", "warmup", "--no-copy"], "synthetic-warmup-secret\n");
            const adds = [], edits = [];
            for (let i = 0; i < samples; i++) {
                adds.push(timed(["--password-stdin", "add", "--name", `Added ${i}`, "--username", "bench", "--no-copy"], "synthetic-added-secret\n"));
                edits.push(timed(["update", "--id", String(1 + (i * 397) % items), "--username", `edited-${format}-${i}`]));
            }
            record(`cli_add_${items}_${format}`, adds);
            record(`cli_update_${items}_${format}`, edits);
            results[format] = JSON.parse(pm(["--json", "storage", "status"])).data;
            pm(["lock"]);
        }
        const summary = { schema_version: 1, workload_version: 1, profile, samples, items, machine: { platform: process.platform, release: os.release(), cpu: os.cpus()[0]?.model }, revision: binDir ? `prebuilt:${path.resolve(binDir)}` : execFileSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).trim(), storage: results, note: "Wall time of one CLI process per operation (process creation, authenticated request, durable save). Key-file vaults; vaults imported from the same synthetic CSV.", records };
        fs.writeFileSync(path.join(output, "summary.json"), JSON.stringify(summary, null, 2) + "\n");
        const ms = ns => (ns / 1e6).toFixed(1);
        for (const r of records) console.log(`${r.name.padEnd(36)} median ${ms(r.median_ns).padStart(8)} ms  p95 ${ms(r.p95_ns).padStart(8)} ms`);
        console.log(JSON.stringify({ storage: results }));
    } finally {
        if (serverStarted) { try { pm(["kill"]); } catch { /* already stopped */ } }
        if (sandbox) fs.rmSync(sandbox, { recursive: true, force: true });
    }
})().catch(error => { console.error(error); process.exitCode = 1; });
