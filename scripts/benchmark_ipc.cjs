#!/usr/bin/env node
"use strict";
// Opt-in production-binary benchmark. All processes inherit a synthetic profile.
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { spawn, spawnSync, execFileSync } = require("node:child_process");
const root = path.resolve(__dirname, "..");
const args = process.argv.slice(2);
const option = (name, fallback) => args.includes(name) ? args[args.indexOf(name) + 1] : fallback;
const samples = Number(option("--samples", "15"));
const profile = option("--profile", "release");
if (!Number.isInteger(samples) || samples < 3 || samples > 100 || !["release", "dev"].includes(profile)) throw Error("Invalid samples or profile");
const output = path.resolve(option("--output", `test-results/benchmarks/ipc-${Date.now()}`));
fs.mkdirSync(output, { recursive: true });
if (fs.readdirSync(output).length) throw Error("Choose a fresh output directory");
const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "pm-ipc-bench-"));
const env = { ...process.env, PM_DATA_DIR: path.join(sandbox, "data"), PM_CONFIG_DIR: path.join(sandbox, "config"), NO_COLOR: "1" };
delete env.COMPLETE;
// --bin-dir runs prebuilt binaries (pm, pm-bridge and examples/ipc_latency) without building,
// so builds of two revisions can be measured in alternating rounds.
const binDir = option("--bin-dir");
const binary = path.join(binDir ? path.resolve(binDir) : path.join(root, "target", profile === "dev" ? "debug" : profile), process.platform === "win32" ? "pm.exe" : "pm");
const driver = path.join(path.dirname(binary), "examples", process.platform === "win32" ? "ipc_latency.exe" : "ipc_latency");
const password = "synthetic-benchmark-Glacier!7284-Only";
const records = [];
const now = () => process.hrtime.bigint();
function record(name, values) {
    const sorted = [...values].sort((a, b) => a - b);
    const percentile = q => sorted[Math.min(sorted.length - 1, Math.ceil(q * sorted.length) - 1)];
    records.push({ name, unit: "ns/op", median_ns: percentile(.5), p95_ns: percentile(.95), p99_ns: percentile(.99), samples_ns: values });
}
function run(command, argv, input = "", stdio = "pipe", timeout = 300000) {
    const result = spawnSync(command, argv, { cwd: root, env, input, stdio, encoding: "utf8", timeout, maxBuffer: 8 * 1024 * 1024 });
    if (result.error || result.status !== 0) throw Error(`${path.basename(command)} ${argv.join(" ")} failed: ${result.error || result.stderr || result.stdout}`);
    return result.stdout;
}
const pm = (argv, input) => run(binary, argv, input);
// On Windows the detached server inherits every inheritable handle of `pm start`,
// including captured output pipes, which would keep spawnSync waiting after exit.
const startServer = () => run(binary, ["start"], "", "ignore");
const bridgeBinary = path.join(path.dirname(binary), process.platform === "win32" ? "pm-bridge.exe" : "pm-bridge");
// One bridge process, as one extension instance has; requests share its port.
function openBridge() {
    const host = spawn(bridgeBinary, [], { cwd: root, env, stdio: ["pipe", "pipe", "pipe"] });
    let buffered = Buffer.alloc(0), nextId = 1;
    const pending = new Map();
    const failAll = error => { for (const done of pending.values()) done.reject(error); pending.clear(); };
    host.on("error", failAll);
    host.on("exit", code => failAll(Error(`bridge exited: ${code}`)));
    host.stderr.resume();
    host.stdout.on("data", bytes => {
        buffered = Buffer.concat([buffered, bytes]);
        while (buffered.length >= 4) {
            const length = os.endianness() === "LE" ? buffered.readUInt32LE(0) : buffered.readUInt32BE(0);
            if (length > 1024 * 1024) return failAll(Error("oversized native response"));
            if (buffered.length < 4 + length) break;
            const response = JSON.parse(buffered.subarray(4, 4 + length));
            buffered = buffered.subarray(4 + length);
            const done = pending.get(response.id);
            if (!done) throw Error(`unexpected native response ${response.id}`);
            pending.delete(response.id);
            if (!response.success) done.reject(Error(response.error)); else done.resolve();
        }
    });
    const request = (action, fields = {}) => new Promise((resolve, reject) => {
        const id = nextId++;
        const body = Buffer.from(JSON.stringify({ ...fields, id, action }));
        const header = Buffer.alloc(4);
        if (os.endianness() === "LE") header.writeUInt32LE(body.length); else header.writeUInt32BE(body.length);
        const timer = setTimeout(() => reject(Error("native response timed out")), 10000);
        pending.set(id, { resolve: () => { clearTimeout(timer); resolve(); }, reject: error => { clearTimeout(timer); reject(error); } });
        host.stdin.write(Buffer.concat([header, body]));
    });
    return { request, close: () => { host.stdin.end(); host.kill(); } };
}
// A listing needs its filter: the vault's payment cards (none here, so one small page).
const CARDS = { kind: "payment-card" };
async function nativeSamples(action, fields) {
    const bridge = openBridge();
    try {
        const times = [];
        // The first exchange is an untimed warmup.
        for (let i = 0; i <= samples; i++) {
            const started = now();
            await bridge.request(action, fields);
            if (i > 0) times.push(Number(now() - started));
        }
        record(action === "status" ? "native_status_warm" : `native_${action}_warm`, times);
    } finally { bridge.close(); }
}
// Status while the bulk lane stays busy: the bridge's control lane keeps it fast.
async function nativeStatusUnderLoad() {
    const bridge = openBridge();
    let running = true;
    const bulk = Array.from({ length: 4 }, async () => { while (running) await bridge.request("getAutofillItems", CARDS); });
    try {
        await bridge.request("status");
        const times = [];
        for (let i = 0; i < samples; i++) {
            const started = now();
            await bridge.request("status");
            times.push(Number(now() - started));
        }
        record("native_status_during_bulk", times);
    } finally { running = false; await Promise.allSettled(bulk); bridge.close(); }
}
(async () => {
    let serverStarted = false;
    try {
        if (!binDir) run("cargo", ["build", "--locked", "--no-default-features", ...(profile === "release" ? ["--release"] : []), "--bin", "pm", "--bin", "pm-bridge", "--example", "ipc_latency"], "", "pipe", 3600000);
        const starts = [];
        for (let i = 0; i < samples; i++) {
            const started = now(); startServer(); serverStarted = true;
            starts.push(Number(now() - started));
            pm(["kill"]); serverStarted = false;
        }
        record("cli_start_ready", starts);
        startServer(); serverStarted = true;
        const creates = [], unlocks = [];
        let file;
        for (let i = 0; i < samples; i++) {
            const started = now();
            const created = JSON.parse(pm(["--json", "--password-stdin", "new"], `${password}\n${password}\n`));
            creates.push(Number(now() - started));
            if (!created.data?.unlocked) throw Error("created vault was not opened");
            file = created.data.file;
            pm(["lock"]);
            const opening = now();
            pm(["--password-stdin", "unlock", "--vault", file], `${password}\n`);
            unlocks.push(Number(now() - opening));
        }
        record("cli_create_ready_production_kdf", creates);
        record("cli_unlock_production_kdf", unlocks);
        pm(["--password-stdin", "add", "--name", "Synthetic benchmark", "--username", "fixture", "--no-copy"], "synthetic-item-secret\n");
        for (const [name, argv] of [["status", ["status"]], ["list", ["list"]], ["get", ["get", "--id", "1"]]]) {
            pm(argv); const times = [];
            for (let i = 0; i < samples; i++) { const started = now(); pm(argv); times.push(Number(now() - started)); }
            record(`cli_${name}_process`, times);
        }
        await nativeSamples("status");
        await nativeSamples("getAutofillItems", CARDS);
        await nativeStatusUnderLoad();
        const raw = JSON.parse(run(driver, [String(samples * 40), path.join(env.PM_DATA_DIR, file), password]));
        records.push(...raw);
        const summary = { schema_version: 1, workload_version: 1, profile, samples, machine: { platform: process.platform, release: os.release(), cpu: os.cpus()[0]?.model }, revision: binDir ? `prebuilt:${path.resolve(binDir)}` : execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim(), kdf: "Production parameters read from the synthetic vault header; pure Argon2id timed separately. CLI timings include process creation and output collection.", records };
        fs.writeFileSync(path.join(output, "summary.json"), JSON.stringify(summary, null, 2) + "\n");
        console.log(JSON.stringify(summary));
    } finally {
        if (serverStarted) pm(["kill"]);
        fs.rmSync(sandbox, { recursive: true, force: true });
    }
})().catch(error => { console.error(error); process.exitCode = 1; });
