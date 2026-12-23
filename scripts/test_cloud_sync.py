#!/usr/bin/env python3
"""Exercise two isolated pm processes against the actual Go sync server.

Run after `cargo build --locked`: python3 scripts/test_cloud_sync.py
Only temporary test profiles, generated test credentials, and loopback ports are used.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(predicate, description):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError(f"Timed out: {description}")


class Device:
    def __init__(self, binary, root):
        self.binary, self.root, self.port = binary, root, free_port()
        self.env = dict(os.environ, PM_CONFIG_DIR=str(root / "config"), PM_DATA_DIR=str(root / "data"))
        self.env.pop("COMPLETE", None)
        self.log = open(root / "server.log", "w+")
        self.process = subprocess.Popen([binary, "--port", str(self.port), "run"], env=self.env,
                                        stdout=self.log, stderr=self.log)
        wait_for(lambda: self.run("status", ok=None).returncode == 0, "local server startup")

    def run(self, *args, ok=True):
        result = subprocess.run([self.binary, "--port", str(self.port), *args], env=self.env,
                                capture_output=True, text=True, timeout=125)
        if ok is not None:
            assert (result.returncode == 0) == ok, (args, result.stdout, result.stderr)
        return result

    def names(self):
        result = self.run("--json", "view")
        return json.loads(result.stdout)["data"]

    def data(self, *args):
        """A command's JSON `data`; human-readable output is for people, not scripts."""
        return json.loads(self.run("--json", *args).stdout)["data"]

    def set_automatic(self, enabled):
        path = self.root / "config" / "config.toml"
        text = path.read_text()
        text = text.replace("automatic = true", f"automatic = {str(enabled).lower()}") if not enabled else text.replace("automatic = false", "automatic = true")
        path.write_text(text)

    def close(self):
        with contextlib.suppress(Exception):
            self.run("kill", ok=None)
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.log.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pm", type=Path, default=ROOT / "target" / "debug" / "pm")
    args = parser.parse_args()
    binary = str(args.pm.resolve())
    with tempfile.TemporaryDirectory(prefix="pm-sync-test-") as temporary:
        root = Path(temporary)
        server_binary = root / "pm-sync"
        subprocess.run(["go", "build", "-o", str(server_binary), "."], cwd=ROOT / "sync-server", check=True)
        remote_home = root / "remote"
        storage = remote_home / ".local" / "share" / "pm-sync"
        token = root / "device-token"
        # Enrollment output contains a revocation ID, not the secret token itself.
        subprocess.run([str(server_binary), "--data", str(storage), "--add-device", "test",
                        "--credential-file", str(token)], check=True, capture_output=True)
        cloud_port = free_port()
        url = f"http://127.0.0.1:{cloud_port}"
        server_log = open(root / "cloud.log", "w+")
        cloud = subprocess.Popen([str(server_binary), "--data", str(storage), "--listen",
                                  f"127.0.0.1:{cloud_port}"], stdout=server_log, stderr=server_log)
        devices = []
        try:
            def reachable():
                try:
                    urllib.request.urlopen(url + "/v1/vaults", timeout=1)
                except urllib.error.HTTPError as error:
                    return error.code == 401
                except (OSError, urllib.error.URLError):
                    return False
                return False
            wait_for(reachable, "cloud server startup")
            for name in ("laptop", "desktop"):
                profile = root / name
                profile.mkdir()
                devices.append(Device(binary, profile))
            laptop, desktop = devices
            version = json.loads(subprocess.run([str(server_binary), "--version"], check=True, capture_output=True, text=True).stdout)
            assert version["protocol"] == 2 and version["features"] == "sync-v2", version
            subprocess.run([str(server_binary), "--data", str(storage), "--health-check", url], check=True, capture_output=True)
            laptop.run("sync", "connect", url, "--token-file", str(token))
            desktop.run("sync", "connect", url, "--token-file", str(token))
            local_token = desktop.root / "config" / "sync-token"
            old_config = (desktop.root / "config" / "config.toml").read_bytes()
            old_token = local_token.read_bytes()
            invalid_token = root / "invalid-token"
            invalid_token.write_text("f" * 64 + "\n")
            for destination, credential in [(url, invalid_token), (f"http://127.0.0.1:{free_port()}", token)]:
                desktop.run("sync", "connect", destination, "--token-file", str(credential), ok=False)
                assert (desktop.root / "config" / "config.toml").read_bytes() == old_config
                assert local_token.read_bytes() == old_token
            print("PASS: manual connection failures preserve configuration and credentials")
            key = root / "external-test.key"
            laptop.run("new", "--key", str(key), "--locked")
            laptop.run("unlock", "--key", str(key))
            laptop.run("add", "--name", "Initial", "--generate-password", "--no-copy")
            # Every local vault is transaction storage; the cloud carries
            # portable snapshots.
            assert laptop.data("storage", "status")["frames"] >= 1
            # Creating a vault on the server needs an administrator's permit.
            refused = laptop.run("sync", "enable", ok=False)
            assert "permit" in refused.stderr, refused.stderr
            device_id = hashlib.sha256(token.read_text().strip().encode()).hexdigest()
            subprocess.run([str(server_binary), "--data", str(storage), "--allow-create", device_id],
                           check=True, capture_output=True)
            laptop.run("sync", "enable")
            remote_id = laptop.data("sync", "vaults")[0]["id"]
            desktop.run("sync", "pull")
            desktop.run("unlock", "--key", str(key))
            assert "Initial" in str(desktop.names())
            # The downloaded snapshot became transaction storage on its first unlock.
            assert desktop.data("storage", "status")["frames"] == 0
            print("PASS: new-device download, authenticated unlock and conversion")

            laptop.run("update", "--id", "1", "--name", "Automatic remote edit")
            wait_for(lambda: "Automatic remote edit" in str(desktop.names()), "automatic upload and notification download")
            print("PASS: automatic synchronization between independent vaults")

            # Stop automatic transfers so both devices edit the same remote base.
            for device in devices:
                device.set_automatic(False)
            time.sleep(2.2)
            laptop.run("update", "--id", "1", "--name", "Laptop conflict")
            desktop.run("update", "--id", "1", "--name", "Desktop conflict")
            laptop.run("sync", "now")
            conflict = desktop.run("sync", "now", ok=False)
            assert "conflict" in conflict.stderr.lower()
            assert "Desktop conflict" in str(desktop.names())
            assert "Laptop conflict" in str(laptop.names())
            desktop.run("sync", "pull", remote_id, ok=False)
            desktop.run("sync", "pull", remote_id, "--copy")
            assert len(list((desktop.root / "data").glob("*.enc"))) == 2
            checkpoints = [json.loads(p.read_text()) for p in (desktop.root / "data").glob("*.sync.json")]
            assert sorted(s["enabled"] for s in checkpoints) == [False, True]
            print("PASS: concurrent edits preserve both copies and allow a disabled comparison download")

            review = desktop.data("sync", "conflicts")
            def resolve(review, ok=True):
                arguments = ["sync", "resolve", "--review", review["token"]]
                for item in review["items"]:
                    for field in item["fields"]:
                        side = "remote" if field["field"] == "username" else "local"
                        arguments.extend(["--choose", f"{item['id']}:{field['field']}:{side}"])
                return desktop.run(*arguments, ok=ok)

            desktop.run("update", "--id", "1", "--username", "desktop-user")
            stale = resolve(review, ok=False)
            assert "changed since review" in stale.stderr.lower()
            review = desktop.data("sync", "conflicts")
            laptop.run("update", "--id", "1", "--username", "cloud-user")
            laptop.run("sync", "now")
            stale = resolve(review, ok=False)
            assert "changed since review" in stale.stderr.lower()
            original_files = set((desktop.root / "data").glob("*.enc"))
            review = desktop.data("sync", "conflicts")
            result = resolve(review)
            assert "recovery copies" in result.stdout.lower()
            recovery = set((desktop.root / "data").glob("*.enc")) - original_files
            assert len(recovery) == 2
            laptop.run("sync", "now")
            for device in devices:
                items = str(device.names())
                assert "Desktop conflict" in items and "cloud-user" in items
            # Old consent cannot be replayed after resolution.
            resolve(review, ok=False)
            # Recoveries retain both original versions and can actually unlock.
            recovered_names = []
            for path in recovery:
                checkpoint = json.loads(path.with_suffix(".sync.json").read_text())
                assert checkpoint["enabled"] is False
                desktop.run("lock")
                desktop.run("unlock", "--vault-file", path.name, "--key", str(key))
                recovered = str(desktop.names())
                recovered_names.append(recovered)
                if "desktop-user" in recovered:
                    assert checkpoint["version"] is None and checkpoint["digest"] is None
                    # This older local version must not masquerade as current.
                    enabled = desktop.run("sync", "enable", ok=False)
                    assert "conflict" in enabled.stderr.lower()
                    assert str(desktop.names()) == recovered
                    desktop.run("sync", "disable")
            assert any("Desktop conflict" in name and "desktop-user" in name for name in recovered_names)
            assert any("Laptop conflict" in name and "cloud-user" in name for name in recovered_names)
            desktop.run("lock")
            # Use the original enabled binding, not one of the comparison copies.
            active_filename = next(p.name.removesuffix(".sync.json") + ".enc"
                                   for p in (desktop.root / "data").glob("*.sync.json")
                                   if json.loads(p.read_text())["enabled"])
            desktop.run("unlock", "--vault-file", active_filename, "--key", str(key))
            print("PASS: stale review rejection, mixed-field resolution, convergence and decryptable encrypted recovery copies")

            # Re-enabling a disabled vault downloads the cloud changes made meanwhile.
            desktop.run("sync", "disable")
            laptop.run("update", "--id", "1", "--name", "Changed while disabled")
            laptop.run("sync", "now")
            desktop.run("sync", "now", ok=False)
            assert "Changed while disabled" not in str(desktop.names())
            desktop.run("sync", "enable")
            assert "Changed while disabled" in str(desktop.names())
            print("PASS: re-enabling sync downloads changes made while it was disabled")

            # A restored backup of a synchronized layout never replaces the
            # cloud copy unseen: unchanged, it takes the cloud copy; edited,
            # it is compared and reported as a conflict.
            def restart_desktop(restore_from=None):
                desktop.run("lock")
                desktop.close()
                if restore_from is not None:
                    shutil.rmtree(desktop.root / "data")
                    shutil.copytree(restore_from, desktop.root / "data")
                devices[1] = Device(binary, desktop.root)
                devices[1].run("unlock", "--vault-file", active_filename, "--key", str(key))
                return devices[1]

            backup = root / "desktop-backup"
            desktop.run("lock")
            desktop.close()
            shutil.copytree(desktop.root / "data", backup)
            devices[1] = desktop = Device(binary, desktop.root)
            desktop.run("unlock", "--vault-file", active_filename, "--key", str(key))
            desktop.run("update", "--id", "1", "--name", "Edited after the backup")
            desktop.run("sync", "now")
            laptop.run("sync", "now")
            assert "Edited after the backup" in str(laptop.names())
            desktop = restart_desktop(backup)
            assert "Edited after the backup" not in str(desktop.names())
            desktop.run("sync", "now")
            assert "Edited after the backup" in str(desktop.names())
            desktop = restart_desktop(backup)
            desktop.run("update", "--id", "1", "--name", "Edited in the restored backup")
            restored = desktop.run("sync", "now", ok=False)
            assert "conflict" in restored.stderr.lower(), restored.stderr
            laptop.run("sync", "now")
            names = str(laptop.names())
            assert "Edited after the backup" in names and "Edited in the restored backup" not in names
            print("PASS: a restored backup never replaces the cloud copy unseen")

            # Server persistence must survive a restart without changing the version.
            before = laptop.data("sync", "vaults")
            cloud.terminate()
            cloud.wait(timeout=10)
            cloud = subprocess.Popen([str(server_binary), "--data", str(storage), "--listen",
                                      f"127.0.0.1:{cloud_port}"], stdout=server_log, stderr=server_log)
            wait_for(reachable, "cloud restart")
            assert laptop.data("sync", "vaults") == before
            print("PASS: durable cloud versions survive server restart")
        finally:
            for device in devices:
                device.close()
            cloud.terminate()
            cloud.wait(timeout=10)
            server_log.close()


if __name__ == "__main__":
    main()
