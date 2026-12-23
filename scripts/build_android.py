#!/usr/bin/env python3
"""Build Rust JNI libraries then a private APK; never download tools or keys."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
TARGETS = {
    "arm64-v8a": ("aarch64-linux-android", "aarch64-linux-android28-clang"),
    "x86_64": ("x86_64-linux-android", "x86_64-linux-android28-clang"),
}
# Release APKs are for phones only; x86_64 exists for emulators and debug builds.
RELEASE_ABIS = ["arm64-v8a"]


def target_env(parser, tools, ndk, abi):
    """Environment that cross-compiles (and lints) the JNI library for `abi`."""
    target, compiler = TARGETS[abi]
    if not (tools / compiler).is_file():
        parser.error(f"Missing NDK compiler: {tools / compiler}")
    env = os.environ.copy()
    slug = target.replace("-", "_")
    env[f"CARGO_TARGET_{slug.upper()}_LINKER"] = str(tools / compiler)
    env[f"CC_{slug}"] = str(tools / compiler)
    env[f"AR_{slug}"] = str(tools / "llvm-ar")
    env["ANDROID_NDK_HOME"] = str(ndk)
    # Packed relocations (Android's APS2 format and RELR, read by the loader
    # since API 23 and 28; minSdk is 28) shrink each library by about 650 KB.
    env["RUSTFLAGS"] = env.get("RUSTFLAGS", "") + (
        " -C link-arg=-Wl,-z,max-page-size=16384"
        " -C link-arg=-Wl,--pack-dyn-relocs=android+relr -C link-arg=-Wl,--use-android-relr-tags")
    return target, env


def clippy(target, env):
    # The JNI code compiles only for Android targets, so the desktop
    # validator's Clippy run cannot see it; lint it here.
    subprocess.run(["cargo", "clippy", "--locked", "-p", "pm-mobile", "--target", target,
                    "--", "-D", "warnings"], cwd=ROOT, env=env, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", action="store_true")
    parser.add_argument("--instrumentation", action="store_true", help="build the debug instrumentation APK in the same Gradle invocation")
    parser.add_argument(
        "--abi",
        choices=TARGETS,
        action="append",
        help="ABI to build and package (repeatable); default: every ABI, or arm64-v8a only with --release",
    )
    parser.add_argument(
        "--lint-abi",
        choices=TARGETS,
        action="append",
        default=[],
        help="also type-check and lint the JNI library for this ABI without building or packaging it",
    )
    parser.add_argument("--install", action="store_true", help="install/update on the connected ADB device")
    parser.add_argument(
        "--device",
        metavar="HOST[:PORT]",
        help="install over wireless debugging, e.g. the phone's LAN or VPN IP; prompts for the port when "
        "omitted. --install/--install-only use $PM_ANDROID_DEVICE when this is not given",
    )
    parser.add_argument("--install-only", action="store_true", help="skip the build and install the existing APK")
    args = parser.parse_args()
    install = args.install or args.install_only or bool(args.device)
    args.device = args.device or os.environ.get("PM_ANDROID_DEVICE")
    sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if not sdk:
        parser.error("Set ANDROID_HOME to your Android SDK")
    ndk = Path(os.environ.get("ANDROID_NDK_HOME", str(Path(sdk) / "ndk" / "28.2.13676358")))
    host = {"linux": "linux-x86_64", "darwin": "darwin-x86_64"}.get(sys.platform)
    if not host:
        parser.error("Use Linux or macOS for the Android build")
    tools = ndk / "toolchains" / "llvm" / "prebuilt" / host / "bin"
    mode = "release" if args.release else "debug"
    apk = ROOT / f"android/app/build/outputs/apk/{mode}/app-{mode}.apk"
    if args.install_only:
        if not apk.is_file():
            parser.error(f"No APK to install; build it first: {apk}")
        install_apk(parser, Path(sdk) / "platform-tools/adb", apk, args.device)
        return
    if args.release:
        missing = [key for key in ("PM_ANDROID_KEYSTORE", "PM_ANDROID_STORE_PASSWORD", "PM_ANDROID_KEY_ALIAS", "PM_ANDROID_KEY_PASSWORD") if not os.environ.get(key)]
        if missing:
            parser.error("Release signing requires: " + ", ".join(missing))
    abis = args.abi or (RELEASE_ABIS if args.release else list(TARGETS))
    if args.release and set(abis) - set(RELEASE_ABIS):
        parser.error("Release APKs are arm64-v8a only; build x86_64 (emulators) as debug")
    # Package only libraries built by this invocation, never stale ABIs.
    destination = ROOT / "android/app/src/main/jniLibs"
    if destination.exists():
        shutil.rmtree(destination)
    for abi in dict.fromkeys(args.lint_abi):
        if abi not in abis:
            clippy(*target_env(parser, tools, ndk, abi))
    for abi in abis:
        target, env = target_env(parser, tools, ndk, abi)
        if abi == abis[0]:
            clippy(target, env)
        command = ["cargo", "build", "--locked", "-p", "pm-mobile", "--target", target]
        if args.release:
            # Shipped APKs use the fat-LTO, unwinding android profile (Cargo.toml).
            command += ["--profile", "android"]
        subprocess.run(command, cwd=ROOT, env=env, check=True)
        output = Path(env.get("CARGO_TARGET_DIR", str(ROOT / "target")))
        if not output.is_absolute():
            output = ROOT / output
        library = output / target / ("android" if args.release else "debug") / "libpm_mobile.so"
        (destination / abi).mkdir(parents=True, exist_ok=True)
        shutil.copy2(library, destination / abi / library.name)
        subprocess.run([str(tools / "llvm-strip"), "--strip-debug", str(destination / abi / library.name)], check=True)
    gradle = os.environ.get("GRADLE") or shutil.which("gradle")
    if not gradle:
        parser.error("Install Gradle 8.13 or set GRADLE to its executable")
    tasks = [":app:assemble" + mode.capitalize(), ":app:testDebugUnitTest", ":app:lintDebug"]
    if args.instrumentation:
        tasks.append(":app:assembleDebugAndroidTest")
    subprocess.run([gradle, "--console=plain", "-PpmAbis=" + ",".join(abis), *tasks], cwd=ROOT / "android", check=True)
    print(f"APK: {apk}")
    if install:
        install_apk(parser, Path(sdk) / "platform-tools/adb", apk, args.device)


def install_apk(parser, adb, apk, device):
    """Update in place with `install -r`; never uninstall, which would wipe the vault."""
    if not adb.is_file():
        parser.error(f"Missing adb: {adb}")
    command = [str(adb)]
    if device:
        host, _, port = device.rpartition(":") if ":" in device else (device, "", "")
        if not port:
            if not sys.stdin.isatty():
                parser.error("--device needs HOST:PORT when not run interactively")
            port = input("Port shown under Wireless debugging on the phone: ").strip()
        if not port.isdigit():
            parser.error(f"Invalid wireless debugging port: {port!r}")
        serial = f"{host}:{port}"
        # `adb connect` exits 0 even when it fails, so check what it printed.
        result = subprocess.run([str(adb), "connect", serial], capture_output=True, text=True)
        output = (result.stdout + result.stderr).strip()
        print(output)
        if "connected to" not in output:
            sys.exit(
                f"Could not reach {serial}. Check that Wireless debugging is on, the phone is on Wi-Fi and "
                "reachable from this computer, the port matches the phone's screen, and this computer is paired "
                "(adb pair HOST:PAIRING_PORT)."
            )
        command += ["-s", serial]
    subprocess.run(command + ["install", "-r", str(apk)], check=True)


if __name__ == "__main__":
    main()
