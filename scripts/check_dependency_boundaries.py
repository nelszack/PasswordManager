"""Keep each workspace crate free of the layers above it.

Standalone clients stay free of service, desktop, and clipboard backends; the
vault core (also linked into the Android library) stays free of the service,
CLI parsing, and the desktop renderer; the service and the CLI dispatch stay
free of the renderer, so a desktop edit never rebuilds them.
"""
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DESKTOP = {"iced", "iced_winit", "iced_runtime", "rfd", "pm-desktop"}
APPLICATION = {"password_manager", "pm-service", "pm-core", "pm-cli"}
CLIENT_FORBIDDEN = DESKTOP | APPLICATION | {
    "arboard", "argon2", "aws-lc-rs", "reqwest", "tokio", "zbus", "zxcvbn",
}
BOUNDARIES = {
    "pm-contracts": CLIENT_FORBIDDEN,
    "pm-client": CLIENT_FORBIDDEN,
    "pm-core": DESKTOP | {"password_manager", "pm-service", "pm-cli", "clap", "clap_complete", "zbus"},
    "pm-service": DESKTOP | {"password_manager", "pm-cli"},
    "pm-cli": DESKTOP | {"password_manager"},
    "pm-mobile": DESKTOP | {"password_manager", "pm-service", "pm-cli", "clap", "clap_complete", "zbus"},
}


def main():
    for package, forbidden_names in BOUNDARIES.items():
        output = subprocess.check_output(
            ["cargo", "tree", "--locked", "-p", package, "--no-default-features",
             "--edges", "normal,build", "--prefix", "none", "--format", "{p}"],
            cwd=ROOT, text=True,
        )
        names = {line.split()[0] for line in output.splitlines() if line.strip()}
        forbidden = names & forbidden_names
        if forbidden:
            raise SystemExit(f"{package} pulls in forbidden dependencies: {sorted(forbidden)}")
        print(f"{package}: dependency boundary passed")


if __name__ == "__main__":
    main()
