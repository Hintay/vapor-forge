#!/usr/bin/env python3
"""Write the release manifest that the in-client updater reads.

    release-manifest.py --version TAG --commit SHA --out DIR \
        PLATFORM:INSTALL_PATH:SOURCE_FILE ...

Each file is copied to DIR under a unique asset name, and the manifest lists
its install path, size and SHA-256. The manifest is the only signed file: the
hashes it carries cover every asset.
"""

import argparse
import hashlib
import os
import shutil

# Bumped when an update needs more than replacing the listed files, such as new
# launch hooks; clients with another layout are sent to the installer.
LAYOUT = 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("files", nargs="+")
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)
    lines = [
        "format = 1",
        f'version = "{args.version}"',
        f'commit = "{args.commit}"',
        f"layout = {LAYOUT}",
    ]
    assets = set()
    for spec in args.files:
        platform, install_path, source = spec.split(":", 2)
        asset = f"{platform}-{install_path.replace('/', '-')}"
        if asset in assets:
            raise SystemExit(f"duplicate asset {asset}")
        assets.add(asset)
        with open(source, "rb") as handle:
            data = handle.read()
        shutil.copyfile(source, os.path.join(args.out, asset))
        lines += [
            "",
            "[[files]]",
            f'platform = "{platform}"',
            f'path = "{install_path}"',
            f'asset = "{asset}"',
            f"size = {len(data)}",
            f'sha256 = "{hashlib.sha256(data).hexdigest()}"',
        ]
    with open(os.path.join(args.out, "vapor-forge-manifest.toml"), "w") as handle:
        handle.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
