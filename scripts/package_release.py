#!/usr/bin/env python3
"""Build and stage an unsigned native Sentinel release for the current host."""

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import zlib

ROOT = Path(__file__).resolve().parents[1]
TAURI = ROOT / "apps" / "sentinel-ui" / "src-tauri"
ICONS = TAURI / "icons"
SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <path fill="#10392e" d="M32 4 56 13v18c0 14-10 23-24 29C18 54 8 45 8 31V13Z"/>
  <path fill="none" stroke="#68ebba" stroke-width="4"
        stroke-linecap="round" stroke-linejoin="round" d="m21 32 7 7 15-15"/>
</svg>
"""


def inside_polygon(x, y, vertices):
    inside = False
    for (x1, y1), (x2, y2) in zip(vertices, vertices[1:] + vertices[:1]):
        if (y1 > y) != (y2 > y) and x < x1 + (x2 - x1) * (y - y1) / (y2 - y1):
            inside = not inside
    return inside


def shield_png():
    def chunk(kind, data):
        return (
            struct.pack(">I", len(data)) + kind + data
            + struct.pack(">I", zlib.crc32(kind + data))
        )

    shield = [(32, 4), (56, 13), (56, 32), (51, 45), (43, 54), (32, 60),
              (21, 54), (13, 45), (8, 32), (8, 13)]
    check = [(20, 33), (23, 30), (28, 35), (42, 22), (45, 25), (28, 42)]
    rows = bytearray()
    for y in range(64):
        rows.append(0)
        for x in range(64):
            if inside_polygon(x + 0.5, y + 0.5, check):
                rows.extend((104, 235, 186, 255))
            elif inside_polygon(x + 0.5, y + 0.5, shield):
                rows.extend((16, 57, 46, 255))
            else:
                rows.extend((0, 0, 0, 0))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 64, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )


def ensure_icons(directory):
    directory.mkdir(parents=True, exist_ok=True)
    svg = directory / "icon.svg"
    png = directory / "icon.png"
    ico = directory / "icon.ico"
    if not svg.exists():
        svg.write_text(SVG, encoding="utf-8")
    if not png.exists():
        png.write_bytes(shield_png())
    if not ico.exists():
        bitmap = png.read_bytes()
        width, height = struct.unpack_from(">II", bitmap, 16)
        if not (1 <= width <= 256 and 1 <= height <= 256):
            bitmap = shield_png()
            width = height = 64
        directory_header = struct.pack("<HHHBBBBHHII", 0, 1, 1, width % 256,
                                       height % 256, 0, 0, 1, 32, len(bitmap), 22)
        ico.write_bytes(directory_header + bitmap)
    return svg, png, ico


def build(cargo, manifest, target, binary):
    command = [cargo, "build", "--locked", "--release", "--manifest-path", str(manifest),
               "--target-dir", str(target), "--bin", binary,
               "--message-format=json-render-diagnostics"]
    if manifest.parent == ROOT:
        command.extend(("--package", binary))
    executable = None
    with subprocess.Popen(command, cwd=manifest.parent, stdout=subprocess.PIPE,
                          encoding="utf-8") as process:
        for line in process.stdout:
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                print(line, end="", file=sys.stderr)
                continue
            if message.get("reason") == "compiler-message":
                diagnostic = message["message"].get("rendered")
                if diagnostic:
                    print(diagnostic, end="", file=sys.stderr)
            if (message.get("reason") == "compiler-artifact"
                    and message["target"]["name"] == binary
                    and "bin" in message["target"]["kind"]
                    and message.get("executable")):
                executable = Path(message["executable"])
        status = process.wait()
    if status:
        raise subprocess.CalledProcessError(status, command)
    if executable is None or not executable.is_file():
        raise FileNotFoundError(f"Cargo did not produce {binary}")
    return executable


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cargo", default=os.environ.get("CARGO") or shutil.which("cargo"),
                        help="Path to the Cargo executable")
    args = parser.parse_args()
    system = {"Windows": "windows", "Darwin": "macos", "Linux": "linux"}.get(platform.system())
    if system is None:
        parser.error(f"unsupported build host {platform.system()}")
    cargo = args.cargo or str(Path.home() / ".cargo" / "bin" /
                              ("cargo.exe" if system == "windows" else "cargo"))
    icons = ensure_icons(ICONS)
    # Keep existing build caches separate, even when CARGO_TARGET_DIR is set.
    daemon_target = ROOT / "target"
    ui_target = TAURI / "target"
    artifacts = [
        (build(cargo, ROOT / "Cargo.toml", daemon_target, "sentinel-daemon"), "sentinel-daemon"),
        (build(cargo, TAURI / "Cargo.toml", ui_target, "sentinel-ui"), "sentinel-ui"),
    ]
    suffix = ".exe" if system == "windows" else ""
    staging = ROOT / "dist" / f"sentinel-release-{system}"
    (staging / "icons").mkdir(parents=True, exist_ok=True)
    for artifact, binary in artifacts:
        shutil.copy2(artifact, staging / f"{binary}{suffix}")
    for icon in icons:
        shutil.copy2(icon, staging / "icons" / icon.name)
    shutil.copy2(ROOT / "docs" / "DEPLOYMENT.md", staging / "README_INSTALL.md")
    print(f"Staged native release in {staging}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Packaging failed: {error}")
