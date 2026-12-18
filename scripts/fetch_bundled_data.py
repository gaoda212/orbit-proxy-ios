#!/usr/bin/env python3
"""Download Orbit's bundled data resources per Resources/Data/manifest.json.

Data files are not stored in git. CI runs this before `xcodegen generate`
so the files land in Resources/Data/ and are packaged into the app bundle
(see project.yml). Each enabled entry is downloaded from its pinned
official URL, verified against the manifest sha256 (download and, when
present, decompressed output), and written atomically. Entries whose
output already matches the manifest hash are skipped, so local reruns
and CI caches are cheap.

Usage:
    python3 scripts/fetch_bundled_data.py [--manifest PATH] [--out-dir DIR]
                                         [--include-disabled]
"""

import argparse
import gzip
import hashlib
import json
import os
import sys
import tempfile
import time
import urllib.request

USER_AGENT = "Orbit-bundled-data/1.0 (+https://github.com/gaoda212/orbit-proxy-ios)"


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url, dest, expected_size):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    last_error = None
    for attempt in range(1, 4):
        try:
            with urllib.request.urlopen(request, timeout=120) as response, \
                    open(dest, "wb") as out:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
            size = os.path.getsize(dest)
            if expected_size and size != expected_size:
                raise IOError(
                    f"size mismatch: got {size}, manifest says {expected_size}")
            return
        except Exception as error:  # retry transient network failures
            last_error = error
            print(f"  attempt {attempt} failed: {error}", file=sys.stderr)
            if attempt < 3:
                time.sleep(5 * attempt)
    raise IOError(f"download failed after 3 attempts: {last_error}")


def fetch_entry(entry, out_dir):
    output_path = os.path.join(out_dir, entry["output"])
    expected_output_sha = entry.get("outputSha256")
    if expected_output_sha and os.path.isfile(output_path) \
            and sha256_of(output_path) == expected_output_sha:
        print(f"[skip] {entry['id']}: {entry['output']} already matches manifest")
        return

    print(f"[fetch] {entry['id']}: {entry['url']}")
    with tempfile.TemporaryDirectory(dir=out_dir) as tmp:
        download_path = os.path.join(tmp, "download.bin")
        download(entry["url"], download_path, entry.get("downloadSize"))

        actual = sha256_of(download_path)
        if actual != entry["downloadSha256"]:
            raise IOError(
                f"{entry['id']}: download sha256 mismatch\n"
                f"  manifest: {entry['downloadSha256']}\n"
                f"  actual:   {actual}\n"
                "Upstream file changed; re-pin the version in manifest.json "
                "instead of bypassing this check.")

        staged_path = os.path.join(tmp, entry["output"])
        if entry.get("decompress") == "gzip":
            with gzip.open(download_path, "rb") as src, \
                    open(staged_path, "wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)
        elif entry.get("decompress"):
            raise IOError(f"{entry['id']}: unsupported decompress "
                          f"{entry['decompress']!r}")
        else:
            os.replace(download_path, staged_path)

        if expected_output_sha:
            actual = sha256_of(staged_path)
            if actual != expected_output_sha:
                raise IOError(
                    f"{entry['id']}: output sha256 mismatch "
                    f"(manifest {expected_output_sha}, actual {actual})")
        if entry.get("outputSize") \
                and os.path.getsize(staged_path) != entry["outputSize"]:
            raise IOError(f"{entry['id']}: output size mismatch")

        os.replace(staged_path, output_path)
    print(f"[done] {entry['id']}: {entry['output']} "
          f"({os.path.getsize(output_path)} bytes, {entry['license']})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    parser.add_argument("--manifest",
                        default=os.path.join(root, "Resources/Data/manifest.json"))
    parser.add_argument("--out-dir",
                        default=os.path.join(root, "Resources/Data"))
    parser.add_argument("--include-disabled", action="store_true",
                        help="also fetch enabled=false entries (e.g. City Lite)")
    args = parser.parse_args()

    with open(args.manifest, encoding="utf-8") as handle:
        manifest = json.load(handle)
    os.makedirs(args.out_dir, exist_ok=True)

    total = 0
    for entry in manifest["resources"]:
        if not entry.get("enabled", True) and not args.include_disabled:
            print(f"[disabled] {entry['id']}: skipped "
                  f"({entry.get('disabledReason', 'see manifest')})")
            continue
        fetch_entry(entry, args.out_dir)
        total += os.path.getsize(os.path.join(args.out_dir, entry["output"]))
    print(f"Bundled data ready in {args.out_dir}: {total} bytes total")
    return 0


if __name__ == "__main__":
    sys.exit(main())
