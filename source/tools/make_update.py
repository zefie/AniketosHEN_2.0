#!/usr/bin/env python3
"""Make the files the HEN Update Manager downloads, signed with the update key.

  make_update.py new-key KEY.pem
  make_update.py release KEY.pem AniketosHEN.elf OUTDIR "What changed"

Upload everything in OUTDIR to the folder of kLatestReleaseUrl
(source/include/aniketos/update_manifest.hpp), latest.json last. Needs openssl.
Keep the key private and backed up: installed copies accept only updates signed
with the key they were built with (source/include/aniketos/update_key.h).
"""

import base64
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent


def openssl(*args):
    return subprocess.run(["openssl", *map(str, args)], check=True,
                          capture_output=True).stdout


def public_hex(key):
    return openssl("pkey", "-in", key, "-pubout", "-outform", "DER")[-32:].hex()


def new_key(key):
    if key.exists():
        sys.exit(f"{key} already exists; a new key would lock out installed copies")
    os.close(os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    openssl("genpkey", "-algorithm", "ed25519", "-out", key)
    key.chmod(0o600)
    print("Public key for update_key.h:", public_hex(key))


def release(key, elf, out, summary):
    header = (SOURCE / "include/aniketos/update_manifest.hpp").read_text()
    latest = re.search(r'kLatestReleaseUrl =\s*"([^"]+)"', header)[1]
    trusted = re.search(r'"([0-9a-f]{64})"', (
        SOURCE / "include/aniketos/update_key.h").read_text())[1]
    if public_hex(key) != trusted:
        sys.exit("this key does not match source/include/aniketos/update_key.h")
    if not 0 < len(summary) <= 300 or not summary.isprintable():
        sys.exit("the summary must be one line of at most 300 characters")

    data = elf.read_bytes()
    tag = re.search(rb"AniketosHEN version=([0-9A-Za-z._+-]{1,32});", data)
    if not tag:
        sys.exit(f"{elf} has no version tag")
    version = tag[1].decode()
    sha256 = hashlib.sha256(data).hexdigest()
    with tempfile.TemporaryDirectory() as folder:
        message = Path(folder, "message")
        message.write_text(f"AniketosHEN|{version}|{len(data)}|{sha256}")
        sig = openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", message)

    base = latest.rsplit("/", 1)[0]
    name = f"AniketosHEN-{version}.elf"
    now = datetime.datetime.now(datetime.timezone.utc)
    manifest = json.dumps({
        "version": version, "tag": f"v{version}", "channel": "stable",
        "published_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "url": f"{base}/{name}", "size": len(data), "sha256": sha256,
        "summary": summary, "sig": base64.b64encode(sig).decode()}, indent=2)
    out.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(elf, out / name)
    (out / "update.json").write_text(manifest)
    (out / latest.rsplit("/", 1)[1]).write_text(json.dumps({
        "tag_name": f"v{version}", "assets": [{
            "name": "update.json", "size": len(manifest.encode()),
            "browser_download_url": f"{base}/update.json"}]}, indent=2))
    print(f"{version}: upload the files in {out} to {base}/")


def main():
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "new-key":
        new_key(Path(args[1]))
    elif len(args) == 5 and args[0] == "release":
        release(Path(args[1]), Path(args[2]), Path(args[3]), args[4])
    else:
        sys.exit(__doc__)


main()
