#!/usr/bin/env python3
"""Checks and publishes the releases that custom Windows builds update from.

check:   run before the builds. Refuses unusable keys and, with PUBLISH=true, a version that
         cannot be published. Prints the version, x.y.z-N.
publish: run once both editions are built, from the directory that holds their files. Signs the
         metadata, uploads everything to a draft, checks it, and only then makes it the latest
         release: installed PCs never see a release with an edition missing.
"""
import base64
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time

EDITIONS = ("client", "technicien")
KEY_ID = "custom-build-update"
SIGNATURE_CONTEXT = b"RustDesk update metadata v1\n"
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def fail(message):
    sys.exit(f"::error::{message}")


def run(*args, **kwargs):
    return subprocess.run(args, capture_output=True, **kwargs)


def gh(*args, missing_ok=False):
    """Output of `gh`; None for a 404 when `missing_ok`. Any other failure stops the release."""
    result = run("gh", *args)
    if result.returncode == 0:
        return result.stdout.decode()
    error = result.stderr.decode(errors="replace").strip()
    if missing_ok and "HTTP 404" in error:
        return None
    fail(f"gh {' '.join(args[:3])} failed: {error}")


def number(version):
    """hbb_common::get_version_number"""
    base, _, build = version.partition("-")
    total = last = 0
    for part in base.split("."):
        last = int(part) if part.isdigit() else 0
        total = total * 1000 + last
    total += last * 9
    return total + (int(build) if build.isdigit() else 0)


def read_version():
    with open("Cargo.toml", encoding="utf-8") as f:
        match = re.search(r'^version\s*=\s*"([^"]*)"', f.read(), re.M)
    base = match.group(1) if match else ""
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", base):
        fail(f"Cargo.toml version '{base}' is not a plain x.y.z version")
    build = os.environ.get("BUILD_NUMBER", "")
    # One digit only: 1.5.3-10 would compare equal to 1.5.4.
    if not re.fullmatch(r"[1-9]", build):
        fail("build must be a number from 1 to 9")
    return f"{base}-{build}"


def public_key(name, value):
    """The key as the program decodes it: strict base64 of 32 bytes."""
    try:
        key = base64.b64decode(value, validate=True)
    except ValueError:
        key = b""
    if len(key) != 32:
        fail(f"{name} is not a base64 Ed25519 public key (32 bytes)")
    return key


def update_public_key():
    return public_key("UPDATE_PUBLIC_KEY", os.environ.get("UPDATE_PUBLIC_KEY", "").strip())


class SigningKey:
    """The private key in a file only this user can read, deleted however the block ends."""

    def __enter__(self):
        pem = os.environ.get("UPDATE_SIGNING_KEY", "")
        if not pem.strip():
            fail("Set the UPDATE_SIGNING_KEY and UPDATE_PUBLIC_KEY secrets to publish.")
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "key.pem")
        with open(self.path, "w", encoding="utf-8", newline="\n") as f:
            f.write(pem.replace("\r\n", "\n").strip() + "\n")
        return self

    def __exit__(self, *_):
        self.dir.cleanup()

    def check(self, public):
        result = run("openssl", "pkey", "-in", self.path, "-pubout", "-outform", "DER")
        if result.returncode != 0:
            fail("UPDATE_SIGNING_KEY is not a readable PEM private key")
        if result.stdout != ED25519_SPKI_PREFIX + public:
            fail("UPDATE_SIGNING_KEY does not match UPDATE_PUBLIC_KEY: installed PCs would refuse this release")

    def sign(self, data, public):
        message = os.path.join(self.dir.name, "message")
        signature = os.path.join(self.dir.name, "signature")
        public_file = os.path.join(self.dir.name, "public.der")
        with open(message, "wb") as f:
            f.write(data)
        with open(public_file, "wb") as f:
            f.write(ED25519_SPKI_PREFIX + public)
        result = run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", self.path,
                     "-in", message, "-out", signature)
        if result.returncode != 0:
            fail("Signing the update metadata failed")
        result = run("openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                     "-inkey", public_file, "-in", message, "-sigfile", signature)
        if result.returncode != 0:
            fail("The signature does not verify with UPDATE_PUBLIC_KEY")
        with open(signature, "rb") as f:
            return f.read()


def releases(repo):
    pages = json.loads(gh("api", "--paginate", "--slurp", f"repos/{repo}/releases?per_page=100"))
    return [release for page in pages for release in page]


def check_publishable(repo, tag):
    """Installed PCs take any signed release newer than theirs, so never go backward."""
    latest = gh("api", f"repos/{repo}/releases/latest", missing_ok=True)
    if latest is not None:
        latest = json.loads(latest)["tag_name"]
        if number(tag) <= number(latest):
            fail(f"{tag} is not newer than the latest release {latest}: raise the build number")
    if any(r["tag_name"] == tag and not r["draft"] for r in releases(repo)):
        fail(f"Release {tag} already exists: raise the build number")
    # A release takes an existing tag as it is, whatever commit it names.
    if gh("api", f"repos/{repo}/git/ref/tags/{tag}", missing_ok=True) is not None:
        fail(f"Tag {tag} already exists: raise the build number")


def write_metadata(repo, tag, edition, exe, key, public):
    with open(exe, "rb") as f:
        data = f.read()
    metadata = {
        "schema_version": 1,
        "app": "rustdesk",
        "package_id": edition,
        "version": tag,
        "release_id": tag,
        "published_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "signature_key_id": KEY_ID,
        "artifacts": [{
            "platform": "windows",
            "arch": "x86_64",
            "format": "exe",
            "url": f"https://github.com/{repo}/releases/download/{tag}/{exe}",
            "file_name": exe,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }],
    }
    raw = json.dumps(metadata, separators=(",", ":")).encode()
    signature = {
        "schema_version": 1,
        "algorithm": "ed25519",
        "key_id": KEY_ID,
        "signature": base64.b64encode(key.sign(SIGNATURE_CONTEXT + raw, public)).decode(),
    }
    name = f"rustdesk-update-{edition}.json"
    with open(name, "wb") as f:
        f.write(raw)
    with open(name + ".sig", "wb") as f:
        f.write(json.dumps(signature, separators=(",", ":")).encode())
    return [name, name + ".sig"]


def check():
    version = read_version()
    if os.environ.get("TECH_PUBLIC_KEY"):
        public_key("TECH_PUBLIC_KEY", os.environ["TECH_PUBLIC_KEY"])
    if os.environ.get("UPDATE_PUBLIC_KEY"):
        update_public_key()
    if os.environ.get("PUBLISH") == "true":
        if os.environ.get("EDITION") != "both":
            fail("Publish both editions together: PCs of a missing edition could no longer update")
        with SigningKey() as key:
            key.check(update_public_key())
        check_publishable(os.environ["GITHUB_REPOSITORY"], version)
    print(version)


def publish(tag):
    repo = os.environ["GITHUB_REPOSITORY"]
    app = os.environ.get("APP_NAME") or "rustdesk"
    public = update_public_key()
    packages = {e: [f"{app}-{e}-{tag}-x86_64.{ext}" for ext in ("exe", "msi")] for e in EDITIONS}
    for name in sum(packages.values(), []):
        if not os.path.isfile(name) or os.path.getsize(name) == 0:
            fail(f"{name} is missing: nothing was published")
    # Again: another release may have come out during the builds.
    check_publishable(repo, tag)

    files = []
    with SigningKey() as key:
        key.check(public)
        for edition, names in packages.items():
            files += names + write_metadata(repo, tag, edition, names[0], key, public)

    # Left by a run that stopped halfway. PCs never saw it.
    for release in releases(repo):
        if release["draft"] and release["tag_name"] == tag and release["author"]["login"] == "github-actions[bot]":
            gh("api", "-X", "DELETE", f"repos/{repo}/releases/{release['id']}")
    gh("release", "create", tag, *files, "--repo", repo, "--draft",
       "--target", os.environ["GITHUB_SHA"], "--title", f"{os.environ.get('APP_NAME') or 'RustDesk'} {tag}",
       "--notes", f"Build {tag}. Installed PCs update automatically.")

    expected = {}
    for name in files:
        with open(name, "rb") as f:
            data = f.read()
        expected[name] = ("uploaded", len(data), "sha256:" + hashlib.sha256(data).hexdigest())
    # GitHub may take a moment to list a new draft and the digests of its files.
    for attempt in range(6):
        if attempt:
            time.sleep(5)
        drafts = [r for r in releases(repo) if r["draft"] and r["tag_name"] == tag]
        uploaded = [{a["name"]: (a["state"], a["size"], a.get("digest")) for a in r["assets"]} for r in drafts]
        if uploaded == [expected]:
            break
    else:
        fail(f"The draft of {tag} differs from the built files: nothing was published ({uploaded})")
    gh("api", "-X", "PATCH", f"repos/{repo}/releases/{drafts[0]['id']}",
       "-F", "draft=false", "-f", "make_latest=true")
    print(f"Published {tag} with {len(files)} files")


if __name__ == "__main__":
    if sys.argv[1:] == ["check"]:
        check()
    elif len(sys.argv) == 3 and sys.argv[1] == "publish":
        publish(sys.argv[2])
    else:
        sys.exit("usage: custom_release.py check | publish <version>")
