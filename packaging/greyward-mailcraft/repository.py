#!/usr/bin/python3
"""Build or verify the signed MailCraft repository for offline installation."""

import argparse
import base64
import hashlib
import http.client
import socket
import time
import urllib.error
import os
import re
import subprocess
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

PROJECT = "UCSLabs/mailcraft"
DOWNLOADS = f"https://github.com/{PROJECT}/releases/download"
RPM = "/usr/bin/rpm"
CREATEREPO = "/usr/bin/createrepo_c"
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}")
HOSTS = {"api.github.com", "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}
RPM_LIMIT = 128 * 1024 * 1024

# Active key and spare pinned to the upstream v0.14.0 RELEASE_KEYS.
KEYS = (
    "Mu5RF5oJpFhDGfa5wpgznC39tDC8vbUbyNkiAMdluPQ=",
    "XV6WRgW06/mGhZCHhFVKMIEZDmLevQduZPLSj/UW5zI=",
)


class GithubRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urllib.parse.urlsplit(newurl)
        if (url.scheme != "https" or url.hostname not in HOSTS
                or url.username is not None or url.password is not None or url.port not in (None, 443)):
            raise ValueError("Unapproved MailCraft release redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, limit, output):
    """Retry transient transport failures only, from byte zero of this artifact."""
    start = output.tell()
    deadline = time.monotonic() + 70
    for delay in (2, 8, 0):
        try:
            return _download(url, limit, output)
        except (urllib.error.URLError, ConnectionError, TimeoutError,
                http.client.IncompleteRead, socket.gaierror) as error:
            cause = getattr(error, "reason", error)
            transient = (isinstance(cause, (ConnectionError, TimeoutError, http.client.IncompleteRead))
                         or isinstance(cause, socket.gaierror) and cause.errno == socket.EAI_AGAIN)
            if isinstance(error, urllib.error.HTTPError):
                transient = error.code in (408, 502, 503, 504) and not (error.headers or {}).get("Retry-After")
                error.close()
            if not transient or not delay or time.monotonic() + delay >= deadline:
                raise
            output.seek(start)
            output.truncate()
            time.sleep(delay)


def _download(url, limit, output):
    request = urllib.request.Request(url, headers={"User-Agent": "GREYWARD-MailCraft-Updates"})
    remaining = limit
    with urllib.request.build_opener(GithubRedirects()).open(request, timeout=30) as response:
        expected = response.length
        if expected is not None and expected > limit:
            raise ValueError("MailCraft release file exceeds the size limit")
        while chunk := response.read(min(1024 * 1024, remaining + 1)):
            remaining -= len(chunk)
            if remaining < 0:
                raise ValueError("MailCraft release file exceeds the size limit")
            output.write(chunk)
        if expected is not None and limit - remaining != expected:
            raise http.client.IncompleteRead(b"", expected - (limit - remaining))


def version(text):
    if not VERSION.fullmatch(text):
        raise ValueError("Expected a stable MailCraft version")
    return tuple(map(int, text.split(".")))


def signed_digest(sums, signature, filename, keys=KEYS):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    signature = base64.b64decode(signature.strip(), validate=True)
    if len(signature) != 64:
        raise ValueError("Invalid MailCraft release signature length")
    for key in keys:
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(key, validate=True)).verify(signature, sums)
            break
        except InvalidSignature:
            continue
    else:
        raise ValueError("MailCraft release signature is not trusted")
    pattern = rb"([0-9a-f]{64}) [ *]" + re.escape(filename.encode("ascii"))
    matches = [m[1].decode("ascii") for row in sums.splitlines() if (m := re.fullmatch(pattern, row))]
    if len(matches) != 1:
        raise ValueError("Signed MailCraft checksums do not identify the RPM exactly once")
    return matches[0]


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def rpm_fields(command):
    return subprocess.run(
        [RPM, *command, "--qf", "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{ARCH}\n"],
        check=True, capture_output=True, text=True, timeout=30,
    ).stdout.strip().split("\t")


def known_package(repo):
    packages = list((repo / "Packages").glob("*.rpm"))
    if len(packages) != 1:
        raise ValueError("MailCraft repository must contain exactly one RPM")
    rpm = packages[0]
    name, epoch, release_version, arch = rpm_fields(["-qp", str(rpm)])
    version(release_version)
    if (name, epoch, arch) != ("mailcraft", "0", "x86_64"):
        raise ValueError("Unexpected MailCraft RPM identity")
    return rpm


def verify(repo, key_sha256):
    if any(path.is_symlink() or not (path.is_dir() or path.is_file()) for path in repo.rglob("*")):
        raise ValueError("MailCraft repository contains an indirect or special file")
    key = repo / "signing-key.gpg"
    if file_digest(key) != key_sha256:
        raise ValueError("MailCraft signing key does not match the pinned digest")
    metadata = repo / "repodata/repomd.xml"
    rpm = known_package(repo)
    with tempfile.TemporaryDirectory(prefix="greyward-mailcraft-trust-") as database:
        keyring = Path(database) / 'keyring.gpg'
        subprocess.run(["gpg", "--batch", "--dearmor", "--output", str(keyring), str(key)],
                       check=True, timeout=30)
        subprocess.run(["gpgv", "--keyring", str(keyring), str(metadata) + ".asc", str(metadata)],
                       check=True, timeout=30)
        subprocess.run(["rpm", "--dbpath", database, "--import", str(key)], check=True, timeout=30)
        status = subprocess.run(["rpmkeys", "--dbpath", database, "--checksig", str(rpm)],
                                capture_output=True, text=True, check=True, timeout=30,
                                env={**os.environ, "LC_ALL": "C"})
        if "signatures OK" not in status.stdout:
            raise ValueError("MailCraft RPM lacks a valid GREYWARD signature")
    return rpm


def build(output, release, gnupg_home, signer):
    version(release)
    if not re.fullmatch(r"[A-Fa-f0-9]{40,64}", signer):
        raise ValueError("Specify the full MailCraft signing-key fingerprint")
    if output.exists():
        raise FileExistsError(output)
    with tempfile.TemporaryDirectory(prefix=".mailcraft-", dir=output.parent) as staging:
        scratch = Path(staging)
        repo = scratch / "repository"
        packages = repo / "Packages"
        packages.mkdir(parents=True)
        rpm = packages / f"mailcraft-{release}-linux-x86_64.rpm"
        url = f"{DOWNLOADS}/v{release}/"
        for name, path, limit in (
            ("SHA256SUMS.txt", scratch / "SHA256SUMS.txt", 64 * 1024),
            ("SHA256SUMS.txt.sig", scratch / "SHA256SUMS.txt.sig", 256),
            (rpm.name, rpm, RPM_LIMIT),
        ):
            with path.open("wb") as stream:
                fetch(url + name, limit, stream)
        expected = signed_digest((scratch / "SHA256SUMS.txt").read_bytes(),
                                 (scratch / "SHA256SUMS.txt.sig").read_bytes(), rpm.name)
        if file_digest(rpm) != expected or rpm_fields(["-qp", str(rpm)]) != ["mailcraft", "0", release, "x86_64"]:
            raise ValueError("MailCraft RPM does not match the upstream signed checksums and identity")
        gpg = ["gpg", "--homedir", str(gnupg_home), "--batch"]
        key = repo / "signing-key.gpg"
        with key.open("wb") as stream:
            subprocess.run([*gpg, "--armor", "--export", signer], stdout=stream, check=True, timeout=30)
        subprocess.run(["rpmsign", "--addsign", "--define", f"_openpgp_sign_id {signer}", str(rpm)],
                       check=True, timeout=60, env={**os.environ, "GNUPGHOME": str(gnupg_home)})
        subprocess.run([CREATEREPO, "--quiet", str(repo)], check=True, timeout=90)
        metadata = repo / "repodata/repomd.xml"
        subprocess.run([*gpg, "--local-user", signer, "--armor", "--detach-sign", str(metadata)],
                       check=True, timeout=60)
        key_digest = file_digest(key)
        verify(repo, key_digest)
        for directory, _, filenames in os.walk(repo, topdown=False):
            for filename in filenames:
                with (Path(directory) / filename).open("rb") as stream:
                    os.fsync(stream.fileno())
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        # Keep older repositories available and publish only a complete generation.
        repo.rename(output)
        fd = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return key_digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    creator = sub.add_parser("build")
    creator.add_argument("--version", required=True)
    creator.add_argument("--gnupg-home", type=Path, required=True)
    creator.add_argument("--signer", required=True)
    creator.add_argument("repository", type=Path)
    verifier = sub.add_parser("verify")
    verifier.add_argument("--key-sha256", required=True)
    verifier.add_argument("repository", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "build":
            print(build(args.repository.resolve(), args.version, args.gnupg_home.resolve(), args.signer))
        else:
            print(verify(args.repository.resolve(), args.key_sha256))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"MailCraft repository verification failed: {error}\n")


if __name__ == "__main__":
    main()
