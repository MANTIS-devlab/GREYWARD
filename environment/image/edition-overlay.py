"""Compose a consent-gated, offline workstation delta without changing Private.

Run only after checking signatures, resolving the combined transaction and sealing
the normal production tree. The installer verifies the complete combined payload
against the digest embedded in the kickstart before running any overlay code.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

REQUIRED = set("""adcli adcli-selinux bind-libs bind-utils fstrm krb5-pkinit krb5-workstation
libkadm5 libuv openssl python3-cffi python3-cryptography python3-dns python3-pycparser
sssd-ad sssd-common-pac greyward-core-endpoint greyward-security-context""".split())


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def replace_once(text, key, new):
    if text.count(key) != 1:
        raise ValueError(f"Unexpected installer revision at {key}")
    return text.replace(key, new)


def compose(media, sources):
    root = media / "greyward/production"
    out = media / "greyward/managed"
    ctx = "greyward-security-context"
    provider = "greyward-core-endpoint"
    old, = (root/"rpms").glob(ctx + "-*.rpm")
    manifest = json.loads((root / "manifest.json").read_text())
    if manifest["release"] not in (
        {"version": "0.6.6", "codename": "Cicada"},
        {"version": "0.7.0", "codename": "Auberon"},
    ) or any(root.rglob(provider + "*")):
        raise ValueError("Expected clean Private input for Cicada 0.6.6 or Auberon 0.7.0")
    packages = {}
    for path in sources:
        name, arch, epoch, version, rel, header = subprocess.check_output(
            ["rpm", "-qp", "--qf", "%{NAME} %{ARCH} %{EPOCHNUM} %{VERSION} %{RELEASE} %{SHA1HEADER}", path],
            text=True, stderr=subprocess.DEVNULL).split()
        if (name not in REQUIRED or name in packages or arch not in ("noarch", "x86_64")
                or not re.fullmatch(r"[a-zA-Z0-9.~^_+-]+", path.name) or path.is_symlink()
                or path.name != f"{name}-{version}-{rel}.{arch}.rpm"):
            raise ValueError("Unexpected or duplicate package")
        packages[name] = (path, f"{name}.{arch}", [epoch, version, rel], header)
    if packages.keys() != REQUIRED:
        raise ValueError("Incomplete management transaction")
    out.mkdir()
    (out/"rpms").mkdir()
    (out/"managed").mkdir()
    (out/"artifacts").mkdir()
    (out/"offline").mkdir()
    for name, (path, *_) in packages.items():
        dest = out / ("rpms" if name == ctx else "managed") / path.name
        shutil.copyfile(path, dest)
        dest.chmod(0o644)
    context, _, _, header = packages[ctx]
    endpoint = packages[provider][0]
    security = Path("artifacts/security-center-build-manifest.tsv")
    refs = dict(line.split("=", 1) for line in (root/security).read_text().splitlines())
    refs.update(context_filename=context.name, context_sha256=digest(context),
                context_nevra=context.stem, context_header_sha1=header)
    (out/security).write_text("".join(f"{key}={value}\n" for key,value in refs.items()))
    baseline = Path("artifacts/runtime-baseline.json")
    data = json.loads((root/baseline).read_text())
    versions = {key: evr for _, key, evr, _ in packages.values()}
    data["rpms"].update(versions)
    (out/baseline).write_text(json.dumps(data, sort_keys=True, indent=2)+"\n")
    offline = Path("offline/manifest.json")
    info = json.loads((root/offline).read_text())
    info["baseline_sha256"] = digest(out/baseline)
    info["rpm_inventory"].update(versions)
    (out/offline).write_text(json.dumps(info, sort_keys=True, indent=2)+"\n")
    meta = json.loads((root/"build-manifest.json").read_text().replace(old.name, context.name))
    meta.update(core_endpoint_rpm=endpoint.name, core_endpoint_sha256=digest(endpoint),
                edition="managed", management_rpms={f.name:digest(f) for f,*_ in packages.values()})
    (out/"build-manifest.json").write_text(json.dumps(meta, indent=2)+"\n")
    # Use one existing offline transaction. Name each RPM, never install a glob.
    provision = (root/"provision.sh").read_text()
    end = ' "${office_rpms[@]}"\n  if (( ${#desktop_rpms[@]} )); then'
    inputs = "".join(' "$stage/managed/'+f.name+'"' for f in sorted((out/"managed").iterdir()))
    (out/"provision.sh").write_text(replace_once(provision, end, end.replace("\n", inputs+"\n")))
    (out/"provision.sh").chmod(0o755)
    sums = {}
    for line in (root/"payload.sha256").read_text().splitlines():
        sha, name = line.split("  ./", 1)
        sums[name] = sha
    del sums["rpms/"+old.name]
    for path in out.rglob("*"):
        if path.is_file():
            sums[path.relative_to(out).as_posix()] = digest(path)
    (out/"payload.sha256").write_text("".join(f"{sha}  ./{key}\n" for key,sha in sorted(sums.items())))
    template = (root/"installer.ks.tmpl").read_text()
    anchor = 'cp -a "$media_stage/." "$target_stage/"'
    hook = '''
if [[ -f /run/greyward-managed ]]; then
  grep -qx managed /run/greyward-managed
  overlay="$media_root/greyward/managed"
  printf '%s  %s\\n' '@SHA@' "$overlay/payload.sha256" | sha256sum --quiet -c -
  rm -- "$target_stage/rpms/@OLD@"
  cp -a "$overlay/." "$target_stage/"
  printf '%s  %s\\n' '@SHA@' "$target_stage/payload.sha256" | sha256sum --quiet -c -
  echo 'GREYWARD Managed selected. Pairing is required after sign-in.'
fi'''.replace("@SHA@",digest(out/"payload.sha256")).replace("@OLD@",old.name)
    (media/"installer.ks").write_text(replace_once(template, anchor, anchor+hook))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("media", type=Path)
    parser.add_argument("packages", nargs="+", type=Path)
    args = parser.parse_args()
    compose(args.media, args.packages)
