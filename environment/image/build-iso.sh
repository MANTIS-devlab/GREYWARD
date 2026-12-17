#!/usr/bin/env bash
set -euo pipefail

# Build the internal GREYWARD installer ISO. This is intentionally based on
# Fedora Everything/netinst media, not on a Workstation/live desktop: Anaconda
# owns storage, encryption, account creation, and the final reboot. The
# production stage is embedded on the media and is applied to the installed
# target by the Kickstart/first-boot path.

usage() {
  cat <<'EOF'
Usage: environment/image/build-iso.sh --base-iso FILE --output FILE \
  --branding-rpm FILE --dms-rpm FILE --session-rpm FILE --files-rpm FILE --swappy-rpm FILE --intelligence-rpm FILE --security-rpm FILE --security-rpm FILE \
  --security-build-manifest FILE --security-source-root DIRECTORY --production-rpm FILE... \
  --enrollment-rpm FILE --enrollment-rpm FILE [--office-source-root VERIFIED-REPO] --office-rpm FILE... \
  --baseline FILE --base-sha256 SHA256 [--dms-candidate] \
  [--mailcraft-repo DIRECTORY --mailcraft-key-sha256 SHA256]

The base ISO must be Fedora Everything/netinst media with an Anaconda stage2.
Do not pass a Fedora Workstation/KDE live ISO: those profiles may hide the
Anaconda account page and delegate account creation to a first-boot setup
agent, which GREYWARD deliberately does not ship. The output is an internal
GREYWARD installer ISO: it boots directly into graphical Anaconda and has no
live desktop or temporary live account.
EOF
}

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
stage_validator="$repo_root/environment/image/validate-production-stage.sh"
work_root="${GREYWARD_ISO_WORK_ROOT:-$repo_root}"
base_iso=''
output=''
security_rpms=()
production_rpms=()
enrollment_rpms=()
office_rpms=()
office_root="$repo_root"
mailcraft_args=()
branding_rpm=''
dms_rpm=''
session_rpm=''
files_rpm=''
swappy_rpm=''
intelligence_rpm=''
security_build_manifest=''
security_source_root=''
baseline=''
base_sha256=''
dms_candidate=false

# mkksiso/mkefiboot must run as root.  Re-exec the complete canonical build
# non-interactively instead of merely checking sudo and failing at the final
# composition step after the expensive dependency work has completed.
if [[ "$(id -u)" != 0 ]]; then
  sudo -n true || { echo 'ISO composition requires noninteractive sudo.' >&2; exit 1; }
  exec sudo -n env "GREYWARD_ISO_WORK_ROOT=$work_root" \
    "GREYWARD_FLATPAK_SEED=${GREYWARD_FLATPAK_SEED:-}" \
    "GREYWARD_FLATHUB_REPO_FILE=${GREYWARD_FLATHUB_REPO_FILE:-}" \
    "GREYWARD_ACQUISITION_CACHE=${GREYWARD_ACQUISITION_CACHE:-$work_root/.greyward-acquisition-cache}" bash "$0" "$@"
fi

while (($#)); do
  case "$1" in
    --mailcraft-repo|--mailcraft-key-sha256) (($# >= 2)) || exit 2; mailcraft_args+=("$1" "$2"); shift 2 ;;
    --dms-candidate) dms_candidate=true; shift ;;
    --office-source-root) (($# >= 2)) || exit 2; office_root=$(realpath -e "$2"); shift 2 ;;
    --office-rpm) (($# >= 2)) || exit 2; office_rpms+=("$(realpath -e "$2")"); shift 2 ;;
    --enrollment-rpm) (($# >= 2)) || exit 2; enrollment_rpms+=("$(realpath -e "$2")"); shift 2 ;;
    --baseline) (($# >= 2)) || exit 2; baseline=$(realpath -e "$2"); shift 2 ;;
    --base-sha256) (($# >= 2)) || exit 2; base_sha256="$2"; shift 2 ;;
    --base-iso)
      (($# >= 2)) || { usage >&2; exit 2; }
      base_iso=$(realpath -e "$2")
      shift 2
      ;;
    --output)
      (($# >= 2)) || { usage >&2; exit 2; }
      output=$(realpath -m "$2")
      shift 2
      ;;
    --security-rpm)
      (($# >= 2)) || { usage >&2; exit 2; }
      security_rpms+=("$(realpath -e "$2")")
      shift 2
      ;;
    --session-rpm)
      (($# >= 2)) || exit 2
      [[ -z "$session_rpm" ]] || { echo 'Provide exactly one GREYWARD session RPM.' >&2; exit 2; }
      session_rpm=$(realpath -e "$2")
      test "$(rpm -qp --qf '%{NAME}' "$session_rpm")" = greyward-session
      shift 2
      ;;
    --intelligence-rpm)
      (($# >= 2)) || exit 2
      [[ -z "$intelligence_rpm" ]] || { echo 'Duplicate intelligence RPM' >&2; exit 2; }
      intelligence_rpm=$(realpath -e "$2")
      test "$(rpm -qp --qf '%{NAME}' "$intelligence_rpm")" = greyward-intelligence
      shift 2
      ;;
    --swappy-rpm)
      (($# >= 2)) || exit 2
      [[ -z "$swappy_rpm" ]] || exit 2
      swappy_rpm=$(realpath -e "$2")
      test "$(rpm -qp --qf '%{NAME}' "$swappy_rpm")" = swappy
      shift 2
      ;;
    --files-rpm)
      (($# >= 2)) || exit 2
      [[ -z "$files_rpm" ]] || { echo 'Provide exactly one GREYWARD Files RPM.' >&2; exit 2; }
      files_rpm=$(realpath -e "$2")
      test "$(rpm -qp --qf '%{NAME}' "$files_rpm")" = greyward-files
      shift 2
      ;;
    --dms-rpm)
      (($# >= 2)) || { usage >&2; exit 2; }
      [[ -z "$dms_rpm" ]] || { usage >&2; exit 2; }
      dms_rpm=$(realpath -e "$2")
      shift 2
      ;;
    --branding-rpm)
      (($# >= 2)) || { usage >&2; exit 2; }
      [[ -z "$branding_rpm" ]] || { usage >&2; exit 2; }
      branding_rpm=$(realpath -e "$2")
      shift 2
      ;;
    --security-build-manifest)
      (($# >= 2)) || { usage >&2; exit 2; }
      [[ -z "$security_build_manifest" ]] || { usage >&2; exit 2; }
      security_build_manifest=$(realpath -e "$2")
      shift 2
      ;;
    --security-source-root)
      (($# >= 2)) || exit 2
      [[ -z "$security_source_root" ]] || { echo 'Provide exactly one Security Center source snapshot.' >&2; exit 2; }
      security_source_root=$(realpath -e "$2")
      test -d "$security_source_root"
      shift 2
      ;;
    --production-rpm)
      (($# >= 2)) || { usage >&2; exit 2; }
      production_rpms+=("$(realpath -e "$2")")
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      exit 2
      ;;
  esac
done

[[ -n "$intelligence_rpm" && -n "$swappy_rpm" && -n "$session_rpm" && -n "$files_rpm" && -n "$dms_rpm" && -n "$base_iso" && -n "$output" && -n "$branding_rpm" && -n "$security_build_manifest" && -n "$security_source_root" && ${#security_rpms[@]} -eq 2 && ${#production_rpms[@]} -ge 1 ]] || { usage >&2; exit 2; }
[[ "$(basename "$branding_rpm")" == greyward-branding-*.rpm ]] || { echo "Invalid branding RPM." >&2; exit 2; }
[[ -f "$base_iso" ]] || { echo "Base ISO not found: $base_iso" >&2; exit 1; }
[[ ! -e "$output" ]] || { echo "Output already exists: $output" >&2; exit 2; }
[[ ${#enrollment_rpms[@]} -eq 2 ]] || { echo 'Two matched enrollment/runtime RPMs are required.' >&2; exit 2; }
[[ -n "$baseline" && "$base_sha256" =~ ^[0-9a-fA-F]{64}$ ]] || {
  echo 'A captured --baseline and verified vendor --base-sha256 are required.' >&2; exit 2;
}
printf '%s  %s\n' "$base_sha256" "$base_iso" | sha256sum -c -

for command in mkksiso xorriso mcopy rpm rpmkeys rpm2cpio cpio tar gzip sha256sum awk sed realpath python3 find sort xargs df cmp createrepo_c dnf5 flatpak git curl unshare; do
  command -v "$command" >/dev/null || { echo "Required command not found: $command" >&2; exit 1; }
done
fedora_release=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["fedora"])' "$baseline")
[[ "$fedora_release" =~ ^(44|45)$ ]] || { echo 'Unsupported installer Fedora release.' >&2; exit 1; }
volume="GREYWARD-INSTALLER-$fedora_release"
base_volume=$(xorriso -indev "$base_iso" -pvd_info 2>/dev/null | sed -n 's/^Volume Id[[:space:]]*:[[:space:]]*//p')
[[ "$base_volume" =~ ^Fedora-.*-$fedora_release(-|$) ]] || {
  echo "Base media volume $base_volume does not match Fedora $fedora_release." >&2; exit 1;
}
bash -n "$stage_validator"
# The checkout can live on Windows and therefore carry CRLF source files. The
# canonical stager normalizes these files before hashing; syntax-check the same
# normalized bytes here instead of rejecting an otherwise valid source checkout.
check_shell_syntax() {
  local path=$1
  tr -d '\r' < "$path" | bash -n
}
verify_flatpak_helper() {
  local canonical=$1 embedded=$2
  # Match the whole current offline transaction, including its EXIT restoration
  # of the trusted online origin. An old substring gate required the retired
  # disable-only implementation and rejected the verified origin repair.
  tr -d '\r' < "$canonical" | cmp - "$embedded" || {
    echo 'Final ISO offline Flatpak helper differs from canonical source.' >&2; return 1;
  }
  if grep -Eq 'remote-add.*flathub[[:space:]]+https?://' "$embedded"; then
    echo 'Final ISO offline Flatpak helper contains a network Flathub remote.' >&2; return 1
  fi
}
check_shell_syntax "$repo_root/environment/production/provision-firstboot.sh"
check_shell_syntax "$repo_root/environment/production/provision.sh"
check_shell_syntax "$repo_root/environment/production/install-offline-flatpaks.sh"
check_shell_syntax "$repo_root/environment/flatpak/greyward-software"
check_shell_syntax "$repo_root/environment/flatpak/greyward-bazaar-start"
python3 -c 'import rpm, libdnf5'
if [[ "$(id -u)" != 0 ]]; then
  sudo -n true || { echo 'Offline dependency validation requires noninteractive sudo.' >&2; exit 1; }
fi
[[ -d "$work_root" ]] || { echo "ISO work root is not a directory." >&2; exit 1; }
mkdir -p "$(dirname "$output")"
[[ ! -e "$output.manifest.json" && ! -e "$output.sha256" ]] || {
  echo 'Output sidecars already exist; choose a new output name.' >&2; exit 2;
}
for directory in "$work_root" "$repo_root" "$(dirname "$output")"; do
  available=$(df -Pk "$directory" | awk 'END {print $4}')
  [[ "$available" -ge 41943040 ]] || { echo "At least 40 GiB free required at $directory for standalone media and dependency validation." >&2; exit 1; }
done

# Fedora Workstation media intentionally suppress the account page because
# GNOME Initial Setup owns account creation after reboot. GREYWARD removes that
# path, so accepting such media would recreate the no-account/CLI failure. The
# Fedora Everything/netinst volume id starts with Fedora-E-; reject other
# product media before doing the expensive staging and ISO compose.
base_volume_id=$(xorriso -indev "$base_iso" -pvd_info 2>&1 | awk -F"'" '/Volume id/ { print $2; exit }')
if [[ "$base_volume_id" != Fedora-E-* ]]; then
  echo "Unsupported base ISO volume id '$base_volume_id'. Use Fedora Everything/netinst media (Fedora-E-*), not a Workstation/live ISO." >&2
  exit 2
fi

# build.sh is the only producer of the production payload. Keep the large
# stage, branding extraction, and mkksiso working tree on the native Linux
# filesystem selected by the caller; only the final ISO may be copied elsewhere.
stage=$(mktemp -d "$repo_root/.greyward-iso-stage.XXXXXX")
iso_tree=$(mktemp -d "$work_root/.greyward-installer-iso.XXXXXX")
branding_root=$(mktemp -d "$work_root/.greyward-installer-branding.XXXXXX")
publication=$(mktemp -d "$(dirname "$output")/.greyward-iso-publication.XXXXXX")
cleanup() { rm -rf "$stage" "$iso_tree" "$branding_root" "$publication"; }
trap cleanup EXIT

staging_args=(
  --office-source-root "$office_root"
  --output "$stage/production"
  --branding-rpm "$branding_rpm"
  --dms-rpm "$dms_rpm"
  --session-rpm "$session_rpm"
  --files-rpm "$files_rpm"
  --swappy-rpm "$swappy_rpm"
  --intelligence-rpm "$intelligence_rpm"
  --security-rpm "${security_rpms[0]}"
  --security-rpm "${security_rpms[1]}"
  --security-build-manifest "$security_build_manifest"
  --security-source-root "$security_source_root"
  --baseline "$baseline" --fedora-release "$fedora_release"
)
for rpm in "${production_rpms[@]}"; do
  staging_args+=(--production-rpm "$rpm")
done
for rpm in "${enrollment_rpms[@]}"; do staging_args+=(--enrollment-rpm "$rpm"); done
for rpm in "${office_rpms[@]}"; do staging_args+=(--office-rpm "$rpm"); done
if $dms_candidate; then staging_args+=(--dms-candidate); fi
bash "$repo_root/environment/image/build.sh" "${staging_args[@]}" "${mailcraft_args[@]}" --require-complete
# Layer GREYWARD branding and the version-pinned Fedora 45 keyboard ordering
# into Anaconda's updates image. Anaconda still owns layout selection, disk
# encryption, storage and account setup. The full branding RPM is staged
# and is applied before the first installed-system LUKS unlock.
branding_payload="$branding_root/root"
mkdir -p "$branding_payload"
rpm2cpio "$branding_rpm" | (cd "$branding_payload" && cpio -idm --quiet)
# Stable RPM names must not disguise old branding. Match the actual installer
# and boot assets to this checkout, just as the Security Center manifest does.
while IFS='|' read -r source installed; do
  cmp "$repo_root/$source" "$branding_payload/$installed" || {
    echo "Branding RPM is stale: $installed. Rebuild branding from this source." >&2; exit 1;
  }
done <<'BRANDING'
packaging/greyward-branding/SOURCES/greyward-anaconda.conf|etc/anaconda/profile.d/greyward.conf
packaging/greyward-branding/SOURCES/greyward-anaconda.css|usr/share/anaconda/pixmaps/greyward-anaconda.css
branding/generated/boot/greyward-symbol-256.png|usr/share/anaconda/pixmaps/greyward-anaconda-logo.png
packaging/greyward-branding/SOURCES/greyward.script|usr/share/plymouth/themes/greyward/greyward.script
packaging/greyward-branding/SOURCES/greyward.plymouth|usr/share/plymouth/themes/greyward/greyward.plymouth
packaging/greyward-branding/SOURCES/greyward-update-status.service|usr/lib/systemd/system/greyward-update-status.service
packaging/greyward-branding/SOURCES/verify-boot-theme.py|usr/libexec/greyward/verify-boot-theme
packaging/greyward-branding/SOURCES/greyward-plymouth-module.sh|usr/lib/dracut/modules.d/46greyward-plymouth/module-setup.sh
branding/source/greyward-software.svg|usr/share/icons/hicolor/scalable/apps/greyward-software.svg
branding/source/greyward-image-viewer.svg|usr/share/icons/hicolor/scalable/apps/greyward-image-viewer.svg
branding/source/greyward-settings.svg|usr/share/icons/hicolor/scalable/apps/greyward-settings.svg
environment/production/desktop-entry-overrides/org.gnome.Loupe.desktop|usr/local/share/applications/org.gnome.Loupe.desktop
environment/flatpak/software-runtime.desktop|usr/local/share/applications/io.github.kolunmi.Bazaar.desktop
BRANDING
for installer_branding_path in \
  etc/anaconda/profile.d/greyward.conf \
  usr/share/anaconda/pixmaps/greyward-anaconda-logo.png \
  usr/share/anaconda/pixmaps/greyward-anaconda.css; do
  test -s "$branding_payload/$installer_branding_path"
done
installer_members=(
  etc/anaconda/profile.d/greyward.conf
  usr/share/anaconda/pixmaps/greyward-anaconda-logo.png
  usr/share/anaconda/pixmaps/greyward-anaconda.css
)
keyboard_contract=()
if [[ "$fedora_release" == 45 ]]; then
  command -v unsquashfs >/dev/null || {
    echo 'Fedora 45 keyboard ordering requires squashfs-tools.' >&2; exit 1;
  }
  xorriso -osirrox on -indev "$base_iso" -extract /images/install.img "$branding_root/stage2.img"
  keyboard_files=$(python3 "$repo_root/environment/image/installer_keyboard.py" \
    "$branding_root/stage2.img" "$branding_payload")
  mapfile -t keyboard_members <<< "$keyboard_files"
  installer_members+=("${keyboard_members[@]}")
  keyboard_contract=(--keyboard-root "$branding_payload")
fi
(
  cd "$branding_payload"
  printf '%s\n' "${installer_members[@]}" |
    cpio -o -H newc --quiet | gzip -9 > "$iso_tree/updates.img"
)

# Downloads happen here, never on the user's installation. The helper uses
# disposable package databases and tests the closure with networking absent.
if [[ "$(id -u)" == 0 ]]; then
  python3 "$repo_root/environment/image/build-offline.py" --stage "$stage/production"
else
  sudo -n python3 "$repo_root/environment/image/build-offline.py" --stage "$stage/production"
fi
# Hash the actual staged configuration, assets and RPM bytes, after baseline
# preferences have been applied. The installed first-boot gate verifies this.
(
  cd "$stage/production"
  find . -type f ! -name payload.sha256 -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > payload.sha256
)
# Validate only after the offline repository, Flatpak inventory and payload
# manifest have been generated. This is the complete tree copied into the ISO.
bash "$stage_validator" "$stage/production"
python3 "$repo_root/environment/image/verify-software-inputs.py" \
  --repo "$repo_root" --stage "$stage/production"
python3 "$repo_root/packaging/greyward-office/verify-inputs.py" \
  --repo "$office_root" --stage "$stage/production"
python3 "$repo_root/packaging/greyward-office/stage-channel.py" \
  --repo "$repo_root" --offline "$stage/production/offline" --verify --require-published

# The target Kickstart resolves this tree from the mounted installer media
# (normally /run/install/repo/greyward, with controlled fallbacks). Keep the
# account hand-off artifacts out: a direct boot ISO has no disposable
# account and Anaconda creates the only user that will remain installed.
mkdir -p "$iso_tree/greyward"
cp -a "$stage/production" "$iso_tree/greyward/"
# Anaconda's CD-ROM source reads root repodata. Package URLs point to the one
# embedded payload; the first reboot uses that same repository after copying.
createrepo_c --outputdir "$iso_tree" --location-prefix greyward/production/offline/rpm \
  --groupfile "$iso_tree/greyward/production/offline/comps.xml" \
  "$iso_tree/greyward/production/offline/rpm"
if [[ "$(id -u)" == 0 ]]; then
  python3 "$repo_root/environment/image/build-offline.py" --verify-media-repo "$iso_tree" --fedora-release "$fedora_release"
else
  sudo -n python3 "$repo_root/environment/image/build-offline.py" --verify-media-repo "$iso_tree" --fedora-release "$fedora_release"
fi

awk -v stage="$stage" '
  {
    gsub("__GREYWARD_STAGE__", stage)
    print
  }
' "$repo_root/environment/image/installer.ks.tmpl" > "$iso_tree/installer.ks"

# mkksiso injects the Kickstart, production payload, and the minimal GTK
# branding image into every normal boot path. The menu remains useful for the explicit
# media-test/basic-graphics paths, while the default entry is unmistakably the
# GREYWARD installer.
# Hyper-V's basic Linux framebuffer can stay black when Anaconda starts its
# graphical stage with accelerated mode selection. Keep the normal installer
# entry conservative; the installed GREYWARD desktop keeps its native mode.
mkksiso \
  --tmp "$work_root" \
  --ks "$iso_tree/installer.ks" \
  --updates "$iso_tree/updates.img" \
  --cmdline 'inst.profile=greyward inst.geoloc=0' \
  --add "$iso_tree/greyward" \
  --add "$iso_tree/repodata" \
  --replace "Install Fedora $fedora_release" 'Install GREYWARD OS' \
  --replace "Test this media & install Fedora $fedora_release" 'Test GREYWARD media & install GREYWARD OS' \
  --replace 'set default="1"' 'set default="0"' \
  --replace "linux /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=$volume quiet" \
            "linux /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=$volume nomodeset quiet" \
  --volid "$volume" \
  "$base_iso" "$publication/image.iso"

# The embedded Test-media entry uses rd.live.check. Verify the checksum that
# mkksiso implants by default before giving the image its final filename.
checkisomd5 --verbose "$publication/image.iso"

# Inspect the embedded payload, not merely mkksiso's exit status. A failed
# compose/inspection never leaves a plausibly complete final ISO filename.
python3 "$repo_root/environment/image/installer-contract.py" \
  --iso "$publication/image.iso" --branding-root "$branding_payload" \
  --fedora-release "$fedora_release" "${keyboard_contract[@]}"
xorriso -osirrox on -indev "$publication/image.iso" \
  -extract /greyward/production "$publication/production"
(cd "$publication/production" && sha256sum --quiet -c payload.sha256)
bash "$stage_validator" "$publication/production"
python3 "$repo_root/environment/image/verify-software-inputs.py" \
  --repo "$repo_root" --stage "$publication/production"
python3 "$repo_root/packaging/greyward-office/verify-inputs.py" \
  --repo "$office_root" --stage "$publication/production"
python3 "$repo_root/packaging/greyward-office/stage-channel.py" \
  --repo "$repo_root" --offline "$publication/production/offline" --verify --require-published
# Exercise the same recursive copy boundary used by Anaconda. This catches a
# manifest/tree mismatch before a candidate is attached to a VM.
mkdir -p "$publication/payload-copy"
cp -a "$publication/production" "$publication/payload-copy/"
(cd "$publication/payload-copy/production" && sha256sum --quiet -c payload.sha256)
verify_flatpak_helper "$repo_root/environment/production/install-offline-flatpaks.sh" \
  "$publication/production/install-offline-flatpaks.sh"
grep -Fq 'tee -a "$log" "$console"' \
  "$publication/production/provision-firstboot.sh" || {
  echo 'Final ISO does not stream first-boot logs to tty1.' >&2; exit 1;
}
grep -Fq 'GREYWARD provisioning:' "$publication/production/provision.sh" || {
  echo 'Final ISO is missing provisioning phase markers.' >&2; exit 1;
}
cmp "$baseline" "$publication/production/artifacts/runtime-baseline.json" || \
  python3 - "$baseline" "$publication/production/artifacts/runtime-baseline.json" <<'PY'
import json, sys
assert json.load(open(sys.argv[1])) == json.load(open(sys.argv[2])), 'Embedded baseline mismatch'
PY
final_volume=$(xorriso -indev "$publication/image.iso" -pvd_info 2>&1 | awk -F"'" '/Volume id/ {print $2; exit}')
[[ "$final_volume" == "$volume" ]]
python3 - "$publication" "$base_iso" "$baseline" "$branding_rpm" "$security_build_manifest" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
def sha(path):
    with open(path, 'rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()
json.dump({'schema': 'greyward.iso-provenance/v1', 'iso_sha256': sha(root/'image.iso'),
           'release': json.loads((root/'production/manifest.json').read_text()).get('release'),
           'base_iso_sha256': sha(sys.argv[2]), 'baseline_sha256': sha(sys.argv[3]),
           'branding_rpm_sha256': sha(sys.argv[4]), 'security_manifest_sha256': sha(sys.argv[5]),
           'payload_manifest_sha256': sha(root/'production/payload.sha256'),
           'offline_payload_sha256': sha(root/'production/offline/manifest.json'),
           'installation_requires_network': False,
           'installer_dependency_resolution_tested': True,
           'installed_system_tested': False}, open(root/'manifest.json', 'w'), indent=2)
PY
iso_sha256=$(sha256sum "$publication/image.iso" | awk '{print $1}')
printf '%s  %s\n' "$iso_sha256" "$(basename "$output")" > "$publication/image.sha256"
ln "$publication/manifest.json" "$output.manifest.json"
ln "$publication/image.sha256" "$output.sha256"
ln "$publication/image.iso" "$output"

printf 'GREYWARD installer ISO: %s\n' "$output"
printf 'SHA256: '
sha256sum "$output" | awk '{print $1}'
