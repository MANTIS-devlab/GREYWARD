Name: greyward-files
Version: 1.5.1
Release: 10%{?dist}
Summary: GREYWARD Strata file manager and transparent desktop integration
License: MIT AND GPL-3.0-only AND GPL-2.0-or-later AND Apache-2.0 AND OFL-1.1 AND ISC AND LGPL-2.0-or-later AND LicenseRef-UnRAR AND LicenseRef-GREYWARD-Branding
URL: https://github.com/lgse/strata
ExclusiveArch: x86_64
Source0: strata-%{version}-x86_64-unknown-linux-gnu.tar.gz
Source1: strata-source.tar.gz
Source2: greyward-files-inputs.tar.gz
Source3: pcmanfm-qt-2.5.0.tar.xz
Source4: strata-vendor-%{version}.tar.gz
Source5: strata-%{version}-vendor.toml
BuildRequires: cmake
BuildRequires: gcc-c++
BuildRequires: qt6-qtbase-devel
BuildRequires: python3
BuildRequires: patch
BuildRequires: cmake(fm-qt6) >= 2.5.0
BuildRequires: cmake(lxqt2-build-tools) >= 2.5.0
BuildRequires: cmake(LayerShellQt)
BuildRequires: cmake(Qt6LinguistTools)
BuildRequires: qt6-qtbase-private-devel
BuildRequires: libexif-devel
BuildRequires: rust >= 1.99.1
BuildRequires: cargo
BuildRequires: pkgconf-pkg-config
BuildRequires: pkgconfig(cairo)
BuildRequires: pkgconfig(gdk-pixbuf-2.0)
BuildRequires: pkgconfig(gio-2.0)
BuildRequires: pkgconfig(pango)
BuildRequires: pkgconfig(xkbcommon)
BuildRequires: pkgconfig(fontconfig)
# Native ELF dependencies are generated from the private desktop component.
# Do not pull in the public PCManFM browser, terminal or sudo front ends.
Requires: qt6-qtwayland
Requires: kf6-kimageformats
Requires: python3
Requires: bubblewrap
# External helper programs are not found by ELF dependency generation.
Requires: /usr/bin/prlimit
Requires: /usr/bin/nice
Requires: /usr/bin/magick
Requires: /usr/bin/ffmpeg
Requires: /usr/bin/ffprobe
Requires: /usr/bin/fc-list
Requires: /usr/bin/unsquashfs
Requires: gvfs
Requires: gvfs-smb
Requires: gvfs-fuse
Requires: udisks2
Requires: breeze-icon-theme
Requires: greyward-session >= 0.1.0-17
Requires: greyward-security-center >= 0.1.0-123
Requires: greyward-security-context >= 0.1.0-114
%global strata_source_commit 64c7fa5dd937dcbe34374a829f68a6c195dab8e6
%global strata_source_root lgse-strata-64c7fa5
%{!?greyward_cargo_target:%global greyward_cargo_target strata-target}
%global debug_package %{nil}
# Keep the checked built ELF intact during packaging.
%global __brp_strip %{nil}
%global __brp_strip_comment_note %{nil}
%global __brp_strip_lto %{nil}

%description
Pinned-source Strata with bounded GREYWARD integration patches, app-specific Obsidian defaults and a
desktop-only Qt style. PCManFM-Qt supplies transparent icons while DMS owns
wallpaper. No portal replacements or privileged file manager are installed.
Candidate package: installed workflow and clean-image validation remain pending.

%prep
%setup -q -c -T
tar -xzf %{SOURCE2}
python3 - %{SOURCE0} %{SOURCE1} %{SOURCE3} %{SOURCE4} %{SOURCE5} <<'PY'
import hashlib,json,pathlib,shutil,sys,tarfile
m=json.loads(pathlib.Path('packaging/greyward-files/source.json').read_text())
for key,path in zip(('binary','source','desktop','vendor','cargo_config'),sys.argv[1:]):
    if hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()!=m['inputs'][key]['sha256']:
        raise SystemExit('Input digest mismatch')
    if key not in ('vendor','cargo_config'):
        with tarfile.open(path) as archive:
            archive.extractall(key,filter='data')
if pathlib.Path('binary/strata-%{version}-x86_64-unknown-linux-gnu/SOURCE_COMMIT').read_text().strip()!=m['inputs']['binary']['commit']:
    raise SystemExit('Binary generation mismatch')
for name,digest in m['inputs']['desktop']['patchPreimage'].items():
    if hashlib.sha256((pathlib.Path('desktop')/m['inputs']['desktop']['root']/name).read_bytes()).hexdigest()!=digest:
        raise SystemExit('Desktop patch preimage changed')
source=pathlib.Path('source')/m['inputs']['source']['root']
if hashlib.sha256((source/'Cargo.lock').read_bytes()).hexdigest()!=m['cargoLockSha256']:
    raise SystemExit('Locked Rust dependencies changed')
for name,digest in m['sourcePatches'].items():
    if hashlib.sha256((pathlib.Path('packaging/greyward-files')/name).read_bytes().replace(b'\r\n',b'\n')).hexdigest()!=digest:
        raise SystemExit('Strata source patch changed')
for name,digest in m['inputs']['desktop']['patches'].items():
    if hashlib.sha256((pathlib.Path('packaging/greyward-files')/name).read_bytes().replace(b'\r\n',b'\n')).hexdigest()!=digest:
        raise SystemExit('Desktop source patch changed')
for name,digest in m['inputs']['desktop']['integrationInputs'].items():
    if hashlib.sha256(pathlib.Path(name).read_bytes().replace(b'\r\n',b'\n')).hexdigest()!=digest:
        raise SystemExit('Desktop integration input changed')
with tarfile.open(sys.argv[4]) as archive:
    archive.extractall(source,filter='data')
# Rune assets are part of the unversioned vendored crate in this release.
(source/'.cargo').mkdir(exist_ok=True)
(source/'.cargo/config.toml').write_bytes(pathlib.Path(sys.argv[5]).read_bytes())
PY
patch --directory=desktop/pcmanfm-qt-2.5.0 -p1 --fuzz=0 < packaging/greyward-files/pcmanfm-desktop-only.patch
patch --directory=desktop/pcmanfm-qt-2.5.0 -p1 --fuzz=0 < packaging/greyward-files/pcmanfm-multi-output.patch
patch --directory=desktop/pcmanfm-qt-2.5.0 -p1 --fuzz=0 < packaging/greyward-files/pcmanfm-strata-routing.patch
patch --directory=desktop/pcmanfm-qt-2.5.0 -p1 --fuzz=0 < packaging/greyward-files/pcmanfm-scan-properties.patch
patch --directory=desktop/pcmanfm-qt-2.5.0 -p1 --fuzz=0 < packaging/greyward-files/pcmanfm-lifecycle.patch
patch --directory=desktop/pcmanfm-qt-2.5.0 -p1 --fuzz=0 < packaging/greyward-files/pcmanfm-no-automount.patch
patch --directory=desktop/pcmanfm-qt-2.5.0 -p1 --fuzz=0 < packaging/greyward-files/pcmanfm-folder-art.patch
cp environment/session/desktop/output-layout.h desktop/pcmanfm-qt-2.5.0/pcmanfm/greyward-output-layout.h
patch --directory=source/%{strata_source_root} -p1 --fuzz=0 < packaging/greyward-files/strata-preview-mode.patch
patch --directory=source/%{strata_source_root} -p1 --fuzz=0 < packaging/greyward-files/strata-native-icons.patch
patch --directory=source/%{strata_source_root} -p1 --fuzz=0 < packaging/greyward-files/strata-scan-properties.patch
patch --directory=source/%{strata_source_root} -p1 --fuzz=0 < packaging/greyward-files/strata-window-controls.patch
patch --directory=source/%{strata_source_root} -p1 --fuzz=0 < packaging/greyward-files/strata-protected-folders.patch
patch --directory=source/%{strata_source_root} -p1 --fuzz=0 < packaging/greyward-files/strata-workspace.patch
patch --directory=source/%{strata_source_root} -p1 --fuzz=0 < packaging/greyward-files/strata-folder-art.patch
patch --directory=source/%{strata_source_root} -p1 --fuzz=0 < packaging/greyward-files/strata-frost.patch

%build
export CARGO_HOME="$PWD/cargo-home"
mkdir -p "%{greyward_cargo_target}"
export CARGO_TARGET_DIR="$(realpath "%{greyward_cargo_target}")"
export PKG_CONFIG=/usr/bin/pkgconf
# No debug package is produced. Keep the other Fedora compiler flags.
export RUSTFLAGS="${RUSTFLAGS:-} -C debuginfo=0"
export CARGO_PROFILE_RELEASE_LTO=thin
export STRATA_RELEASE_TAG=v%{version}
export STRATA_BUILD_COMMIT=%{strata_source_commit}+greyward-files1
export STRATA_UPDATER=disabled
export STRATA_INTEGRATIONS=package
python3 tools/generate-file-icons.py --catalog branding/source/greyward-icon-family.json --upstream source/%{strata_source_root} --destination icons-build
# Rune compiles these packaged icons into the same named catalog as upstream.
# Keep toolbar/action glyphs on upstream's theme-aware paths.
icons=source/%{strata_source_root}/crates/strata-kit/icons/greyward
install -d "$icons"
# Rune's restricted vector compiler rejects SVG title elements. Strip only
# those metadata lines from the private build copies. Preserve the theme SVGs.
folder_icon() {
    dest="$icons/strata-folder-$3.svg"
    sed '/^[[:space:]]*<title>[^<]*<\/title>[[:space:]]*$/d' \
        "icons-build/theme/Greyward/$1/places/folder-$2.svg" > "$dest"
    install -m 0644 "$dest" "$icons/../lucide-extra/"
}
folder_icon scalable denied denied
for state in locked unlocked; do
    key=$state
    if [ "$state" = locked ]; then key=protected; fi
    folder_icon scalable "$state" "$key"
    folder_icon 24x24 "$state" "$key-small"
    folder_icon 16x16 "$state" "$key-tiny"
done
# Additional desktop MIME families without a matching upstream object glyph.
# Use the theme vectors directly, never the default application icons.
# Named Office MIME icons override generic theme lookups in shared-mime-info.
# Copy only the original document SVGs. Never substitute application artwork.
for app in writer sheets slides pdf; do
    target="strata-greyward-$app-document.svg"
    install -m 0644 "branding/source/greyward-$app-document.svg" "$icons/$target"
    install -m 0644 "$icons/$target" "$icons/../lucide-extra/"
done
for mime in x-office-document application-x-desktop application-x-executable application-x-rpm application-octet-stream application-pgp-keys; do
    key=$(echo "$mime" | tr . -)
    install -m 0644 "icons-build/theme/Greyward/scalable/mimetypes/$mime.svg" "$icons/strata-mime-$key.svg"
    install -m 0644 "$icons/strata-mime-$key.svg" "$icons/../lucide-extra/"
done
install -C -m 0644 icons-build/strata/icons/catppuccin/*.svg "$icons/"
for glyph in folder folder-open folder-archive folder-input folder-output folder-plus file-text file-code file-terminal file-spreadsheet file-archive file-type image audio-lines video presentation; do
    install -C -m 0644 "icons-build/strata/icons/scalable/actions/strata-$glyph.svg" "$icons/"
done
(cd source/%{strata_source_root} && cargo build --release --frozen --offline --jobs "${CARGO_BUILD_JOBS:-2}")
cmake -S environment/session/desktop/style -B style-build -DCMAKE_BUILD_TYPE=Release
cmake --build style-build --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-2}"
# Match Fedora's PIE executable contract even in a minimal builder. Preserve
# supplied distribution linker hardening; non-PIE Qt signal pointers can differ.
cmake -S desktop/pcmanfm-qt-2.5.0 -B desktop-build \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
  -DCMAKE_EXE_LINKER_FLAGS="${LDFLAGS:-} -pie" \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_INSTALL_LIBDIR=lib64
cmake --build desktop-build --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-2}"

%install
binary=binary/strata-%{version}-x86_64-unknown-linux-gnu
install -Dm0755 "%{greyward_cargo_target}/release/strata" %{buildroot}/usr/libexec/greyward/files/strata
install -Dm0755 desktop-build/pcmanfm/pcmanfm-qt %{buildroot}/usr/libexec/greyward/files/pcmanfm-qt
install -d %{buildroot}/usr/share/greyward/files/desktop/translations
find desktop-build/pcmanfm -maxdepth 1 -type f -name 'pcmanfm-qt_*.qm' -exec install -m0644 {} %{buildroot}/usr/share/greyward/files/desktop/translations/ \;
install -Dm0755 environment/session/desktop/strata-launcher %{buildroot}/usr/bin/strata
# A Windows source bundle must never put CR into the kernel interpreter path.
sed -i 's/\r$//' %{buildroot}/usr/bin/strata
install -Dm0755 style-build/libgreywarddesktop.so %{buildroot}%{_libdir}/greyward/desktop/qt/styles/libgreywarddesktop.so
for helper in greyward-files-seed greyward-desktop-icons greyward-desktop-shortcut; do
    install -Dm0755 environment/session/$helper %{buildroot}/usr/local/libexec/$helper
done
install -Dm0644 environment/session/greyward-desktop-icons.service %{buildroot}/usr/lib/systemd/user/greyward-desktop-icons.service
for asset in obsidian.toml silver.toml transparent.svg settings.conf strata-settings.toml; do
    install -Dm0644 environment/session/desktop/$asset %{buildroot}/usr/share/greyward/files/$asset
done
cp -a environment/session/desktop/actions %{buildroot}/usr/share/greyward/files/
install -d %{buildroot}/usr/share/icons %{buildroot}/usr/share/greyward/files
cp -a icons-build/theme/Greyward %{buildroot}/usr/share/icons/
cp -a icons-build/strata %{buildroot}/usr/share/greyward/files/strata-resources
install -Dm0644 icons-build/receipt.json %{buildroot}/usr/share/greyward/files/icons-receipt.json
install -Dm0644 environment/session/desktop/greyward-mimeapps.list %{buildroot}/etc/xdg/greyward-mimeapps.list
# Higher-priority local service directory avoids overwriting Nautilus's RPM file.
install -Dm0644 environment/session/desktop/org.freedesktop.FileManager1.service %{buildroot}/usr/local/share/dbus-1/services/org.freedesktop.FileManager1.service
install -Dm0644 "$binary/io.github.lgse.Strata.desktop" %{buildroot}/usr/share/applications/io.github.lgse.Strata.desktop
# GREYWARD owns the distribution icon; the executable is derived from pinned source.
install -Dm0644 branding/source/greyward-files.svg %{buildroot}/usr/share/icons/hicolor/scalable/apps/greyward-files.svg
install -Dm0644 branding/source/greyward-files.svg %{buildroot}/usr/share/icons/hicolor/scalable/apps/io.github.lgse.Strata.svg
sed -i 's|^Icon=io.github.lgse.Strata$|Icon=/usr/share/icons/hicolor/scalable/apps/greyward-files.svg|' %{buildroot}/usr/share/applications/io.github.lgse.Strata.desktop
install -Dm0644 packaging/greyward-files/source.json %{buildroot}/usr/share/greyward/files/source.json
mkdir -p %{buildroot}%{_licensedir}/%{name}
cp "$binary/LICENSE" "$binary/THIRD_PARTY_LICENSES.md" "$binary/UnRAR.txt" %{buildroot}%{_licensedir}/%{name}/
cp -a source/%{strata_source_root}/data/licenses %{buildroot}%{_licensedir}/%{name}/upstream
install -m0644 source/%{strata_source_root}/vendor/rune/assets/Inter-LICENSE.txt %{buildroot}%{_licensedir}/%{name}/Inter-LICENSE.txt
install -m0644 branding/LICENSE %{buildroot}%{_licensedir}/%{name}/GREYWARD-Branding-NOTICE
install -m0644 desktop/pcmanfm-qt-2.5.0/LICENSE %{buildroot}%{_licensedir}/%{name}/PCManFM-LICENSE
cp -a icons-build/LICENSES %{buildroot}%{_licensedir}/%{name}/icon-family

%check
grep -Fxq 'sidebar_show_system_mounts = true' %{buildroot}/usr/share/greyward/files/strata-settings.toml
GREYWARD_FILES_PACKAGE_ROOT="%{buildroot}" python3 tests/test_files_launchers.py
g++ -std=c++17 -Wall -Wextra -Werror tests/test_desktop_output_layout.cpp $(pkg-config --cflags --libs Qt6Core) -o desktop-output-layout-test
./desktop-output-layout-test
export CARGO_HOME="$PWD/cargo-home"
mkdir -p "%{greyward_cargo_target}"
export CARGO_TARGET_DIR="$(realpath "%{greyward_cargo_target}")"
export PKG_CONFIG=/usr/bin/pkgconf
# Validate the compiled Rune catalog without starting a desktop session.
export RUSTFLAGS="${RUSTFLAGS:-} -C debuginfo=0"
export CARGO_PROFILE_RELEASE_LTO=thin
export STRATA_RELEASE_TAG=v%{version}
export STRATA_BUILD_COMMIT=%{strata_source_commit}+greyward-files1
export STRATA_UPDATER=disabled
export STRATA_INTEGRATIONS=package
(cd source/%{strata_source_root} && cargo test --release --frozen --offline --jobs "${CARGO_BUILD_JOBS:-2}" -p strata-kit --lib -- icons::lucide fonts::tests)
python3 - <<'PY'
import pathlib,hashlib,os
source=pathlib.Path(os.environ['CARGO_TARGET_DIR'])/'release/strata'
installed=pathlib.Path('%{buildroot}/usr/libexec/greyward/files/strata')
launcher=pathlib.Path('%{buildroot}/usr/bin/strata')
assert launcher.read_bytes().startswith(b'#!/usr/bin/sh\n')
assert b'\r' not in launcher.read_bytes()
if hashlib.sha256(source.read_bytes()).digest()!=hashlib.sha256(installed.read_bytes()).digest():
    raise SystemExit('Built executable changed during packaging')
assert 'Exec=strata %%U' in pathlib.Path('%{buildroot}/usr/share/applications/io.github.lgse.Strata.desktop').read_text()
PY

%files
/usr/bin/strata
/usr/libexec/greyward/files/strata
/usr/libexec/greyward/files/pcmanfm-qt
%{_libdir}/greyward/desktop/qt/styles/libgreywarddesktop.so
/usr/local/libexec/greyward-files-seed
/usr/local/libexec/greyward-desktop-icons
/usr/local/libexec/greyward-desktop-shortcut
/usr/lib/systemd/user/greyward-desktop-icons.service
/usr/share/greyward/files
%config(noreplace) /etc/xdg/greyward-mimeapps.list
/usr/local/share/dbus-1/services/org.freedesktop.FileManager1.service
/usr/share/applications/io.github.lgse.Strata.desktop
/usr/share/icons/hicolor/scalable/apps/io.github.lgse.Strata.svg
/usr/share/icons/hicolor/scalable/apps/greyward-files.svg
/usr/share/icons/Greyward
%license %{_licensedir}/%{name}

%changelog
* Thu Dec 31 2026 MANTIS SYSTEMS - 1.5.1-10
- Use the common control artwork, remove the extra outline and match inactive colours.

* Thu Dec 31 2026 MANTIS SYSTEMS - 1.5.1-9
- Match the round window controls in Security Center and the native terminal.

* Thu Dec 31 2026 MANTIS SYSTEMS - 1.5.1-7
- Use geometric window actions with independent target spacing in both Strata title bars.

* Wed Dec 30 2026 MANTIS SYSTEMS - 1.5.1-6
- Share silver folder locks and optical sizes between the native theme and Strata.

* Wed Dec 30 2026 MANTIS SYSTEMS - 1.5.1-5
- Preserve folder access indicators over saved Strata colors, glyphs and thumbnails.

* Wed Dec 30 2026 MANTIS SYSTEMS - 1.5.1-4
- Distinguish sealed, accessible and denied folders in Strata and on the desktop.

* Wed Dec 30 2026 MANTIS SYSTEMS - 1.5.1-2
- Show mounted system drives in Devices on first launch. Keep existing preferences.

* Wed Dec 30 2026 MANTIS SYSTEMS - 1.5.1-1
- Rebase protected navigation, previews, scan receipts and Graphite on Rune with Vulkan and CPU fallback.

* Wed Dec 30 2026 MANTIS SYSTEMS - 1.3.1-20
- Match desktop PDF, office document, launcher and package artwork across views.
- Show the release action in the verified folder prompt and widen default Size.

* Wed Dec 30 2026 MANTIS SYSTEMS - 1.3.1-19
- Group grid selection and folder actions. Distinguish access denial from protected folders.
- Localize standard locations and refine list rows, file extensions and image frames.

* Tue Dec 29 2026 MANTIS SYSTEMS - 1.3.1-18
- Match verified Desktop aliases in the native folder index and order visible names.
- Suppress the source folder item count while filtering search results.

* Tue Dec 29 2026 MANTIS SYSTEMS - 1.3.1-17
- Use Inter and unify window controls, navigation, grid and preview hierarchy.
- Recognize matching application shortcuts without changing launch policy.
- Derive the Protected Data folder artwork from the shared file icon source.

* Tue Dec 22 2026 MANTIS SYSTEMS - 1.3.1-16
- Lock a personal folder from the Strata menu through Protected Data.

* Tue Dec 22 2026 MANTIS SYSTEMS - 1.3.1-15
- Offer a verified GREYWARD unlock on denied local folder activation.

* Thu Dec 17 2026 MANTIS SYSTEMS - 1.3.1-14
- Draw empty and full Trash as open metal baskets without application tiles.

* Wed Dec 16 2026 MANTIS SYSTEMS - 1.3.1-13
- Match the Labwc window controls independently of file manager text size.

* Wed Dec 16 2026 MANTIS SYSTEMS - 1.3.1-12
- Fit first-launch icon and text sizes to the available logical display space.

* Wed Dec 16 2026 MANTIS SYSTEMS - 1.3.1-11
- Seed the reviewed Strata icon view, density, navigation and preview preferences on first use.

* Wed Dec 16 2026 MANTIS SYSTEMS - 1.3.1-10
- Use one folder silhouette for Files, Strata, desktop directories and folder actions.

* Wed Dec 16 2026 MANTIS SYSTEMS - 1.3.1-9
- Use the blue steel folder for Strata and its application aliases

* Wed Dec 16 2026 MANTIS SYSTEMS - 1.3.1-8
- Update the Strata folder mark and its generated aliases

* Wed Dec 16 2026 MANTIS SYSTEMS - 1.3.1-7
- Improve legibility of folder, file type and device artwork.

* Tue Dec 15 2026 MANTIS SYSTEMS - 1.3.1-6
- Render the default file badge with the shared foreground ink.

* Thu Dec 10 2026 GREYWARD <build@greyward.local> - 1.3.1-1
- Port GREYWARD file icons, scan receipts and isolated previews to Strata's Rune interface.

* Thu Dec 10 2026 GREYWARD <build@greyward.local> - 1.2.2-1
- Update Strata to the last GTK release and backport the calamine 0.39 security update.
- Retain native file icons, scan receipts, and one-shot isolated previews.

* Fri Nov 06 2026 MANTIS SYSTEMS - 1.0.0-24
- Leave automatic volume management to Strata; prevent hidden mount-error dialogs from blocking desktop icons.
- Use PCManFM's actual volume setting names for new profiles.

* Fri Oct 30 2026 MANTIS SYSTEMS - 1.0.0-23
- Retire desktop windows before application cleanup; make independent destruction and repeated teardown safe.
- Gate icons on the bounded DMS startup contract while preserving stored layouts.

* Thu Oct 29 2026 MANTIS SYSTEMS - 1.0.0-22
- Extend existing scan action to folders; add native scan receipts to Properties and desktop menus.

* Tue Oct 27 2026 MANTIS SYSTEMS - 1.0.0-21
- Preserve desktop coordinates across connected-output configurations and icon-process restarts.
- Save positions before hot-unplug deletion and retain existing per-output layouts for rollback.

* Thu Oct 22 2026 MANTIS SYSTEMS - 1.0.0-19
- Seed native Strata Safe Open, scanning and file-context actions without replacing user edits.

* Wed Oct 21 2026 MANTIS SYSTEMS - 1.0.0-18
- Keep transparent icons above wallpaper and reconcile surfaces after output changes.
- Persist unique per-screen icon placement, with drag/menu relocation and unplug fallback.
- Require PIE and preserve distribution linker hardening; check native layout during RPM construction.

* Wed Oct 14 2026 MANTIS SYSTEMS - 1.0.0-17
- Balance semantic accents with darker badges and neutral plain-text icons after visual review.

* Wed Oct 14 2026 MANTIS SYSTEMS - 1.0.0-16
- Strengthen shared semantic icon colors, tinted badges and type glyph contrast; preserve the validated application code generation.

* Wed Oct 14 2026 MANTIS SYSTEMS - 1.0.0-15
- Build pinned Strata source offline; share native MIME/launcher icons and select the existing per-operation bubblewrap renderer without broadening desktop policy.

* Wed Oct 14 2026 MANTIS SYSTEMS - 1.0.0-14
- Declare the pinned preview helper's external tool dependencies explicitly instead of relying on development-host packages.

* Wed Oct 14 2026 MANTIS SYSTEMS - 1.0.0-13
- Cover native generic office, font and compressed-file aliases to avoid mixed fallback artwork.

* Wed Oct 14 2026 MANTIS SYSTEMS - 1.0.0-12
- Resolve Strata extension icons to the same semantic file assets as the native desktop and cover the embedded application icon.

* Wed Oct 14 2026 MANTIS SYSTEMS - 1.0.0-11
- Cover the native GIO inode-directory name so ordinary folders use the shared family instead of a fallback.

* Wed Oct 14 2026 MANTIS SYSTEMS - 1.0.0-10
- Select the native icon theme in the desktop-only Qt style; use PCManFM's supported fallback setting.

* Wed Oct 14 2026 MANTIS SYSTEMS - 1.0.0-9
- Share one Obsidian/Platinum icon family through a native desktop theme and a scoped Strata SVG resource overlay; preserve the attested ELF.

* Tue Oct 13 2026 MANTIS SYSTEMS - 1.0.0-8
- Use ordinary shell readiness for icon ordering while retaining the full native-lock health check.

* Tue Oct 13 2026 MANTIS SYSTEMS - 1.0.0-7
- Keep FileManager1 ownership with the default file manager in desktop-only mode.

* Tue Oct 13 2026 MANTIS SYSTEMS - 1.0.0-6
- Resolve the canonical SVG directly so an active desktop cannot retain a missing theme-icon cache entry.

* Tue Oct 13 2026 MANTIS SYSTEMS - 1.0.0-5
- Use the canonical Obsidian/Platinum folder icon for Strata's installed launcher.

* Tue Oct 13 2026 MANTIS SYSTEMS - 1.0.0-4
- Wait for the existing DMS shell readiness check before mapping desktop icons.

* Tue Oct 13 2026 MANTIS SYSTEMS - 1.0.0-3
- Correct desktop startup ordering without changing the DMS or authentication services.

* Tue Oct 13 2026 MANTIS SYSTEMS - 1.0.0-2
- Restrict automatic desktop-icon startup to the GREYWARD Labwc session.

* Tue Oct 13 2026 MANTIS SYSTEMS - 1.0.0-1
- Package the verified upstream candidate with confined ordinary-user desktop integration.
