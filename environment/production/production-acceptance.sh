#!/usr/bin/env bash
set -euo pipefail

# Runtime acceptance for an installed GREYWARD system. The retryable first-boot
# finalizer calls this with --pre-marker and creates the completion marker only
# after every check below passes. Normal invocations also require that marker.
# Only the packaged mirror DNS preflight may defer definition acquisition
# on an offline first boot. Never exempt the scanner or a failed daemon.
freshclam_dns_retry() {
  local snapshot attempt expected preflight refreshed=false
  preflight='^ExecStartPre=\{ path=/usr/bin/sh ; .*getent ahosts database[.]clamav[.]net .*FreshClam mirror DNS unavailable.* ; code='
  # Missing helpers would also make the shell exit with status 1.
  [[ -x /usr/bin/timeout && -x /usr/bin/getent ]] || return 1
  systemctl is-enabled --quiet clamav-freshclam.service || return 1
  for attempt in {1..8}; do
    snapshot=$(LC_ALL=C systemctl show clamav-freshclam.service \
      -p ActiveState -p SubState -p Result -p Restart -p RestartUSec -p ExecStartPre) || return 1
    if grep -Fxq 'SubState=running' <<<"$snapshot"; then
      systemctl is-active --quiet clamav-freshclam.service || return 1
      return 0
    fi
    if grep -Fxq 'SubState=start-pre' <<<"$snapshot"; then
      sleep 1
      continue
    fi
    for expected in ActiveState=activating SubState=auto-restart Result=exit-code Restart=on-failure RestartUSec=2min; do
      grep -Fxq "$expected" <<<"$snapshot" || return 1
    done
    if grep -Eq "$preflight"'exited ; status=1 \}$' <<<"$snapshot"; then
      printf '%s\n' 'GREYWARD: FreshClam is waiting for DNS. Definition updates will retry in two minutes.' >&2
      return 0
    fi
    # daemon-reload discards ExecStartPre's result. The shell can exit
    # before journald records its invocation ID. Re-run the actual unit
    # once if its preflight status was lost, then require fresh evidence.
    [[ "$refreshed" == false ]] || return 1
    grep -Eq "$preflight"'\(null\) ; status=0/0 \}$' <<<"$snapshot" || return 1
    refreshed=true
    timeout --foreground 10s systemctl start clamav-freshclam.service 2>/dev/null || [[ $? == 1 ]] || return 1
  done
  return 1
}

require_marker=true
case "${1:-}" in
  '') ;;
  --pre-marker) require_marker=false ;;
  --freshclam-dns-retry) freshclam_dns_retry; exit $? ;;
  *) printf 'usage: %s [--pre-marker]\n' "$0" >&2; exit 2 ;;
esac

current_check='startup'
checkpoint() {
  current_check="$1"
  printf 'GREYWARD acceptance: %s\n' "$current_check"
}
fail() {
  printf 'FAIL: %s (last check: %s)\n' "$1" "$current_check" >&2
  exit 1
}
is_enabled() { systemctl is-enabled --quiet "$1" 2>/dev/null; }

if "$require_marker"; then
  test -f /etc/greyward-production-complete || fail 'production completion marker is missing'
fi
checkpoint 'required production packages and login boundary'
for office_app in writer sheets pdf slides; do
  rpm -q "greyward-$office_app" >/dev/null || fail "Office application missing: $office_app"
  rpm -V "greyward-$office_app" >/dev/null || fail "Office package files changed: $office_app"
  test -x "/usr/bin/greyward-$office_app" || fail "Office launcher missing: $office_app"
done
if rpm -q papers >/dev/null 2>&1; then fail 'retired Papers package is installed'; fi
for software_input in greyward-software greyward-bazaar-start; do
  source="/usr/lib/greyward/installer/production/flatpak/$software_input"
  case "$software_input" in
    greyward-software) installed=/usr/local/libexec/greyward-software ;;
    greyward-bazaar-start) installed=/usr/share/greyward/bazaar/greyward-bazaar-start ;;
  esac
  cmp -s "$source" "$installed" || fail "Software startup input is absent or stale: $software_input"
done
rpm -q greyward-application-security-experimental greyward-application-enrollment >/dev/null || fail 'enrollment package closure is missing'
/usr/libexec/greyward-enrollment check || fail 'installer enrollment is not prepared'
if [[ "$require_marker" == false ]]; then
  if [[ "$(rpm --eval '%fedora')" == 45 ]]; then
    rpm -q mailcraft >/dev/null || fail 'MailCraft is missing'
    rpm -V mailcraft >/dev/null || fail 'MailCraft package files changed'
    test -x /usr/libexec/greyward-mailcraft-launch || fail 'GREYWARD Mail launcher is missing'
    mailcraft_conf=/etc/yum.repos.d/greyward-mailcraft.repo
    grep -Fxq 'gpgcheck=1' "$mailcraft_conf" || fail 'MailCraft package checking is disabled'
    grep -Fxq 'repo_gpgcheck=1' "$mailcraft_conf" || fail 'MailCraft metadata checking is disabled'
  fi
  test "$(systemctl get-default)" = multi-user.target || \
    fail 'first-boot default target must remain text-only until enrollment completes'
  for login_unit in greetd.service display-manager.service gdm.service sddm.service lightdm.service \
    initial-setup.service initial-setup-reconfiguration.service gnome-initial-setup.service \
    gnome-initial-setup-first-login.service gnome-initial-setup-copy-worker.service \
    user@.service; do
    gate="/etc/systemd/system/$login_unit.d/greyward-production-install-gate.conf"
    test -s "$gate" || fail "first-boot login gate is missing: $login_unit"
    grep -qx 'ConditionPathExists=/etc/greyward-production-complete' "$gate" || \
      fail "first-boot login gate is invalid: $login_unit"
  done
fi
rpm -q dms-greeter greyward-session greyward-security-center greyward-security-context audit audit-rules policycoreutils wlr-randr wlopm net-tools >/dev/null || fail 'required production package is missing'
# BEGIN native OAuth callback policy contract
python3 - <<'PY' || fail 'native OAuth callback policy is not loaded'
import setools
policy = setools.SELinuxPolicy('/sys/fs/selinux/policy')
assert any(str(row.protocol) == 'tcp' and row.ports.low == row.ports.high == 1455
           and str(row.context.type_) == 'greyward_oauth_callback_port_t'
           for row in policy.portcons())
PY
# END native OAuth callback policy contract
firmware_manifest=/usr/lib/greyward/installer/production/packages.txt
test -r "$firmware_manifest" || fail 'immutable production package manifest is missing'
while IFS= read -r firmware_package || [[ -n "$firmware_package" ]]; do
  firmware_package=${firmware_package%$'\r'}
  [[ -z "$firmware_package" || "$firmware_package" == \#* || "$firmware_package" != *-firmware ]] && continue
  rpm -q "$firmware_package" >/dev/null 2>&1 || fail "declared firmware package is missing: $firmware_package"
done < "$firmware_manifest"
test -x /usr/bin/dms-greeter || fail 'DMS Greeter is not installed'
test -x /usr/local/libexec/greyward-start-dms-greeter || fail 'GREYWARD greeter renderer launcher is missing'
grep -Fq 'export WLR_RENDERER=gles2' /usr/local/libexec/greyward-start-dms-greeter || fail 'GREYWARD physical greeter does not select the validated GLES2 renderer'
test -s /usr/share/greyward/dms-greeter-ui/shell.qml || fail 'GREYWARD multi-display greeter UI is missing'
test -s /usr/share/greyward/dms-greeter-ui/Modules/Greetd/GreeterSurface.qml || fail 'GREYWARD per-display greeter surface is missing'
grep -Fq -- '/usr/local/libexec/greyward-start-dms-greeter' /etc/greetd/config.toml || fail 'greetd bypasses the GREYWARD greeter renderer launcher'
grep -Fq -- '--shell-dir /usr/share/greyward/dms-greeter-ui' /etc/greetd/config.toml || fail 'greetd is not using the reviewed GREYWARD greeter UI'
/usr/bin/grep -Fq 'Change username' /usr/share/greyward/dms-greeter-ui/Modules/Greetd/GreeterContent.qml || fail 'greeter username recovery action is missing'
/usr/libexec/greyward-dms-verify >/dev/null || fail 'Selected DMS runtime or tested tuple is invalid'
if [[ "$(rpm -q --qf '%{RELEASE}' greyward-dms)" == *.fc45 ]]; then
  grep -Fxq 'ExecStartPre=/usr/local/libexec/greyward-desktop-defaults' \
    /usr/lib/systemd/user/greyward-desktop-icons.service.d/10-default-shortcuts.conf || fail 'Desktop shortcut initialization is missing'
  rpm -V --noscripts greyward-session || fail 'Session files differ from RPM metadata. Check the system theme before upgrading.'
  rpm -q greyward-dms-cards >/dev/null || fail 'Ordinary desktop package is missing'
  # The greeter can report its own version without loading its UI library.
  # Exercise the actual subcommand as the same unprivileged user, with no GUI.
  test /usr/lib/dms-greeter/libdux-qt-runtime.so.0 -ef /usr/lib/greyward/dms/v2.2.2-1/bin/libdux-qt-runtime.so.0 ||
    fail 'The login screen does not use the packaged desktop runtime'
  timeout 10 setpriv --reuid=greeter --regid=greeter --clear-groups --no-new-privs \
    env -i HOME=/var/lib/greeter PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/dms-greeter qs --version >/dev/null ||
    fail 'DMS Greeter could not load its Qt runtime'
  /usr/libexec/greyward-dms-cards-verify >/dev/null || fail 'Dux desktop verification failed'
  auth_source=$(/usr/libexec/greyward-dms-cards-verify --authentication) || fail 'Protected source verification failed'
  test "$auth_source" = "$(/usr/libexec/greyward-dms-verify)" || fail 'Mismatched authentication runtime'
  for unit in greyward-dms greyward-desktop-icons greyward-security-context-user; do
    template="/usr/share/greyward/dms-cards/$unit.conf"
    test -s "$template" && test "/etc/systemd/user/$unit.service.d/05-greyward-desktop.conf" -ef "$template" || fail "Inactive desktop selection for $unit"
  done
fi
test "$(rpm -qf --qf '%{NAME}' /usr/bin/dms)" = greyward-dms || fail 'DMS backend is not package-owned'
test -s /etc/greetd/config.toml || fail 'greetd configuration is missing'
test -s /etc/greyward/keyboard.json || fail 'Anaconda-selected GREYWARD keyboard settings are missing'
test -s /etc/greyward/keyboard.env || fail 'GREYWARD keyboard environment is missing'
/usr/bin/python3 -I /usr/share/greyward-application-security/desktop/keyboard_config.py \
  --verify-installed || fail 'GREYWARD greeter and desktop keyboard settings do not match Anaconda selection'
is_enabled greetd || fail 'greetd is not enabled'
is_enabled auditd || fail 'auditd is not enabled'
is_enabled audit-rules || fail 'audit-rules is not enabled'
if systemctl is-enabled --quiet clamav-freshclam-once.timer; then
  fail 'A second Freshclam updater is enabled alongside the continuous daemon'
fi
checkpoint 'security provider services'
for provider_service in opensnitch.service greyward-opensnitch-control-plane.service \
  greyward-opensnitch-policy.service greyward-clamav-scan.service \
  clamav-freshclam.service greyward-secure-dns.service usbguard.service \
  usbguard-dbus.service greyward-update-worker.socket; do
  if ! systemctl is-active --quiet "$provider_service"; then
    if ! $require_marker && [[ "$provider_service" == clamav-freshclam.service ]] && freshclam_dns_retry; then
      continue
    fi
    fail "Security provider service is not active: $provider_service"
  fi
done
test -s /usr/share/backgrounds/greyward/greyward-wallpaper-black-art-4k.jpg || fail 'GREYWARD login wallpaper is missing'
test -s /usr/share/backgrounds/greyward/greyward-wallpaper-2109-4k.jpg || fail 'GREYWARD desktop wallpaper is missing'
test -x /usr/local/libexec/greyward-sync-greeter-wallpaper || fail 'GREYWARD greeter wallpaper sync helper is missing'
test -s /var/cache/dms-greeter/greeter_wallpaper_override.jpg || fail 'GREYWARD greeter wallpaper override is missing'
cmp -s /usr/share/backgrounds/greyward/greyward-wallpaper-black-art-4k.jpg \
  /var/cache/dms-greeter/greeter_wallpaper_override.jpg || fail 'GREYWARD greeter wallpaper override does not match Black Art'
python3 - <<'PY' || fail 'GREYWARD greeter session does not select the canonical background'
import json
from pathlib import Path
state = json.loads(Path('/var/cache/dms-greeter/session.json').read_text())
assert state['wallpaperPath'] == '/var/cache/dms-greeter/greeter_wallpaper_override.jpg'
assert state.get('perMonitorWallpaper') is False
PY
test -s /etc/systemd/system/greetd.service.d/greyward-wallpaper.conf || fail 'GREYWARD greetd wallpaper drop-in is missing'
grep -qx 'ExecStartPre=/usr/local/libexec/greyward-sync-greeter-wallpaper' \
  /etc/systemd/system/greetd.service.d/greyward-wallpaper.conf || fail 'GREYWARD greetd wallpaper sync is not applied before startup'
test -x /usr/libexec/greyward-auto-update || fail 'automatic update helper is missing'
is_enabled greyward-auto-update.timer || fail 'automatic update timer is not enabled'
systemctl is-active --quiet greyward-auto-update.timer || fail 'automatic update timer is not active'
checkpoint 'audit and SELinux policy'
/usr/libexec/greyward-runtime-boundary-check || fail 'running AppSec or ClamAV boundary differs from the release policy'
test -s /etc/audit/rules.d/40-greyward.rules || fail 'GREYWARD audit policy is missing'
grep -q -- '-w /etc/passwd.*-k identity' /etc/audit/audit.rules || fail 'GREYWARD identity audit rule is not loaded'
grep -q -- '-a always,exit.*key=module-load' /etc/audit/audit.rules || fail 'GREYWARD module audit rule is not loaded'
semodule -l | grep -qx greyward-dms-greeter || fail 'GREYWARD greeter SELinux policy is not loaded'
if [[ $(rpm -E '%fedora') == 45 ]]; then
  portal=/etc/xdg-desktop-portal/greyward/labwc-portals.conf
  test -e /etc/xdg-desktop-portal/greyward/gtk.portal || fail 'GTK file portal is missing'
  for interface in Screenshot ScreenCast; do
    grep -Fxq "org.freedesktop.impl.portal.$interface=none" "$portal" || fail "Protected Labwc portal mismatch ($interface)"
  done
  cmp -s "$portal" /etc/xdg-desktop-portal/labwc-portals.conf || fail 'Labwc portal configurations disagree'
fi
test "$(rpm -qf --qf '%{NAME}' /usr/local/libexec/greyward-start-labwc)" = greyward-session || fail 'UWSM Labwc launcher is not package-owned'
if is_enabled gdm; then fail 'temporary GDM setup path is still enabled'; fi
checkpoint 'Anaconda account and Initial Setup removal'
mapfile -t human_users < <(awk -F: '$3 >= 1000 && $6 ~ /^\/home\// { print $1 }' /etc/passwd)
(( ${#human_users[@]} >= 1 )) || fail 'Anaconda did not create a usable human account'
for forbidden_package in gdm gnome-initial-setup gnome-session-wayland-session; do
  if rpm -q "$forbidden_package" >/dev/null 2>&1; then
    fail "live-only GNOME package is still installed: $forbidden_package"
  fi
done
test ! -e /etc/systemd/system/getty@tty1.service.d/autologin.conf || fail 'tty autologin is still configured'
if "$require_marker"; then
  test ! -e /var/lib/greyward/installer/account-contract.env || fail 'obsolete account hand-off contract is present'
  test ! -e /var/lib/greyward/installer/account-complete || fail 'obsolete account hand-off record is present'
fi
test -L /etc/systemd/system/initial-setup.service || fail 'GNOME Initial Setup service is not masked'
test "$(readlink /etc/systemd/system/initial-setup.service)" = /dev/null || fail 'GNOME Initial Setup service is not masked'
test -e /var/lib/greyward/installer/production-ready || fail 'production finalization is not complete'
checkpoint 'branding assets'

/usr/libexec/greyward/verify-boot-theme || fail 'native Plymouth theme validation failed'
test -x /usr/lib/dracut/modules.d/46greyward-plymouth/module-setup.sh || fail 'Plymouth initramfs validation hook is missing'
test -s /usr/share/greyward/security-center-contract.tsv || fail 'Security Center package contract is missing'
for branding_path in \
  /usr/share/anaconda/pixmaps/greyward-anaconda-logo.png \
  /usr/share/anaconda/pixmaps/greyward-anaconda.css \
  /etc/anaconda/profile.d/greyward.conf \
  /etc/cockpit/branding/branding.css \
  /etc/cockpit/branding/greyward-symbol.svg; do
  test -s "$branding_path" || fail "Anaconda branding asset is missing: $branding_path"
  test "$(rpm -qf --qf '%{NAME}' "$branding_path" 2>/dev/null)" = greyward-branding || fail "Anaconda branding asset ownership is invalid: $branding_path"
done
grep -q '^profile_id = greyward$' /etc/anaconda/profile.d/greyward.conf || fail 'Anaconda GREYWARD profile is invalid'
grep -q '^base_profile = fedora$' /etc/anaconda/profile.d/greyward.conf || fail 'Anaconda GREYWARD profile must preserve Fedora as its base'
grep -q '^custom_stylesheet = /usr/share/anaconda/pixmaps/greyward-anaconda.css$' /etc/anaconda/profile.d/greyward.conf || fail 'Anaconda GREYWARD stylesheet hook is invalid'
grep -q '^\.product-logo' /usr/share/anaconda/pixmaps/greyward-anaconda.css || fail 'Anaconda GREYWARD product logo styling is missing'
grep -q 'greyward-symbol\.svg' /etc/cockpit/branding/branding.css || fail 'Cockpit GREYWARD logo styling is missing'
grep -q 'color-scheme: dark' /etc/cockpit/branding/branding.css || fail 'Cockpit GREYWARD dark theme styling is missing'
test -s /etc/cockpit/branding/greyward-symbol.svg || fail 'Cockpit GREYWARD SVG logo is missing'

checkpoint 'production security boundary'
test ! -e /etc/sudoers.d/90-greyward-dev || fail 'developer passwordless sudo policy is present'
# A production user may legitimately choose the same login name as the
# disposable factory bootstrap account. The username alone is not evidence of
# development contamination; the actual developer-only markers above are what
# the acceptance contract rejects.
if is_enabled sshd; then fail 'SSH is enabled in the production image'; fi
if is_enabled hypervkvpd; then fail 'Hyper-V guest services are enabled in the production image'; fi

checkpoint 'desktop shell and session'
test -s /usr/share/greyward/dms/greyward-obsidian.json || fail 'system DMS theme is missing'
test -s /usr/share/greyward/dms/greyward-symbol.svg || fail 'system DMS launcher logo is missing'
grep -q '/usr/share/greyward/dms/greyward-obsidian.json' /etc/skel/.config/DankMaterialShell/settings.json || fail 'DMS theme path is not production-safe'
grep -q '/usr/share/greyward/dms/greyward-symbol.svg' /etc/skel/.config/DankMaterialShell/settings.json || fail 'DMS logo path is not production-safe'
rpm -q cascadia-mono-nf-fonts git zsh blackbox-terminal >/dev/null || fail 'interactive shell/terminal prerequisites are missing'
test -x /usr/sbin/ifconfig || fail 'ifconfig is missing; net-tools was not installed'
test -s /usr/local/share/applications/com.raggesilver.BlackBox.desktop || fail 'GREYWARD Terminal desktop entry is missing'
grep -q '^Exec=/usr/bin/env GREYWARD_TERMINAL_BRIEF=1 SHELL=/usr/bin/zsh blackbox-terminal$' /usr/local/share/applications/com.raggesilver.BlackBox.desktop || fail 'Black Box must launch the production zsh shell'
test -s /usr/share/blackbox/schemes/greyward-obsidian.json || fail 'GREYWARD Black Box color scheme is missing'
test -s /usr/share/blackbox/schemes/greyward-graphite.json || fail 'GREYWARD Graphite color scheme is missing'
test -s /usr/share/blackbox/schemes/dark-pastel.json || fail 'Dark Pastel Black Box color scheme is missing'
test -s /usr/share/blackbox/schemes/paraiso-dark.json || fail 'Paraiso Dark Black Box color scheme is missing'
test -s /usr/share/blackbox/schemes/seti.json || fail 'Seti Black Box color scheme is missing'
test -s /usr/share/blackbox/schemes/vibrant-ink.json || fail 'Vibrant Ink Black Box color scheme is missing'
test -s /etc/dconf/db/local.d/50-greyward-blackbox || fail 'GREYWARD Black Box defaults are missing'
test -s /usr/share/icons/hicolor/scalable/apps/greyward-terminal.svg || fail 'GREYWARD Terminal icon is missing'
test -x /usr/local/libexec/greyward-configure-zsh || fail 'GREYWARD zsh configurator is missing'
test -s /usr/share/greyward/zsh/sources.env || fail 'Oh My Zsh source pins are missing'
grep -q '^ZSH_THEME="powerlevel10k/powerlevel10k"$' /etc/skel/.zshrc || fail 'Powerlevel10k is not the default zsh theme'
grep -q '^  typeset -g POWERLEVEL9K_MODE=nerdfont-complete$' /etc/skel/.p10k.zsh || fail 'Powerlevel10k Nerd Font configuration is missing'
for human_user in "${human_users[@]}"; do
  test "$(getent passwd "$human_user" | awk -F: '{ print $7 }')" = /usr/bin/zsh || fail "user shell is not zsh: $human_user"
  user_home=$(getent passwd "$human_user" | awk -F: '{ print $6 }')
  test -s "$user_home/.oh-my-zsh/oh-my-zsh.sh" || fail "Oh My Zsh runtime is missing for: $human_user"
  test -d "$user_home/.oh-my-zsh/custom/themes/powerlevel10k" || fail "Powerlevel10k is not installed for: $human_user"
  test -s "$user_home/.zshrc" || fail "zsh configuration is missing for: $human_user"
  grep -q '^ZSH_THEME="powerlevel10k/powerlevel10k"$' "$user_home/.zshrc" || fail "GREYWARD zsh theme is not configured for: $human_user"
  grep -q 'source "\$ZSH/oh-my-zsh.sh"' "$user_home/.zshrc" || fail "Oh My Zsh is not sourced for: $human_user"
done
test -s /usr/share/wayland-sessions/greyward-labwc.desktop || fail 'GREYWARD Labwc session entry is missing'
test -x /usr/local/bin/greyward-session-lock || fail 'GREYWARD session locker entrypoint is missing'
test -x /usr/local/bin/greyward-display-power || fail 'GREYWARD display power entrypoint is missing'
rpm -qf /etc/pam.d/greyward-dms-lock >/dev/null || fail 'native DMS PAM policy is not package-owned'
test -s /usr/lib/systemd/user/greyward-dms.service || fail 'GREYWARD DMS service is missing'
for forbidden_session in \
  /usr/local/share/wayland-sessions/gnome.desktop \
  /usr/share/wayland-sessions/gnome.desktop \
  /usr/share/gdm/greeter/wayland-sessions/gnome-initial-setup.desktop; do
  test ! -e "$forbidden_session" || fail "GNOME session entry is still exposed: $forbidden_session"
done

checkpoint 'installed trace artifacts'
artifact_dir=/var/lib/greyward/build-artifacts
for artifact in package-inventory.txt package-sources.tsv license-inventory.tsv \
  copr-build-record.txt flatpak-refs.tsv license-sbom.json enabled-repositories.txt \
  security-center-build-manifest.tsv; do
  test -s "$artifact_dir/$artifact" || fail "installed-image trace artifact is missing: $artifact"
done

checkpoint 'Security Center package contract'
security_manifest_value() {
  awk -F= -v key="$1" '$1 == key { print substr($0, index($0, "=") + 1); exit }' \
    "$artifact_dir/security-center-build-manifest.tsv"
}
security_manifest_schema=$(security_manifest_value schema)
case "$security_manifest_schema" in
  greyward.security-center-build/v1)
    ;;
  greyward.security-center-composed-test/v1)
    for source_digest in center_source_tree_sha256 context_source_archive_sha256; do
      [[ "$(security_manifest_value "$source_digest")" =~ ^[[:xdigit:]]{64}$ ]] || \
        fail "Security Center composed artifact is missing $source_digest"
    done
    for package_label in center context; do
      package_name="greyward-security-$package_label"
      expected_header=$(security_manifest_value "${package_label}_header_sha1")
      actual_header=$(rpm -q --qf '%{SHA1HEADER}' "$package_name" | tr 'A-F' 'a-f')
      [[ "$expected_header" =~ ^[0-9a-f]{40}$ && "$actual_header" == "$expected_header" ]] || \
        fail "installed $package_name RPM header differs from the composed artifact"
    done
    ;;
  greyward.security-center-installed-import/v1)
    for package_label in center context dms appsec enrollment; do
      case "$package_label" in
        center) package_name=greyward-security-center ;;
        context) package_name=greyward-security-context ;;
        dms) package_name=greyward-dms ;;
        appsec) package_name=greyward-application-security-experimental ;;
        enrollment) package_name=greyward-application-enrollment ;;
      esac
      expected_header=$(security_manifest_value "${package_label}_header_sha1")
      actual_header=$(rpm -q --qf '%{SHA1HEADER}' "$package_name" | tr 'A-F' 'a-f')
      test -n "$expected_header" && test "$actual_header" = "$expected_header" || \
        fail "installed $package_name RPM header differs from the captured reference artifact"
    done
    ;;
  *)
    fail 'Security Center artifact manifest schema is invalid'
    ;;
esac
test "$(rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' greyward-security-center)" = "$(security_manifest_value center_nevra)" || fail 'installed Security Center package differs from its artifact manifest'
test "$(rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' greyward-security-context)" = "$(security_manifest_value context_nevra)" || fail 'installed Security Context package differs from its artifact manifest'
while IFS='|' read -r package path; do
  [[ -z "$package" || "$package" == \#* ]] && continue
  test "$(rpm -qf --qf '%{NAME}' "$path" 2>/dev/null)" = "$package" || fail "Security Center contract ownership is invalid: $path"
done < /usr/share/greyward/security-center-contract.tsv

checkpoint 'encrypted Btrfs root'
findmnt -no FSTYPE / | grep -qx btrfs || fail 'root filesystem is not Btrfs'
lsblk -nrpo NAME,FSTYPE | awk '$2 == "crypto_LUKS" { found = 1 } END { exit found ? 0 : 1 }' || fail 'no encrypted root backing device was detected'

printf 'RESULT: PRODUCTION CONTRACT HEALTHY\n'
