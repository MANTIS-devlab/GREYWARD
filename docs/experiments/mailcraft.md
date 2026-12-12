# MailCraft in GREYWARD

MailCraft ships with the Fedora 45 GREYWARD installer. The Mail launcher, dark
defaults for new profiles, and factory desktop shortcut carry forward from 0.5.7
Sophon. MailCraft runs as the signed-in user and reads the usual user-owned
profile. The installer disables MailCraft's built-in updater and uses a signed
DNF repository.

## Prepare a signed repository

Use a dedicated GREYWARD MailCraft signing key in the build environment. The
publisher checks the upstream Ed25519 signature over the checksum manifest,
verifies the exact RPM bytes and package identity, signs the RPM, and signs the
generated DNF repository metadata. It builds each generation privately and
renames the complete directory into place. A failed build leaves published
generations available.

    python3 packaging/greyward-mailcraft/repository.py build \
      --version 0.16.0 --gnupg-home "$signing_directory" \
      --signer "$mailcraft_signing_fingerprint" "$new_repository"

Supply the signed directory to the ISO builder with `--mailcraft-repo`. Pass
the approved public key digest separately with `--mailcraft-key-sha256`. Keep
the private key in the build environment. The ISO contains the public key,
signed metadata and signed package. An offline install uses the signed
repository with both `gpgcheck=1` and `repo_gpgcheck=1`.

Build and verify subsequent generations with the same trusted key before
publishing them through the approved DNF channel. A local repository seed stays
on the version bundled in the ISO until an administrator points it at a newer
signed generation. Older installations may still have the historical refresh
timer and unsigned local DNF feed.

## Remove MailCraft

From the GREYWARD Administration console, disable the old refresh timer if it
exists. Remove the application and move its repository configuration out of the
DNF directory. This preserves the user's mail and preferences.

    systemctl disable --now greyward-mailcraft-refresh.timer
    dnf5 remove mailcraft
    install -d -m 0700 /root/greyward-disabled-repos
    mv -n /etc/yum.repos.d/greyward-mailcraft.repo /root/greyward-disabled-repos/

The GREYWARD Mail launcher hides itself when the MailCraft executable is absent.
