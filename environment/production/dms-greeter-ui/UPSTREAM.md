# GREYWARD DMS Greeter UI

This directory is the external Quickshell UI selected by the production greetd
command. It is based on AvengeMedia `dank-greeter` tag `v1.6.2` at commit
`0175be5c2084e2c5027324403a329e04040cd0bc`. Its `DankCommon` directory is from
`dank-qml-common` commit `26396ce432d6c71c3f5367438f96f4a8d667e160`.

The upstream source tag identifies the QML tree. The runtime on the Fedora 45
reference is DMS Greeter 2.2.1 with Dux 0.4.88.

## GREYWARD login contract

- One surface per output. Each variant uses its own screen object to identify
  the primary. Only that surface handles greetd replies. The shared state owns
  the timeout and delayed launch so they outlive individual displays.
- A retry or account change clears the input on every surface. The reveal
  button is local to the display and resets on a remote edit or hidden button.
  A delayed password prompt waits for an explicit submission. A single user
  can return to editable username entry.
- Keep the explicit selection first, then the last session if enabled and
  still present. Without a selection, prefer the packaged GREYWARD Labwc
  entry regardless of directory enumeration order. If unavailable, request
  a selection instead of starting another desktop by accident.
- Session 56 sets QS_DISABLE_FILE_WATCHER only for the greeter. A running
  greeter reads the new QML on restart. Output changes and the normal desktop
  remain independent of this development watcher.
- Each avatar has one local image source. Both views use the same path
  encoding. Account paths are passed as process arguments. Theme discovery
  stays independent of home availability.
- Each seat reads the greetd auth entries and known direct includes once.
  A missing local stack falls back to the vendor file in /usr/lib/pam.d.
  Only a configured fingerprint module prompts a reader query. These are
  display hints. PAM and greetd determine the result. Failure messages
  do not infer a remaining attempt count from local interactions.

## Qualification and rollback

Run `python3 -IB tests/dms22/greeter.py` as root in a disposable Fedora 45
GREYWARD guest with the Dux greeter, Labwc and bubblewrap. The clients run
as nobody with private sockets and simulated responses. The fixture never
executes a requested desktop. Also run `tests/test_dms_greeter.py` with
`GREYWARD_SESSION_RPM` set to the candidate package.

The launcher belongs to greyward-session. The installer copies this QML tree
separately. Updating only that RPM cannot update the login interface on
existing installations. Qualify and restore both together. Verify file modes,
SELinux labels and package integrity, then test a real login and failed retry,
screen reattachment, key or fingerprint fallback where available and a return
to the prior pair. No PAM or policy change is required by these UI edits.

The upstream project and shared QML library are MIT licensed. Their license
texts are retained in `LICENSE-dank-greeter-MIT` and
`LICENSE-dank-qml-common-MIT`.
