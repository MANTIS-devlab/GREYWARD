#!/bin/bash
# 0.6.5 provision.sh reinstalled an RPM file with the installation timestamp.
# Run once before migrating an existing installation. No content replacement.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
test "$(id -u)" = 0
f=/usr/share/greyward/dms/greyward-obsidian.json
test ! -L "$f"
test -f "$f"
test "$(realpath -e "$f")" = "$f"
test "$(stat -c '%u:%g:%a' "$f")" = 0:0:644
test "$(rpm -qf --qf '%{NAME}' "$f")" = greyward-session
if report=$(rpm -V --noscripts greyward-session);then
    test -z "$report"
    exit 0
fi
if [[ "$report" != ".......T.    $f" ]];then
    printf '%s\n' "$report" >&2
    exit 1
fi
test "$(stat -c %h "$f")" = 1
test "$(rpm -q greyward-session)" = greyward-session-0.1.0-55.2.fc45.noarch
sha=84855eec1cc66693bb86a81e25c1d3f85ad0a1d16e20ae6b0e02cef77c04e04a
test "$(rpm -q --dump greyward-session | awk -v file="$f" '$1==file{print $3,$4}')" = "1797811200 $sha"
printf '%s  %s\n' "$sha" "$f" | sha256sum --quiet -c -
touch --no-create --no-dereference --date=@1797811200 --time=mtime "$f"
rpm -V --noscripts greyward-session
