#!/usr/bin/env bash
# Explicit installed Fedora integration gate. Needs root and UID 1000 in wheel.
# Do not run during a seat migration. The workload is visible to logind.
set -euo pipefail
test "$EUID" -eq 0
here=$(cd "$(dirname "$0")" && pwd)
umask 022
bwrap --die-with-parent --unshare-net --unshare-pid --unshare-ipc --unshare-uts --ro-bind /usr /usr --ro-bind /etc /etc --dev /dev --perms 01777 --tmpfs /dev/shm --proc /proc --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin --symlink usr/sbin /sbin --perms 01777 --tmpfs /tmp --tmpfs /run --tmpfs /home --tmpfs /var --ro-bind "$here" /tests/security-notices --clearenv --setenv PATH /usr/bin:/bin --setenv HOME /tmp --setenv LANG C.UTF-8 --setenv PYTHONDONTWRITEBYTECODE 1 --chdir /tmp /usr/bin/bash -s <<'GATE'
set -euo pipefail
cat >/tmp/peerroot.py <<'PY'
import dbus, dbus.service, dbus.mainloop.glib, os, hashlib
from pathlib import Path
from gi.repository import GLib
from greyward_security_context import file_security,clamav_service
from greyward_security_context.telemetry import TelemetryStore
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus=dbus.SystemBus()
name=dbus.service.BusName('systems.mantis.greyward.ClamAvScan1',bus)
sample=Path('/home/fixture/invoice.pdf')
sample.write_bytes(b'harmless graphical authorization test')
sample.chmod(0o600)
os.chown(sample,1000,1000)
store=TelemetryStore('/var/lib/greyward/events.sqlite3')
store.create_file_scan({'operation_id':'fresh','owner_uid':1000,'mode':'FILE','scope':{'path':str(sample)},'state':'COMPLETED','started_at':'2026-12-15T12:00:00Z'})
store.upsert_file_detection(dict(detection_id='det-'+'a'*32,operation_id='fresh',file_size=sample.stat().st_size,
    original_path=str(sample),file_ref=file_security._file_ref(str(sample)),detection_name='Fixture.Test',file_hash=hashlib.sha256(sample.read_bytes()).hexdigest(),state='DETECTED'), owner_uid=1000)
provider=clamav_service.ClamAvScan(bus,'/systems/mantis/greyward/ClamAvScan1')
provider.manager=file_security.FileSecurityManager(store)
Path('/run/ready').touch()
GLib.MainLoop().run()

PY
cat >/tmp/provider.py <<'PY'
import dbus, dbus.service, dbus.mainloop.glib, json, os, datetime as dt
from gi.repository import GLib
from pathlib import Path
from types import SimpleNamespace
from greyward_security_context.user_bus import SecurityContext
from greyward_security_context.shell_experience import build_experience
from greyward_security_context.notification_router import NotificationRouter
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus=dbus.SessionBus()
api='systems.mantis.greyward.SecurityContext1'
class Facade:
    GetFileSecuritySummary=SecurityContext.GetFileSecuritySummary
    ReviewDetection=SecurityContext.ReviewDetection
    RestoreDetection=SecurityContext.RestoreDetection
    _create_restore_copy=SecurityContext._create_restore_copy
    _create_restore_temp=staticmethod(SecurityContext._create_restore_temp)
    _open_restore_parent=SecurityContext._open_restore_parent
    _user_home=SecurityContext._user_home
    QuarantineDetection=SecurityContext.QuarantineDetection
    _remove_quarantine_source=SecurityContext._remove_quarantine_source
    ListFileDetections=SecurityContext.ListFileDetections
    _merge_file_activity=SecurityContext._merge_file_activity
    arrival_scanner=SimpleNamespace(snapshot=lambda: {})
    def read(self):
        now=dt.datetime.now(dt.timezone.utc)
        data=json.loads(self.GetFileSecuritySummary())
        print('PROVIDER',data.get('state'),data.get('administrator'),flush=True)
        projection = build_experience({'fresh_until':(now+dt.timedelta(seconds=30)).isoformat()}, {},[],False,data,{},now_value=now)
        projection["notification_items"]=projection["items"]
        return projection
    def invalidate_files(self):
        GLib.idle_add(push)
fixture=Facade()
fixture.shell_runtime=fixture
router=NotificationRouter(bus,lambda *a:None)
class Endpoint(dbus.service.Object):
    @dbus.service.method(api,out_signature='s')
    def GetShellPresentation(self):
        view=fixture.read()
        view['deliveries']=router.bindings(view['notification_items'])
        return json.dumps(view)
    @dbus.service.method(api,in_signature='s',out_signature='s')
    def RespondFileNotice(self,payload):
        result=SecurityContext.RespondFileNotice(fixture,payload)
        print('REQUEST',json.loads(payload)['action'],result,flush=True)
        durable=json.loads(fixture.ListFileDetections('{}'))['detections'][0]
        print('READBACK',durable['state'],bool(durable.get('allowed_until')),Path('/home/fixture/invoice.pdf').exists(),flush=True)
        return result
def push():
    rows=fixture.read()['notification_items']
    router.reconcile(rows)
    print('PENDING',[(r['kind'],[a['id'] for a in r.get('responses',[])]) for r in rows],flush=True)
    return False
endpoint=Endpoint(dbus.service.BusName(api,bus),'/systems/mantis/greyward/SecurityContext1')
push()
GLib.MainLoop().run()

PY
set -euo pipefail
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/test-bus PYTHONPATH=/usr/lib/greyward-security-context
mkdir -p /var/lib/greyward /home/fixture
chown 1000:1000 /home/fixture
home=$(getent passwd 1000 | cut -d: -f6)
[[ $home == /home/* && $home != *..* ]]
install -d -m700 -o1000 -g1000 "$home"
cp /tests/security-notices/{FileResponse.qml,check.sh} /tmp
sed -i 's|unix:path=/nonexistent|unix:path=/run/test-bus|' /tmp/check.sh
cat >/tmp/config <<'EOF'
<busconfig><type>system</type><listen>unix:path=/run/test-bus</listen><auth>EXTERNAL</auth>
<policy context="default"><allow user="*"/><allow own="systems.mantis.greyward.ClamAvScan1"/>
<allow send_destination="*"/><allow receive_sender="*"/></policy></busconfig>
EOF
dbus-daemon --config-file=/tmp/config --fork
python3 /tmp/peerroot.py &
for i in {1..50};do test -e /run/ready && break; sleep .1;done
test -e /run/ready
setpriv --reuid=1000 --regid=1000 --init-groups --no-new-privs bash /tmp/check.sh
test ! -f /home/fixture/invoice.pdf
copy="$home/.local/share/greyward/restore-staging/invoice.pdf"
test "$(stat -c '%u:%a' "$copy")" = 1000:600
grep -Fqx 'harmless graphical authorization test' "$copy"
find /var/lib/greyward/quarantine/1000 -type f -exec grep -Flx 'harmless graphical authorization test' {} + |grep -q .

GATE
