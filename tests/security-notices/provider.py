"""Private session bus only. Harmless fixture and actual file store."""
from test_notice_response import NoticeFixture
from greyward_security_context.notice_response import respond
import dbus, dbus.service, dbus.mainloop.glib, json, os
from gi.repository import GLib
from greyward_security_context.notification_router import NotificationRouter
from greyward_security_context.telemetry import TelemetryStore
if os.geteuid() == 0 or os.environ.get('GREYWARD_NOTICE_FIXTURE') != 'private-desktop':
    raise SystemExit('Use the isolated desktop gate')
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
api = "systems.mantis.greyward.SecurityContext1"
fixture = NoticeFixture(os.environ['HOME'])
router = NotificationRouter(bus,lambda *a:print("open",a,flush=True))
class Endpoint(dbus.service.Object):
 @dbus.service.method(api, out_signature="s")
 def GetShellPresentation(self):
    view = fixture.read()
    view['deliveries']=router.bindings(view["notification_items"])
    return json.dumps(view)
 @dbus.service.method(api, in_signature="s",out_signature="s")
 def RespondFileNotice(self,payload):
    result = respond(fixture,payload)
    print("REQUEST",json.loads(payload)["action"],result,flush=True)
    durable=TelemetryStore(fixture.store.path).get_file_detection(fixture.key)
    print("READBACK",durable["state"],bool(durable.get("allowed_until")),fixture.source.exists(),flush=True)
    GLib.idle_add(push)
    return json.dumps({"state":result})

def push():
    rows=fixture.read()["notification_items"]
    router.reconcile(rows)
    print("PENDING",[(r["kind"],[a['id'] for a in r.get("responses",[])]) for r in rows],flush=True)
    return False
endpoint=Endpoint(dbus.service.BusName(api,bus),"/systems/mantis/greyward/SecurityContext1")
push()
GLib.MainLoop().run()
