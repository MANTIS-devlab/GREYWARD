import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from greyward_security_context import intelligence, incident_response, intelligence_client
from greyward_security_context.network_rules import PolicyStore, PolicyError, matches
from greyward_security_context.network_rule_transactions import RuleManager


class Response(unittest.TestCase):
    def setUp(self):
        if Path('/usr/bin/bash').stat().st_uid != 0:
            self.skipTest('Host executable requires a real root ownership mapping')
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.sensor = intelligence.Intelligence(root/'events.db')
        self.addCleanup(self.sensor.db.close)
        self.sensor.set_health("ACTIVE")
        self.assertEqual(self.sensor.db.execute('PRAGMA temp_store').fetchone()[0],2)
        with patch.object(intelligence, 'instance_key', return_value='b'*40):
            self.event = self.sensor.ingest({'time': intelligence.stamp(), 'process_exec': {
                'process': {'pid': 321, 'binary': '/usr/bin/bash', 'uid': 1000, 'exec_id': 'shell'},
                'parent': {'binary': '/tmp/unknown'}}})
            self.event = self.sensor.ingest({'time': intelligence.stamp(), 'process_kprobe': {
                'process': {'pid': 321, 'binary': '/usr/bin/bash', 'uid': 1000, 'exec_id': 'shell'},
                'policy_name': 'greyward-outbound', 'args': [{'sockaddr_arg': {'addr':'9.9.9.9','port':443}}]}})
        self.assertIn('host_generation', self.event)
        path = root/'policy.json'
        path.write_text('{"rules":[]}')
        self.store = PolicyStore(path)
        self.manager = RuleManager(self.store)
        self.request = {'provider':'application', 'revision':0,
                        'commands':[{'operation':'contain', 'event_id':self.event['event_id']}]}
        def provider(query):
            return {'response_event':self.sensor.response_event(query['owner_uid'], query['response_event'])}
        stub = patch.object(intelligence_client, 'snapshot', side_effect=provider)
        self.client = stub.start()
        self.addCleanup(stub.stop)

    def test_public_evidence_discloses_only_current_review_eligibility(self):
        self.sensor.set_health("ACTIVE")
        snapshot = self.sensor.snapshot(1000)
        row = snapshot["events"][0]
        self.assertEqual(row["event_id"], self.event["event_id"])
        self.assertTrue(row["review_available"])
        self.assertFalse(snapshot["events"][1].get("review_available"))
        self.assertFalse({"observation_boot", "host_generation", "observed_uptime"} & row.keys())
        self.sensor.boot = "different"
        snapshot = self.sensor.snapshot(1000)
        self.assertFalse(snapshot["events"][0].get("review_available"))
        self.assertEqual(snapshot["incidents"][0]["state"], "QUIET")

    def test_shared_runtime_never_expands_a_missing_endpoint(self):
        for mutation in ({'destination':None}, {'destination':{'ip':'127.0.0.1','port':80}},
                         {'destination':{'ip':'9.9.9.9','port':False}}, {'review_version':None},
                         {'runtime_identity':{'kind':'SANDBOX_HINT','scope':'org.test.App'}}):
            self.client.side_effect = lambda q:{'response_event':dict(self.event, **mutation)}
            with self.assertRaises(PolicyError):
                self.manager.prepare(1000, self.request)
        self.assertEqual(self.store.read()['rules'], [])

    def test_incomplete_network_event_never_becomes_a_native_wildcard(self):
        for peer in (None, {'ip': '9.9.9.9', 'port': None}, {'ip': '127.0.0.1', 'port': 80}):
            event = dict(self.event, binary='/usr/bin/true', channel='NETWORK', destination=peer)
            self.assertIsNone(incident_response.target(event))
            self.assertFalse(incident_response.reviewable(event, 1000, self.sensor.boot))

    def test_lossy_identity_has_no_action(self):
        for field in ('binary','exec_id'):
            process = {'pid': 30, 'binary': '/usr/bin/bash', 'uid':1000, 'exec_id':'unique'}
            process[field] += '\n'
            row = self.sensor.ingest({'time':intelligence.stamp(), 'process_exec':{
                'process':process, 'parent':{'binary':'/tmp/unknown'}}})
            self.assertEqual(row['attribution'],'PARTIAL')
            self.assertNotIn('host_generation',row)

    def test_parent_file_review_scoped_and_current(self):
        def observe(binary, eid, parent=None):
            return self.sensor.ingest({'time':intelligence.stamp(), 'process_exec':{
                'process':{'pid':340, 'binary':binary, 'exec_id':eid, 'uid':1000, 'parent_exec_id':parent}}})
        with patch.object(intelligence,'instance_key',return_value='b'*40):
            observe('/home/alex/Downloads/tool','parent')
            event = observe('/usr/bin/bash','child','parent')
        query = {'file_event':event['event_id']}
        self.assertFalse(self.sensor.snapshot(1001, query)['events'])
        self.client.side_effect = lambda q:self.sensor.snapshot(1000,q)
        def get_record(path):
            self.assertEqual(path,'/home/alex/Downloads/tool')
            return json.dumps({'state':'CLEAN','validity':'CHANGED'})
        result = intelligence_client.review_file(query,get_record)
        self.assertEqual(result['events'][0]['file_link']['role'],'PARENT')
        self.assertEqual(result['file_review']['state'],'UNKNOWN')
        self.assertEqual(intelligence_client.review_file(query,lambda _: '{"state":"THREAT","validity":"VALID"}')['file_review']['state'],'THREAT')

    def test_island_offers_only_current_scoped_socket_reviews(self):
        from greyward_security_context.intelligence_notices import incident_notices
        snapshot = self.sensor.snapshot(1000, {'channel':'NETWORK','limit':16})
        event = snapshot['events'][0]
        self.assertTrue(event['review_available'])
        snapshot['incidents'] = [dict(id=event['incident_id'], state='ACTIVE', score=45, classification='SUSPICIOUS')]
        self.assertEqual(incident_notices(snapshot)[0]['network_event_ref'],event['event_id'])
        for changes in (dict(review_available=False), dict(destination=None), dict(incident_id="different")):
            snapshot['events'] = [{**event, **changes}]
            self.assertNotIn('network_event_ref', incident_notices(snapshot)[0])
        snapshot['events'] = [event]
        snapshot['sensor']['state'] = 'DEGRADED'
        self.assertNotIn('network_event_ref', incident_notices(snapshot)[0])

    def test_owner_enforcement_expiry_and_undo(self):
        with self.assertRaises(PolicyError):
            self.manager.prepare(1001, self.request)
        preview = self.manager.prepare(1000, self.request)
        self.assertFalse(self.store.read()['rules'])
        result = self.manager.apply(1000, preview['transaction'], lambda *_:None)
        rule, = PolicyStore(self.store.path).read()['rules']
        self.assertEqual(rule['action'], 'deny')
        conn = SimpleNamespace(process_path='/usr/bin/bash', user_id=1000, dst_ip='9.9.9.9', dst_port=80)
        self.assertFalse(matches(rule, conn))
        conn.dst_port=443
        conn.dst_ip='1.1.1.1'
        self.assertFalse(matches(rule, conn))
        conn.dst_ip='9.9.9.9'
        self.assertTrue(matches(rule, conn))
        self.assertFalse(matches(rule, conn, current_time=rule['expires_at']+1))
        conn.user_id = 1001
        self.assertFalse(matches(rule, conn))
        undo = self.manager.prepare(1000, dict(provider='application', revision=1, undo=result['undo']))
        self.manager.apply(1000, undo['transaction'], lambda *_:None)
        self.assertFalse(self.store.read()['rules'])

    def test_incident_action_expires_on_loss_or_contradiction_during_prompt(self):
        for loss in ("degraded", "stale", "conflict"):
            self.sensor.set_health("ACTIVE")
            review = self.manager.prepare(1000, self.request)
            def interrupt(*_):
                if loss == "degraded":
                    self.sensor.record_gap("offline")
                elif loss == "stale":
                    self.sensor.health_checked_at -= 90
                else:
                    self.sensor.ingest({"time":intelligence.stamp(), "process_exec":{
                        "process":{"pid":321, "binary":"/usr/bin/other", "uid":1000, "exec_id":"shell"}}})
            with self.assertRaises(PolicyError):
                self.manager.apply(1000, review["transaction"], interrupt)
            self.assertFalse(self.sensor.snapshot(1000)["events"][0].get("review_available"))
            self.assertEqual(self.store.read()["revision"], 0)

    def test_changed_during_prompt(self):
        for field, value in [('observation_boot','other'), ('observed_uptime',-999),
                             ('host_generation','changed'), ('euid',0), ('source','UI'), ('binary','/tmp/x')]:
            preview = self.manager.prepare(1000, self.request)
            with patch.object(intelligence_client, 'snapshot', return_value={'response_event':dict(self.event, **{field:value})}):
                with self.assertRaises(PolicyError):
                    self.manager.apply(1000, preview['transaction'], lambda *_:None)
        self.assertEqual(self.store.read()['revision'], 0)

    def test_offline_and_injected_scope(self):
        self.request['commands'][0]['path'] = '/usr/bin/other'
        with self.assertRaises(PolicyError):
            self.manager.prepare(1000, self.request)
        del self.request['commands'][0]['path']
        self.client.side_effect = lambda _: {}
        with self.assertRaises(PolicyError):
            self.manager.prepare(1000, self.request)
        self.assertFalse(self.store.read()['rules'])


def serve(directory):
    import dbus
    import dbus.mainloop.glib
    from gi.repository import GLib
    from greyward_security_context import intelligence_service as service

    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SystemBus()
    name = dbus.service.BusName(service.BUS, bus=bus)
    service.STATE = Path(directory)
    with patch.object(service.Provider, 'collect', lambda self: None):
        provider = service.Provider(bus)
    with patch.object(intelligence, 'instance_key', return_value='b'*40):
        provider.engine.set_health('ACTIVE')
        event = provider.engine.ingest({'time': intelligence.stamp(), 'process_exec': {
            'process': {'pid': 321, 'binary': '/usr/bin/bash', 'uid': 1000, 'exec_id': 'shell'},
            'parent': {'binary': '/tmp/unknown'}}})
        event = provider.engine.ingest({'time': intelligence.stamp(), 'process_kprobe': {
            'process': {'pid': 321, 'binary': '/usr/bin/bash', 'uid': 1000, 'exec_id': 'shell'},
            'policy_name': 'greyward-outbound', 'args': [{'sockaddr_arg': {'addr':'9.9.9.9','port':443}}]}})
    Path(directory, 'ready').write_text(event['event_id'])
    GLib.MainLoop().run()


import os
import sys
import subprocess
import json
import time


@unittest.skipUnless(os.getenv('GREYWARD_RESPONSE_BUS_TEST') == '1', 'isolated Fedora bus only')
class IncidentBus(unittest.TestCase):
    def test_bus_and_policy(self):
        # libdbus caches its first system address for the process. A prior
        # test can otherwise send this fixture to a different bus regardless
        # of DBUS_SYSTEM_BUS_ADDRESS. Give the fixture a fresh interpreter.
        subprocess.run([sys.executable, __file__, '--private-bus-case'],
                       check=True, timeout=30)

    def private_bus_case(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o755)
            conf = root/'bus.conf'
            conf.write_text(f"""<busconfig><type>system</type>
              <listen>unix:path={directory}/bus</listen><auth>EXTERNAL</auth>
              <policy context="default"><allow user="*"/><allow own="*"/>
              <allow send_destination="*"/><allow receive_sender="*"/></policy></busconfig>""")
            daemon = subprocess.Popen(['dbus-daemon','--nofork','--print-address','--config-file='+str(conf)],
                                      text=True, stdout=subprocess.PIPE)
            self.addCleanup(daemon.stdout.close)
            self.addCleanup(daemon.wait, 5)
            self.addCleanup(daemon.terminate)
            address = daemon.stdout.readline().strip()
            self.assertTrue(address.startswith('unix:path='+directory+'/'))
            with patch.dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS=address):
                process = subprocess.Popen([sys.executable, __file__, directory])
                self.addCleanup(process.wait, 5)
                self.addCleanup(process.terminate)
                for _ in range(100):
                    if (root/'ready').exists() or process.poll() is not None:
                        break
                    time.sleep(.05)
                identifier = (root/'ready').read_text()
                code = """from greyward_security_context.intelligence_client import snapshot
import sys
import os
data = snapshot()
assert bool(data['events']) == (os.getuid() == 1000)
assert all('host_generation' not in row for row in data['events'])
assert not snapshot({'response_event':sys.argv[1],'owner_uid':1000}).get('response_event')
"""
                for uid in ('1000','1001'):
                    subprocess.run(['setpriv','--reuid',uid,'--regid',uid,'--clear-groups',
                                    sys.executable,'-c',code,identifier], check=True, timeout=10)
                path = root/'policy.json'
                path.write_text('{"rules":[]}')
                manager = RuleManager(PolicyStore(path))
                request = dict(provider='application', revision=0, commands=[
                    dict(operation='contain',event_id=identifier)])
                token = manager.prepare(1000,request)['transaction']
                process.terminate()
                process.wait(5)
                with self.assertRaises(PolicyError):
                    manager.apply(1000,token,lambda *_:None)
                self.assertFalse(manager.store.read()['rules'])


if __name__ == '__main__':
    if sys.argv[1:] == ['--private-bus-case'] and os.getenv('GREYWARD_RESPONSE_BUS_TEST') == '1':
        unittest.main(argv=[sys.argv[0], 'IncidentBus.private_bus_case'])
    else:
        serve(sys.argv[1])
