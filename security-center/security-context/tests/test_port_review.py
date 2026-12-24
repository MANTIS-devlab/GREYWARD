import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from greyward_security_context import port_events as events, port_review as review
from greyward_security_context.network_rules import PolicyStore, PolicyError, policy_digest, matches
from greyward_security_context.network_rule_transactions import RuleManager


class PortCases(unittest.TestCase):
    def setUp(self):
        self.uid = 1000
        self.request = SimpleNamespace(process_path='/usr/bin/curl', user_id=self.uid,
                                       dst_ip='192.0.2.19', dst_port=5443, protocol='tcp')
        self.avc = {'_TRANSPORT':'audit','_AUDIT_TYPE':'1400','_AUDIT_ID':'23','_PID':'88',
                    '_BOOT_ID':'boot','_AUDIT_FIELD_TCLASS':'tcp_socket','_AUDIT_FIELD_SRC':'16266',
                    '_AUDIT_FIELD_PERMISSIVE':'0','MESSAGE':'AVC avc:  denied  { name_bind } for pid=88',
                    '__MONOTONIC_TIMESTAMP':SimpleNamespace(timestamp=SimpleNamespace(total_seconds=time.monotonic))}
        self.call = {**self.avc, '_AUDIT_TYPE':'1300','_AUDIT_FIELD_SUCCESS':'no','_AUDIT_FIELD_EXIT':'-13',
                     '_AUDIT_FIELD_SYSCALL':'49','_AUDIT_FIELD_ARCH':'c000003e','_UID':'1000',
                     '_AUDIT_LOGINUID':'1000','_EUID':'1000','_EXE':events.QBIT}
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.file = Path(directory.name)/'policy.json'
        self.file.write_text(json.dumps({'rules':[], 'default_action':'deny'}))
        self.store = PolicyStore(self.file)
        self.row = events.outbound_event(self.request, None, 'engine')
        self.project = {'opensnitch':{'state':'OPERATING'}, 'policy_digest':policy_digest(self.store.read()),
                        'port_requests':[self.row]}
        self.manager = RuleManager(self.store, resolve_executable=lambda p:p, port_snapshot=lambda:self.project)
        self.command = {'provider':'application','revision':self.store.read()['revision'],
                        'commands':[{'operation':'allow_port','ref':self.row['ref']}]}

    def test_audit_correlation_and_isolation(self):
        row = events.listening_event(self.avc,self.call)
        self.assertEqual(row['port'],16266)
        for key in ('_UID','_PID','_BOOT_ID','_AUDIT_ID','_AUDIT_FIELD_SYSCALL','_TRANSPORT'):
            self.assertIsNone(events.listening_event(self.avc,dict(self.call,**{key:'91'})))
        for key in ('_AUDIT_FIELD_PERMISSIVE','_AUDIT_FIELD_SRC','MESSAGE'):
            self.assertIsNone(events.listening_event(dict(self.avc,**{key:'0x'}), self.call))
        self.assertEqual(events.recent([row],1001),[])
        with patch.object(events.os,'getuid',return_value=self.uid):
            with patch.dict(os.environ, LANGUAGE="en"):
                items = events.notices([row]*8, self.project)
            with patch.dict(os.environ, LANGUAGE="fr_FR.UTF-8:en"):
                translated = events.notices([row]*8, self.project)
        self.assertEqual(translated[0]["title"], "Port d’écoute bloqué")
        self.assertIn("16266", translated[0]["detail"])
        self.assertEqual(translated[0]["review_ref"], items[0]["review_ref"])
        self.assertEqual([a["id"] for a in translated[0]["actions"]], ["open", "dismiss"])
        self.assertEqual(len(items),2)
        self.assertIn('16266',items[0]['detail'])
        self.assertEqual(items[0]['actions'][1]['label'],'Keep blocked')

    def test_only_authenticated_exact_future_connection(self):
        preview=self.manager.prepare(self.uid,self.command)
        self.assertEqual(self.store.read()['rules'],[])
        seen=[]
        self.manager.apply(self.uid,preview['transaction'],lambda token,tx:seen.append(token))
        self.assertEqual(seen,[preview['transaction']])
        rule=self.store.read()['rules'][0]
        self.assertEqual(rule['lifetime'],'15m')
        self.assertTrue(matches(rule,self.request))
        for field,bad in [('process_path','/usr/bin/bash'), ('user_id',1001), ('protocol','udp'),
                          ('dst_port',5444), ('dst_ip','192.0.2.20')]:
            self.assertFalse(matches(rule, SimpleNamespace(**{**vars(self.request),field:bad})))
        self.assertFalse(matches(rule,self.request,current_time=time.time()+901))

    def test_no_forged_cross_user_or_stale_allow(self):
        with self.assertRaises(PolicyError):
            self.manager.prepare(1001,self.command)
        with self.assertRaises(PolicyError):
            self.manager.prepare(self.uid,dict(self.command,commands=[dict(self.command['commands'][0],path='*')]))
        tx=self.manager.prepare(self.uid,self.command)
        with self.assertRaises(PolicyError):
            self.manager.apply(self.uid,tx['transaction'],lambda *_: self.row.update(stamp=-events.WINDOW))
        self.assertEqual(self.store.read()['rules'],[])

    def test_no_weakening_on_cancel_or_denied_authorization(self):
        tx=self.manager.prepare(self.uid,self.command)
        def deny(*args):
            raise PolicyError('Refused')
        with self.assertRaises(PolicyError):
            self.manager.apply(self.uid,tx['transaction'],deny)
        self.assertEqual(self.store.read()['rules'],[])

    def test_reserved_and_ambiguous_are_not_grants(self):
        self.assertIsNone(events.outbound_event(self.request,{'tier':'THREAT'},'boot'))
        for field,value in [('dst_port',53),('dst_port',853),('process_path','/app/bin/curl'),('process_path','/usr/bin/bash')]:
            event=events.outbound_event(SimpleNamespace(**{**vars(self.request),field:value}),None,'boot')
            self.assertFalse(event['generation'])
        self.assertFalse(events.outbound_event(self.request,{'action':'deny','uid':None},'boot')['generation'])

    def test_never_suggest_rejected_port(self):
        with patch.object(review.socket, "socket") as socket:
            probe = socket.return_value.__enter__.return_value
            probe.getsockname.side_effect = [("", 16266), ("", 21000)]
            self.assertEqual(review.available_port(exclude=16266), 21000)
            probe.getsockname.side_effect = None
            probe.getsockname.return_value = ("", 16266)
            with self.assertRaises(ValueError):
                review.available_port(exclude=16266)

    def test_change_only_matching_listening_port(self):
        data=b'[BitTorrent]\r\nSession\\Interface=proton0\r\nSession\\Port=16266\r\n[Network]\nPortForwardingEnabled=false\n'
        self.assertEqual(review.changed_profile(data,16266,54321),data.replace(b'16266',b'54321'))
        for bad in (data+data, data.replace(b'16266',b'12345')):
            with self.assertRaises(ValueError):
                review.changed_profile(bad,16266,54321)
        with tempfile.TemporaryDirectory() as folder:
            file=Path(folder)/'q.conf'
            file.write_bytes(data)
            row=events.listening_event(self.avc,self.call)
            row['uid']=os.getuid()
            with patch.object(review,'profile',return_value=file),patch.object(review.subprocess,'run') as command:
                command.return_value.stdout=review.APP_ID
                with self.assertRaises(ValueError):
                    review.switch_port(row,review.available_port())
                self.assertEqual(file.read_bytes(),data)
                command.return_value.stdout=''
                port=review.available_port()
                review.switch_port(row,port)
                self.assertEqual(file.read_bytes(),data.replace(b'16266',str(port).encode()))

    def test_review_dialog_transaction_roundtrip(self):
        def invoke(method, payload, *args):
            data = json.loads(payload)
            if method == 'GetRules':
                return self.manager.listing(self.uid, data)
            if method == 'Preview':
                return self.manager.prepare(self.uid, data)
            self.assertEqual(method, 'Apply')
            return self.manager.apply(self.uid, data['transaction'], lambda *_:None)

        with patch.object(review, 'current', return_value=self.row), \
             patch.object(review.os, 'getuid', return_value=self.uid), \
             patch('greyward_security_context.user_bus._network_rules_call', side_effect=invoke):
            self.assertIn('Temporary rule saved', review.allow(self.row))
        self.assertTrue(matches(self.store.read()['rules'][0], self.request))

    def test_summary_for_accounts_without_cache_access(self):
        from greyward_security_context import user_bus
        import runpy
        script = Path(events.__file__).with_name('network_policy_service.py')
        OpenSnitchPolicy = runpy.run_path(str(script))['OpenSnitchPolicy']
        from unittest.mock import Mock
        service = Mock()
        service.peer.return_value = self.uid
        service.manager.store = self.store
        service.engine_ready.return_value = dict(self.project, port_requests=[
            self.row, dict(self.row, uid=1001, ref='other-account')])
        response = OpenSnitchPolicy.GetPolicySummary(service, sender=':1.55')
        self.assertEqual(json.loads(response)['port_requests'], [self.row])
        with patch.object(user_bus.dbus, 'SystemBus') as bus, patch.object(os, 'getuid', return_value=self.uid):
            bus.return_value.call_blocking.return_value = response
            value = user_bus._with_policy_summary({})
            self.assertEqual(value['port_requests'], [self.row])
            self.assertNotIn('port_requests', value['policy'])
