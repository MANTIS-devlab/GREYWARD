"""Cross-provider integrity, timing and recovery regressions."""
import datetime as dt
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from greyward_security_context import network_intelligence as network, recovery
from greyward_security_context.history_evidence import normalize_record


class LaunchEvidence(unittest.TestCase):
    def test_later_path_cannot_replace_launch(self):
        from greyward_security_context import process_identity as identity
        from greyward_security_context.incident_response import capture
        when = dt.datetime.now(dt.timezone.utc).isoformat()
        node = {'actual_uid': 1000}
        binary = '/usr/bin/bash'
        identity.observe_execution(binary, node, {}, '2001-01-01T00:00:00+00:00')
        self.assertNotIn('launch_generation', node)
        identity.observe_execution(binary, node, {'binary_properties': {'file': {'inode': {}}}}, when)
        self.assertNotIn('launch_generation', node)
        identity.observe_execution(binary, node, {}, when)
        self.assertEqual(node['launch_generation'], identity.generation(binary))
        with patch('greyward_security_context.incident_response.eligible', return_value=True), \
                patch('greyward_security_context.incident_response.target', return_value='replacement'):
            event = {'uid': 1000}
            capture(event, 'boot', node['launch_generation'])
            self.assertNotIn('host_generation', event)
        self.assertEqual(identity.observed_runtime('/app/bin/browser', {})['kind'], 'SANDBOX_HINT')
        self.assertIsNone(identity.observed_runtime('/usr/bin/system-script', {}))


class EvidenceTests(unittest.TestCase):
    def test_only_preceding_same_process_can_explain_a_connection(self):
        at = dt.datetime.now(dt.timezone.utc)
        flow = dict(occurred_at=at.isoformat(), process_key="b"*40, actor_uid=1000)
        def row(delta, **changes):
            return dict(dict(source="TETRAGON_KERNEL", attribution="EXACT_EXEC_ID",
                             occurred_at=(at+dt.timedelta(seconds=delta)).isoformat(),
                             process_key=flow["process_key"], uid=1000, score=90), **changes)
        rejected = [row(1), row(-network.WINDOW-1), row(-1, uid=1001), row(-1, process_key="a"*40),
                    row(-1, source="local"), row(-1, attribution="GUESS"), {}, None]
        self.assertIsNone(network.evidence_at(flow, rejected))
        tied = [row(-2, binary="/usr/bin/a"), row(-2, binary="/usr/bin/b")]
        for pair in (tied, tied[::-1]):
            self.assertIsNone(network.evidence_at(flow, pair))
        recent = row(-2, score=0)
        self.assertIs(network.evidence_at(flow, [row(-10), recent, *rejected]), recent)

    def test_journal_requires_real_service_owner_and_category(self):
        record = {"_UID":"0","_SYSTEMD_UNIT":"greyward-clamav-scan.service",
                  "_BOOT_ID":"b"*32, "__REALTIME_TIMESTAMP":dt.datetime.now(dt.timezone.utc),
                  "GREYWARD_OWNER_UID":"1000","GREYWARD_EVIDENCE":"1","GREYWARD_EVIDENCE_ID":"case"}
        for action in ("REVIEW_ALLOWED","REVIEW_REVOKED","QUARANTINED","RESTORED","DELETED"):
            record["GREYWARD_EVIDENCE_TYPE"]="FILE_"+action
            self.assertEqual(normalize_record(record,1000)["outcome"],"SUCCESS")
            self.assertIsNone(normalize_record(record,1001))
            self.assertIsNone(normalize_record(dict(record,_UID="1000"),1000))

    @unittest.skipUnless(getattr(os, "getuid", lambda: -1)()==0, "root-owned continuity inputs")
    def test_replayed_live_and_retained_network_rules_agree_but_checkpoint_vetoes(self):
        from greyward_security_context import network_rules as rules
        with tempfile.TemporaryDirectory(dir="/root") as tmp:
            root = Path(tmp)
            path = root / recovery.CONTINUITY_INPUTS["network_rules"]
            path.parent.mkdir(parents=True)
            path.write_text('{"rules":[]}')
            anchor = root / "witness"
            with patch.object(rules, "NETWORK_CHECKPOINT", anchor), patch.object(
                    recovery, "_checkpoint_volume", return_value=True) as storage:
                writer = rules.PolicyStore(path, anchor=anchor)
                self.assertTrue(writer.seed_recovery())
                receipt = recovery._fingerprints(root)
                self.assertEqual(recovery._network_checkpoint(root, receipt), "MATCH")
                old = path.read_bytes()
                writer.write(dict(writer.read(), default_action="deny"),0)
                path.write_bytes(old)
                self.assertEqual(recovery._fingerprints(root), receipt)
                self.assertEqual(recovery._network_checkpoint(root, receipt), "CONFLICT")
                storage.return_value = False
                self.assertEqual(recovery._network_checkpoint(root, receipt), "UNKNOWN")
                storage.return_value = True
                path.unlink()
                path.symlink_to(anchor)
                self.assertEqual(recovery._network_checkpoint(root, receipt), "UNKNOWN")

    def test_no_automatic_restore_even_with_matching_policy(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(
                recovery.CONTINUITY_INPUTS, {"app":"policy.sqlite3"}, clear=True):
            retained, live = Path(tmp)/"point", Path(tmp)/"live"
            for root in (retained,live):
                root.mkdir()
                (root/"policy.sqlite3").write_bytes(b"grant")
            def review():
                result = recovery.compare_continuity(retained,live)
                self.assertFalse(result["automatic_restore"])
                self.assertTrue(result["requires_reconciliation"])
                return result["checks"]["app"]
            if os.getuid()==0:
                self.assertEqual(review(),"MATCH")
                (live/"policy.sqlite3").write_bytes(b"revoked")
                self.assertEqual(review(),"CHANGED")
                (live/"policy.sqlite3-wal").write_bytes(b"pending")
                self.assertEqual(review(),"UNKNOWN")
            else:
                self.assertEqual(review(),"UNKNOWN")
            (retained/"policy.sqlite3").unlink()
            (retained/"policy.sqlite3").symlink_to(live/"policy.sqlite3")
            self.assertEqual(review(),"UNKNOWN")

    @unittest.skipUnless(getattr(os, "geteuid", lambda: -1)() == 0, "root receipt ownership")
    def test_receipt_is_bound_to_retained_content_and_volume(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(
                recovery.CONTINUITY_INPUTS, {"app": "policy"}, clear=True):
            base = Path(tmp)
            point = {"id": "point", "boot_archive": {"sha256": "a"*64}}
            root = base/"point"/"root"
            root.mkdir(parents=True)
            (root/"policy").write_text("grant")
            with patch.object(recovery, "point_dir", return_value=base), patch.object(
                    recovery, "_vault", return_value=(base,"A")) as vault:
                self.assertEqual(recovery.record_continuity(point), "RECORDED")
                self.assertEqual(recovery.record_continuity(point), "UNAVAILABLE")
                self.assertNotIn("grant", (base/"point.json").read_text())
                def witness():
                    return recovery.compare_continuity(root,root,point=point)["encrypted_receipt"]
                self.assertEqual(witness(), "VERIFIED")
                vault.return_value = (base,"B")
                self.assertEqual(witness(), "MISMATCH")
                vault.return_value = (base,"A")
                (root/"policy").write_text("revoked")
                self.assertEqual(witness(), "MISMATCH")
                (base/"point.json").chmod(0o644)
                self.assertEqual(witness(), "UNAVAILABLE")


class Convergence(unittest.TestCase):
    def test_same_process_different_socket_has_no_review_handle(self):
        at = dt.datetime.now(dt.timezone.utc).isoformat()
        flow = dict(event_id="net", actor_uid=1000, occurred_at=at, executable="/usr/bin/bash",
                    source="opensnitch-statistics", decision="ALLOWED", protocol="tcp",
                    process_key="a"*40, destination={"ip":"9.9.9.9","port":443})
        process = dict(uid=1000, process_key=flow["process_key"], score=0, occurred_at=at,
                       binary=flow["executable"], source="TETRAGON_KERNEL", attribution="EXACT_EXEC_ID",
                       event_id="behavior-"+"a"*32, review_available=True,
                       destination={"ip":"1.1.1.1","port":443})
        value = {"sensor":{"state":"ACTIVE"},"process_assessments":{flow["process_key"]:[process]}}
        with patch.object(network, "_cache", {}), patch.object(network.intelligence_client, "snapshot",
                return_value=value), patch.object(network.feodo, "load_snapshot",return_value={}):
            self.assertNotIn("response", network.decorate([flow])[0]["behavioral"])
            process["destination"] = flow["destination"]
            self.assertIn("response", network.decorate([flow])[0]["behavioral"])

    def test_feed_badge_and_risk_share_a_single_page_snapshot(self):
        flow = dict(event_id="net", occurred_at=dt.datetime.now(dt.timezone.utc).isoformat(),
                    executable="/usr/bin/test", actor_uid=1000, source="opensnitch-statistics",
                    decision="ALLOWED", protocol="tcp", destination={"ip":"9.9.9.9","port":443})
        feed = {"state":"READY","last_successful_update":flow["occurred_at"],
                "indicators":[flow["destination"]]}
        with patch.object(network, "_cache", {}), patch.object(network.intelligence_client, "snapshot",
                return_value={}), patch.object(network.feodo, "load_snapshot",return_value=feed), patch.object(
                    network.feodo,"matching_indicator",side_effect=AssertionError("linear feed scan")):
            item = network.decorate([flow])[0]
            self.assertTrue(item["behavioral"]["indicator_match"])
            self.assertEqual(item["threat"]["ip"], "9.9.9.9")
            feed["state"] = "ERROR"
            stale = network.decorate([item])[0]
            self.assertNotIn("threat", stale)
            self.assertFalse(stale["behavioral"]["indicator_match"])

    def test_scopes_are_owner_bound_display_hints(self):
        from greyward_security_context.process_identity import flatpak_scope, runtime_identity, shared_runtime
        raw = rb'0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.test.My\x2dApp-253.scope' + b'\n'
        scope = flatpak_scope(raw, 1000)
        self.assertEqual(scope, 'org.test.My-App')
        for wrong in [raw*2, raw.replace(b'org.', b'../'), raw.replace(b'1000', b'1001'), raw[:-1], raw+b'\0']:
            self.assertIsNone(flatpak_scope(wrong, 1000))
        self.assertIsNone(flatpak_scope(raw, 1001))
        self.assertEqual(runtime_identity('/usr/bin/bash', {'flatpak_scope': scope}),
                         {'kind':'SANDBOX_HINT', 'scope':scope, 'shared':True})
        for name in ('python3.14t', 'node22', 'pwsh', 'mawk', 'wine64-preloader', 'jruby', 'java', 'ld-linux-x86-64.so.2'):
            self.assertTrue(shared_runtime('/usr/bin/'+name),name)
        self.assertFalse(shared_runtime('/usr/bin/node-exporter'))

    @unittest.skipUnless(getattr(os, 'geteuid', lambda: -1)()==0, 'root-owned fixtures')
    def test_missing_receipt_cannot_hide_a_live_database_gap(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(recovery, "point_dir", return_value=Path(tmp)), \
                patch.object(recovery, "_vault", return_value=(Path(tmp), "A")):
            good = {"id": "good", "boot_archive": {"sha256": "a" * 64}}
            missing = {**good, "id": "missing"}
            root = Path(tmp) / "good/root"
            database = root / recovery.CONTINUITY_INPUTS["application_access"]
            database.parent.mkdir(parents=True)
            database.write_bytes(b"unchanged")
            self.assertEqual(recovery.record_continuity(good), "PARTIAL")

            def state():
                return recovery.compare_continuity(root, root, point=good)["checks"]["application_access"]

            self.assertEqual(state(), "MATCH")
            wal = database.with_name(database.name + "-wal")
            wal.write_bytes(b"pending")
            other = recovery.compare_continuity(Path(tmp) / "missing/root", root, point=missing)
            self.assertEqual(other["encrypted_receipt"], "UNAVAILABLE")
            wal.unlink()
            self.assertEqual(state(), "SUPERSEDED")

    @unittest.skipUnless(getattr(os, 'geteuid', lambda: -1)()==0, 'root-owned fixtures')
    def test_tree_rotation_and_legacy_receipts(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base/'point'/'root'
            live = base/'live'
            for parent in (root,live):
                for key, path in recovery.CONTINUITY_INPUTS.items():
                    target = parent/path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if path.endswith('/'):
                        target.mkdir(exist_ok=True)
                    elif key != 'usb':
                        target.write_bytes(b'v1')
                (parent/'etc/usbguard/rules.conf').write_bytes(b'v1')
                (parent/'etc/firewalld/firewalld-standard.conf').write_bytes(b'v1')
                (parent/'etc/firewalld/firewalld.conf').symlink_to('firewalld-standard.conf')
            point = {'id':'point','boot_archive':{'sha256':'a'*64}}
            with patch.object(recovery,'point_dir',return_value=base), patch.object(
                    recovery,'_vault',return_value=(base,'A')):
                self.assertEqual(recovery.record_continuity(point),'RECORDED')
                def review():
                    return recovery.compare_continuity(root,live,point=point)
                def same():
                    return recovery.compare_continuity(root,root,point=point)
                self.assertEqual(set(same()['checks'].values()),{'MATCH'})
                # No review between a write and restoration of identical bytes.
                replacement = root/"replacement"
                replacement.write_bytes(b'v1')
                replacement.replace(root/'etc/usbguard/rules.conf')
                lost = same()['checks']
                self.assertEqual({key for key, state in lost.items() if state != "MATCH"},
                                 {"usb", "usb_policy"})
                self.assertEqual(lost["usb"], "SUPERSEDED")
                # An independent copy lacks snapshot inode continuity.
                self.assertEqual(set(review()['checks'].values()),{'SUPERSEDED'})
                receipt = base/'point.json'
                data = json.loads(receipt.read_text())
                # A revocation followed by byte-for-byte replay cannot go green.
                usb = live/'etc/usbguard/rules.conf'
                usb.write_bytes(b'deny')
                self.assertEqual(review()['checks']['usb'],'CHANGED')
                usb.write_bytes(b'v1')
                self.assertEqual(review()['checks']['usb'],'SUPERSEDED')
                self.assertEqual(review()['checks']['usb_policy'],'SUPERSEDED')
                self.assertEqual(review()['checks']['dns'],'SUPERSEDED')
                epochs = base/'policy-epochs.json'
                epochs.unlink()
                self.assertEqual(review()['encrypted_receipt'],'UNAVAILABLE')
                self.assertEqual(set(review()['checks'].values()),{'UNKNOWN'})
                recovery._observe_epochs(base, "A", recovery._fingerprints(live), initialize=True)
                self.assertEqual(set(review()['checks'].values()),{'SUPERSEDED'})
                self.assertEqual(data['schema'], 'greyward.continuity/v4')
                data['schema'] = 'greyward.continuity/v3'
                del data['snapshot']['folder_locks'], data['epochs']['folder_locks']
                receipt.write_text(json.dumps(data))
                prior = review()
                self.assertEqual(prior['encrypted_receipt'], 'PARTIAL')
                self.assertEqual(prior['checks']['folder_locks'], 'UNKNOWN')
                self.assertEqual(prior['checks']['usb'], 'SUPERSEDED')
                del data['epochs']
                data['schema']='greyward.continuity/v2'
                receipt.write_text(json.dumps(data))
                self.assertEqual(review()['encrypted_receipt'],'PARTIAL')
                self.assertEqual(set(review()['checks'].values()),{'UNKNOWN'})
                data['schema']='greyward.continuity/v1'
                data['snapshot']={k:data['snapshot'][k] for k in recovery.LEGACY_INPUTS}
                receipt.write_text(json.dumps(data))
                self.assertEqual(review()['encrypted_receipt'],'PARTIAL')
                (live/'etc/usbguard/rules.d').mkdir()
                (live/'etc/usbguard/rules.d/revoke').write_text('block')
                self.assertEqual(review()['checks']['usb_policy'],'CHANGED')
                (live/'var/lib/flatpak/overrides/app').symlink_to('/dev/null')
                self.assertEqual(review()['checks']['flatpak'],'UNKNOWN')
                (live/'etc/firewalld/firewalld-standard.conf').chmod(0o666)
                self.assertEqual(review()['checks']['firewall'],'UNKNOWN')
                self.assertFalse(review()['automatic_restore'])


class ExecutionEvidence(unittest.TestCase):
    def test_interpreter_is_never_the_script(self):
        from greyward_security_context import process_identity as identity
        node = {"actual_uid": 1000}
        binary = "/usr/libexec/fixture"
        with patch.object(identity, "generation", return_value="stamp"), patch.object(
                identity, "_image_format", return_value="SCRIPT_PATH"):
            self.assertEqual(identity.runtime_identity(binary, node)["generation"], "stamp")
            self.assertIsNone(identity.grant_generation(binary))
            self.assertTrue(identity.runtime_identity("/usr/bin/python3.15", node)["shared"])
            self.assertEqual(identity.runtime_identity(binary, dict(node, flatpak_scope="org.test.App"))["kind"],
                             "SANDBOX_HINT")

    def test_exact_system_deployment_and_rotation(self):
        from greyward_security_context import process_identity as identity
        from unittest.mock import Mock
        commit = "a"*64
        path = "/var/lib/flatpak/app/org.test.App/x86_64/stable/" + commit + "/files/bin/app"
        self.assertIsNone(identity._deployment(path, "org.test.Other"))
        self.assertIsNone(identity._deployment("/app/bin/app", "org.test.App"))
        with patch.object(identity, "_owned_image", return_value="stamp") as image, patch.object(
                Path, "lstat", return_value=Mock(st_uid=0)), patch.object(
                os, "readlink", side_effect=["x86_64/stable", commit]*2+["x86_64/stable", "b"*64]):
            self.assertEqual(identity.runtime_identity(path, {})["revision"], commit)
            image.side_effect = ["old", "new", "new"]
            self.assertEqual(identity.runtime_identity(path, {})["kind"], "SANDBOX_HINT")
            self.assertEqual(identity.runtime_identity(path, {})["kind"], "SANDBOX_HINT")


class Listener(unittest.IsolatedAsyncioTestCase):
    async def test_streams_do_not_starve_policy(self):
        import asyncio
        from concurrent.futures import ThreadPoolExecutor
        from unittest.mock import MagicMock
        from greyward_security_context import control_plane as plane
        api, proto = plane.ui_pb2_grpc, plane.ui_pb2
        store = MagicMock()
        with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(max_workers=1) as pool:
            server = plane.grpc.aio.server(migration_thread_pool=pool)
            addr = "unix:" + tmp + "/listener"
            api.add_UIServicer_to_server(plane.ControlPlane(store), server)
            self.assertEqual(server.add_insecure_port(addr), 1)
            await server.start()
            try:
                async with plane.grpc.aio.insecure_channel(addr) as channel:
                    stub = api.UIStub(channel)
                    streams = [stub.Notifications(timeout=5) for i in range(5)]
                    for stream in streams:
                        await stream.write(proto.NotificationReply())
                    with patch.object(plane, "select_policy_rule", return_value=("deny", "once", None)):
                        result = await stub.AskRule(proto.Connection(dst_port=443), timeout=3)
                        self.assertEqual(result.action, "deny")
                    for stream in streams:
                        await stream.done_writing()
                        self.assertIs(await stream.read(), plane.grpc.aio.EOF)
                    self.assertEqual(store.write.call_count, len(streams))
                    store.blocked.assert_called_once()
            finally:
                await server.stop(0)
