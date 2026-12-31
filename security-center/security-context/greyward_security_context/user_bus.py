#!/usr/bin/python3
"""Unprivileged normalized Security Context session-bus service."""
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from greyward_security_context.process_identity import event_time
from greyward_security_context.network_merge import current_engine, current_projection
from greyward_security_context.history_evidence import (BUS as HISTORY_BUS, OBJECT as HISTORY_OBJECT,
 LIMIT as HISTORY_LIMIT, REFERENCE as HISTORY_REFERENCE, SCHEMA as HISTORY_SCHEMA)
try:
 from pwd import getpwuid
except ImportError:
 getpwuid = None
import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib
from greyward_security_context.usbguard import UsbGuardAdapter, UsbGuardError, live_inventory
from greyward_security_context.clamav import permitted, system_status as clamav_status, with_update_health
from greyward_security_context.sensors import PipeWireMonitor
from greyward_security_context.persistence import PersistenceMonitor
from greyward_security_context.summaries import weekly_summary
from greyward_security_context.provenance import _file_ref
from greyward_security_context.safe_open import SafeOpenError, launch as launch_safe_open, monitor as monitor_safe_open, redact_error
from greyward_security_context.notification_router import scan_context
from greyward_security_context.shell_summary import build_shell_summary
from greyward_security_context.privacy_capsule import PrivacyCapsule, dns_signal
from greyward_security_context.network_flows import match_opensnitch, running_opensnitch_activity
from greyward_security_context.telemetry import FLOW_SPOOL_PATH, FLOW_STATUS_PATH, INBOUND_SPOOL_PATH, QUERY_SCHEMA, TelemetryError, TelemetryStore, derive_device_identity, event as telemetry_event, import_root_spool, record_event, user_store
from greyward_security_context.aggregation import build_security_digest, device_summary
from greyward_security_context.file_security import _open_readonly_nofollow, _unlink_verified_source, file_activity_items
from greyward_security_context.network_location import country_resolution_for_destination, _public_address as network_location_public
from greyward_security_context.application_security import ApplicationSecurityReads, ApplicationReadError, unavailable_read as unavailable_application_read
from greyward_security_context.application_workflows import ApplicationSecurityWorkflows
from greyward_security_context import local_activity, intelligence_client
from greyward_security_context.network_intelligence import decorate as assess_network
from greyward_security_context.arrival_scanner import ArrivalScanner
from greyward_security_context.network_applications import installed_catalog
BUS_NAME="systems.mantis.greyward.SecurityContext1"; OBJECT_PATH="/systems/mantis/greyward/SecurityContext1"; STATE_PATH=Path("/run/greyward-security-context/opensnitch-summary.json"); SCHEMA="greyward.security.context/v1"
NETWORK_STATE_PATH=Path("/run/greyward-security-context/network-protection.json"); NETWORK_SCHEMA="greyward.security.network/v1"
SECURE_DNS_BUS="systems.mantis.greyward.SecureDns1"; SECURE_DNS_OBJECT="/systems/mantis/greyward/SecureDns1"; SECURE_DNS_INTERFACE="systems.mantis.greyward.SecureDns1"
TRANSACTION_PATH=Path(os.environ.get("XDG_STATE_HOME",Path.home()/".local/state"))/"greyward-update-center"/"transaction.json"
PROFILE_HELPER_CANDIDATES=(Path("/usr/libexec/greyward-security-profile"),Path("/usr/bin/greyward-security-profile"))
PROFILE_CALL_LOCK=threading.Lock()
DBUS_CALL_TIMEOUT=8
CAPSULE_REFRESH_SECONDS=2
FILE_SECURITY_DBUS_TIMEOUT=30
AUTHORITATIVE_POSTURE_CACHE_SECONDS=5
SUMMARY_CACHE_SECONDS=2
NETWORK_HEALTH_CACHE_SECONDS=5
NETWORK_CONTROL_SOCKET=Path("/run/greyward-opensnitch/control-plane.sock")
SS_EXECUTABLE=Path("/usr/bin/ss")
NETWORK_ACTIVITY_FRESH_SECONDS=30
NETWORK_ACTIVITY_LIMIT=256
NETWORK_RULES_SLOTS=threading.BoundedSemaphore(4)
_AUTHORITATIVE_POSTURE_CACHE=None
_AUTHORITATIVE_POSTURE_CACHE_LOCK=threading.Lock()
_NETWORK_HEALTH_CACHE=None
_NETWORK_HEALTH_CACHE_LOCK=threading.Lock()

def _write_shell_summary_cache(encoded):
 try:
  runtime=Path(os.environ["XDG_RUNTIME_DIR"])
  meta=runtime.lstat()
  if not runtime.is_absolute() or not stat.S_ISDIR(meta.st_mode) or meta.st_uid!=os.getuid() or meta.st_mode & 0o077:
   return
  from greyward_security_context.durable import publish_text
  publish_text(runtime/"greyward-security-shell-summary.json", encoded)
 except (OSError, KeyError):
  pass

def _invalidate_shared_caches():
 global _AUTHORITATIVE_POSTURE_CACHE, _NETWORK_HEALTH_CACHE
 with _AUTHORITATIVE_POSTURE_CACHE_LOCK:
  _AUTHORITATIVE_POSTURE_CACHE=None
 with _NETWORK_HEALTH_CACHE_LOCK:
  _NETWORK_HEALTH_CACHE=None
def graphical_session_available():
 return os.getuid() >= 1000 and bool(os.environ.get('WAYLAND_DISPLAY') or os.environ.get('DISPLAY'))

def now(): return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
def stamp(value): return value.isoformat().replace("+00:00","Z")
def _validated_posture(raw, current):
 # This projection can inform the shell. It never grants permission.
 if len(raw)>131072:
  raise ValueError("Oversized assessment")
 payload=json.loads(raw)
 if payload["schema"]!="greyward.security.posture/v1":
  raise ValueError("Unsupported assessment")
 summary=payload["posture"]
 state=summary["state"]
 observed=dt.datetime.fromisoformat(summary["evaluated_at"])
 ttl=dt.timedelta(seconds=AUTHORITATIVE_POSTURE_CACHE_SECONDS)
 deadline=observed+ttl
 checks=payload["checks"]
 if not isinstance(checks,list) or not 1<=len(checks)<=128:
  raise ValueError("Incomplete assessment")
 if "assessment" in payload:
  envelope=payload["assessment"]
  if (envelope["schema"]!="greyward.protection.snapshot/v2"
      or envelope["boot_id"]!=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
      or envelope["check_count"]!=len(checks) or envelope["evaluator"]!="2"):
   raise ValueError("Assessment generation mismatch")
  deadline=min(deadline,dt.datetime.fromisoformat(envelope["fresh_until"]))
 if not observed<=current<deadline or state not in {"SECURE","PROTECTED","REVIEW NEEDED","UNAVAILABLE"}:
  raise ValueError("Assessment expired")
 seen=set()
 projected=[]
 for entry in checks:
  key=entry["check_id"]
  if (not isinstance(key,str) or not key or key in seen or len(key)>128
      or entry["state"] not in {"ACTION_REQUIRED","REVIEW_NEEDED","PROTECTED","SECURE","UNAVAILABLE","UNKNOWN","NOT_APPLICABLE"}
      or entry["requiredness"] not in {"REQUIRED","RECOMMENDED","INFORMATIONAL"}
      or type(entry["accepted_deviation"]) is not bool
      or (entry["accepted_deviation"] and entry["requiredness"]!="RECOMMENDED")):
   raise ValueError("Invalid check")
  seen.add(key)
  projected.append({k:entry[k] for k in ("check_id","state","accepted_deviation","requiredness")})
 review=payload["metrics"]["review_needed"]
 unavailable=payload["metrics"]["unavailable"]
 if any(type(n) is not int or not 0<=n<=len(checks) for n in (review,unavailable)):
  raise ValueError("Invalid totals")
 if state in {"PROTECTED","SECURE"} and (review or any(
    not c["accepted_deviation"] and (c["state"] in {"ACTION_REQUIRED","REVIEW_NEEDED"} or
    (c["requiredness"]=="REQUIRED" and c["state"] in {"UNKNOWN","UNAVAILABLE"})) for c in projected)):
  raise ValueError("Contradictory protection state")
 return {"state":state,"review_count":review,"unavailable_count":unavailable,"attention_count":review+unavailable,
         "detail":"Posture evaluated by GREYWARD Security Center.","observed_at":stamp(observed),
         "fresh_until":stamp(deadline),"checks":projected}

def authoritative_posture():
 global _AUTHORITATIVE_POSTURE_CACHE
 with _AUTHORITATIVE_POSTURE_CACHE_LOCK:
  current=time.clock_gettime(time.CLOCK_BOOTTIME)
  if _AUTHORITATIVE_POSTURE_CACHE and 0<=current-_AUTHORITATIVE_POSTURE_CACHE[0]<AUTHORITATIVE_POSTURE_CACHE_SECONDS:
   cached=_AUTHORITATIVE_POSTURE_CACHE[1]
   if cached is None:
    return None
   if dt.datetime.fromisoformat(cached["observed_at"])<=dt.datetime.now(dt.timezone.utc)<dt.datetime.fromisoformat(cached["fresh_until"]):
    return dict(cached)
  try:
   result=subprocess.run(["/usr/libexec/greyward-security-posture"],capture_output=True,text=True,timeout=8,check=True)
   posture=_validated_posture(result.stdout,dt.datetime.now(dt.timezone.utc))
  except (OSError,ValueError,KeyError,OverflowError,RecursionError,subprocess.SubprocessError,TypeError):
   posture=None
  _AUTHORITATIVE_POSTURE_CACHE=(current,posture)
  return dict(posture) if posture else None

def apply_authoritative_posture(value):
 posture=authoritative_posture()
 if not posture:
  current=now()
  value["state"]="UNAVAILABLE"
  value["review_count"]=0
  value["unavailable_count"]=1
  value["attention_count"]=1
  value["live_states"]=[{"kind":"POSTURE","state":"UNAVAILABLE","detail":"The authoritative Security Center posture could not be read.","observed_at":stamp(current)}]
  value["fresh_until"]=stamp(current)
  return value
 source_states=value.get("live_states",[])
 source_unavailable=any(item.get("state")=="UNAVAILABLE" for item in source_states)
 source_review=bool(value.get("review_count",0)) or any(item.get("state")=="REVIEW NEEDED" for item in source_states)
 if "checks" in posture:
  # The same evaluator and accepted-deviation store as Center own check health.
  # Missing detailed device access must not become a second posture evaluator.
  value["state"]=posture["state"]
  value["evaluated_checks"]=posture["checks"]
 elif source_unavailable:
  value["state"]="UNAVAILABLE"
 elif source_review and posture["state"]=="SECURE":
  value["state"]="REVIEW NEEDED"
 else:
  value["state"]=posture["state"]
 value["review_count"]=max(int(value.get("review_count",0)),posture["review_count"])
 value["unavailable_count"]=max(int(value.get("unavailable_count",0)),posture.get("unavailable_count",0))
 value["attention_count"]=max(int(value.get("review_count",0))+int(value.get("unavailable_count",0)),posture.get("attention_count",0))
 if "checks" in posture:
  value["review_count"]=posture["review_count"]
  value["unavailable_count"]=posture["unavailable_count"]
  value["attention_count"]=posture["attention_count"]
 value["live_states"]=[item for item in source_states if item.get("kind")!="POSTURE"]
 value["live_states"].append({"kind":"POSTURE","state":value["state"],"detail":posture["detail"],"observed_at":posture.get("observed_at",stamp(now()))})
 if posture.get("fresh_until"): value["fresh_until"]=posture["fresh_until"]
 return value
def unavailable_summary():
 current=now(); return {"schema":SCHEMA,"state":"UNAVAILABLE","generated_at":stamp(current),"fresh_until":stamp(current),"review_count":0,"unavailable_count":1,"attention_count":1,"live_states":[{"kind":"PROTECTED","state":"UNAVAILABLE","detail":"OpenSnitch Security Context state is unavailable.","observed_at":stamp(current)}],"recent_events":[]}
def unavailable_network_summary(detail="OpenSnitch application protection is unavailable."):
 current=now(); return {"schema":NETWORK_SCHEMA,"generated_at":stamp(current),"fresh_until":stamp(current),"opensnitch":{"state":"UNAVAILABLE","detail":detail,"version":None,"last_seen":None,"stats":{},"health":{"state":"UNAVAILABLE","daemon":"UNKNOWN","control_plane":"UNKNOWN","event_stream":"UNKNOWN"},"capabilities":{"installed":bool(shutil.which("opensnitchd")),"activity":False,"rules":False,"rule_mutation":"UNAVAILABLE","interactive_prompts":"DEFERRED"}},"applications":[],"activity":[],"rules":[]}
def unavailable_network_activity(detail="OpenSnitch application activity is unavailable."):
 current=now(); return {"schema":"greyward.security.network.activity/v1","state":"UNAVAILABLE","detail":detail,"session_id":None,"generated_at":stamp(current),"fresh_until":stamp(current),"next_sequence":0,"reset":True,"summary":{"window_seconds":1800,"total":0,"allowed":0,"blocked":0,"unknown":0,"buckets":[]},"events":[]}
def _service_active(name):
 try:
  result=subprocess.run(["systemctl","--system","is-active","--quiet",name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=2,check=False)
  return result.returncode == 0
 except (OSError,subprocess.SubprocessError):
  return False
def _opensnitch_control_connected():
 """Check for an established OpenSnitch client on GREYWARD's root-only socket."""
 try:
  result=subprocess.run([str(SS_EXECUTABLE),"-xan"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=2,check=False)
  if result.returncode != 0:
   return False
  for line in result.stdout.splitlines():
   fields=line.split()
   if len(fields) >= 3 and fields[0] == "u_str" and fields[1] == "ESTAB" and str(NETWORK_CONTROL_SOCKET) in fields[2:]:
    return True
 except (OSError,subprocess.SubprocessError):
  return False
 return False
def _network_service_health():
 global _NETWORK_HEALTH_CACHE
 with _NETWORK_HEALTH_CACHE_LOCK:
  current=time.clock_gettime(time.CLOCK_BOOTTIME)
  if _NETWORK_HEALTH_CACHE and 0 <= current-_NETWORK_HEALTH_CACHE[0] < NETWORK_HEALTH_CACHE_SECONDS:
   return _NETWORK_HEALTH_CACHE[1]
  daemon_active=_service_active("opensnitch.service")
  control_active=_service_active("greyward-opensnitch-control-plane.service")
  connection_active=daemon_active and control_active and _opensnitch_control_connected()
  value=(daemon_active,control_active,connection_active)
  _NETWORK_HEALTH_CACHE=(current,value)
  return value
def _network_activity_recent(value,current):
 events=value.get("activity") if isinstance(value.get("activity"),list) else []
 # The publisher serializes the newest decisions first.
 for event in events[:NETWORK_ACTIVITY_LIMIT]:
  if not isinstance(event,dict):
   continue
  occurred_at=event.get("occurred_at")
  if not isinstance(occurred_at,str):
   continue
  try:
   observed=dt.datetime.fromisoformat(occurred_at.replace("Z","+00:00"))
   if observed.tzinfo is None:
    observed=observed.astimezone(current.tzinfo or dt.timezone.utc)
   age=(current-observed).total_seconds()
   if -5 <= age <= NETWORK_ACTIVITY_FRESH_SECONDS:
    return True
  except (TypeError,ValueError,OverflowError):
   continue
 return False
def _network_snapshot():
 try:
  value=json.loads(NETWORK_STATE_PATH.read_text(encoding="utf-8"))
 except PermissionError:
  # Ordinary accounts can request a scoped status but not read wheel's activity.
  return None
 except (OSError,ValueError,RecursionError):
  return unavailable_network_summary()
 if (not isinstance(value,dict) or value.get("schema")!=NETWORK_SCHEMA
     or not isinstance(value.get("opensnitch"),dict)
     or any(not isinstance(value["opensnitch"].get(k,{}),dict) for k in ("health","capabilities","stats"))
     or any(not isinstance(value.get(k,[]),list) for k in ("activity","rules","applications","port_requests"))
     or any(not isinstance(row,dict) or not isinstance(row.get("destination",{}),dict) for row in value.get("activity",[]))
     or not isinstance(value.get("threat_intel",{}),dict)
     or type(value.get("activity_next_sequence",0)) is not int):
  return unavailable_network_summary("GREYWARD received an unsupported OpenSnitch network state.")
 return value

def _normalize_network_capabilities(value, *, restricted=False):
 op=value["opensnitch"]
 health=op.setdefault("health",{})
 caps=op.setdefault("capabilities",{})
 caps["installed"]=bool(caps.get("installed",op.get("version")) or shutil.which("opensnitchd"))
 current=now()
 policy=value["policy"].get("state")
 if restricted:
  # LOADED is scoped to the current engine, digest and deadline by the broker.
  ready=(policy=="LOADED" and current_projection(value["policy"],current)
         and value["policy"].get("recovery_degraded") is False)
  if ready:
   for field in ("generated_at","fresh_until"):
    value[field]=value["policy"][field]
   op.update(state="OPERATING",detail="Current application policy loaded. Activity details are restricted.")
   health.update(state="ACTIVE",event_stream="UNKNOWN",detail=op["detail"])
 elif value.get("policy_error"):
  ready=False
  op.update(state="UNAVAILABLE",detail="Cannot confirm current application policy.")
 elif op.get("state") not in ("OPERATING","DEGRADED"):
  ready=False
  op.update(state="UNAVAILABLE",detail=op.get("detail") or "OpenSnitch is unavailable.")
 elif not current_engine(value,current):
  # A live socket diagnoses a quiet link but cannot prove policy or event freshness.
  ready=False
  daemon,control,connected=_network_service_health()
  detail=("OpenSnitch is connected but its latest status could not be verified." if connected
          else "The OpenSnitch control connection could not be confirmed.")
  seen=event_time(op.get("last_seen"))
  age=current.timestamp()-seen if seen is not None else -1
  state="DEGRADED" if connected or 0 <= age < 120 else "UNAVAILABLE"
  op.update(state=state,detail=detail)
  health.update(daemon="ACTIVE" if daemon else "INACTIVE",control_plane="ACTIVE" if control else "INACTIVE")
 elif policy in ("STALE","DEGRADED") or (policy=="UNAVAILABLE" and value["policy"].get("ok") is True):
  ready=False
  op.update(state="DEGRADED",detail="The current application policy or its recovery copy could not be verified.")
 else:
  ready=True
  active=_network_activity_recent(value,current)
  detail=op.get("detail") if active else "OpenSnitch is connected. No recent application connections were observed."
  health.update(state="ACTIVE" if active else "IDLE",event_stream="OBSERVED" if active else "IDLE",detail=detail)
 if not ready:
  health.update(state=op["state"],event_stream="STALE",detail=op["detail"])
  # A valid feed and a verified network engine are separate requirements.
  # Keep the history, but never offer actions from a stale threat snapshot.
  threat=value.get("threat_intel")
  if isinstance(threat,dict):
   threat.update(state="ERROR",last_error=op["detail"],exceptions=[])
  value["port_requests"]=[]
 else:
  caps["installed"]=True
 health.update(healthy=ready,freshness="FRESH" if ready else "STALE")
 caps.update(activity=ready and not restricted,rules=ready,rule_mutation="TYPED_POLICY" if ready else "UNAVAILABLE")
 return value

def network_summary():
 value=_network_snapshot()
 if value is None:
  return _normalize_network_capabilities(_with_policy_summary(unavailable_network_summary()),restricted=True)
 return _normalize_network_capabilities(_with_policy_summary(value))

def _with_network_location(value):
 event=dict(value)
 destination=dict(event.get("destination") or {})
 existing_code=str(destination.get("country_code") or "").strip().upper()
 if not (len(existing_code) == 2 and existing_code.isalpha()):
  existing_code=""
 resolution=country_resolution_for_destination(destination.get("ip"),destination.get("host"))
 if resolution.get("country_code"):
  for name in ("confidence", "converged", "source_count", "source"):
   destination["country_"+name]=resolution.get(name)
 # Prefer the current local IP lookup over old stored hints or ccTLD guesses.
 if destination.get("country_source") == "DOMAIN_SUFFIX": existing_code=""
 if not network_location_public(destination.get("ip")): existing_code=""
 country_code=str(resolution.get("country_code") or "") or existing_code
 if country_code:
  destination["country_code"]=country_code
  confidence=str(destination.get("country_confidence") or resolution.get("confidence") or "MEDIUM").upper()
  destination["country_confidence"]=confidence if confidence in ("HIGH","MEDIUM","LOW","VERY_LOW") else "MEDIUM"
  converged=destination.get("country_converged", resolution.get("converged", False))
  if isinstance(converged,str): converged=converged.strip().lower() in ("1","true","yes")
  destination["country_converged"]=bool(converged)
  try: source_count=int(destination.get("country_source_count") or resolution.get("source_count") or 0)
  except (TypeError,ValueError): source_count=0
  destination["country_source_count"]=max(0,source_count)
  destination["country_source"]=str(destination.get("country_source") or resolution.get("source") or "LOCAL")
 else:
  for key in ("country_code", "country_confidence", "country_converged", "country_source_count", "country_source"):
   destination.pop(key,None)
 destination["country_availability"]=resolution.get("availability","UNKNOWN")
 destination["country_sources"]=resolution.get("sources",[])
 event["destination"]=destination
 return event
def network_activity(since_sequence=0,limit=256):
 value=network_summary()
 if not isinstance(value,dict) or value.get("schema") != NETWORK_SCHEMA or not isinstance(value.get("opensnitch"),dict):
  return unavailable_network_activity("GREYWARD received an unsupported OpenSnitch network state.")
 if value["opensnitch"].get("state")=="OPERATING" and (value["opensnitch"].get("capabilities") or {}).get("activity") is False:
  return unavailable_network_activity("Activity details are restricted for this account.")
 from greyward_security_context.network_merge import activity_page
 events,selected,next_sequence,reset,gap,has_more=activity_page(value,since_sequence,limit)
 selected=assess_network([_with_network_location(event) for event in selected],observations=events,context_partial=len(events)>=4096)
 summary=value.get("activity_summary") if isinstance(value.get("activity_summary"),dict) else {"window_seconds":1800,"total":len(events),"allowed":0,"blocked":0,"unknown":0,"buckets":[]}
 opensnitch=value.get("opensnitch") or {}
 return {"schema":"greyward.security.network.activity/v1","state":opensnitch.get("state","UNAVAILABLE"),"detail":opensnitch.get("detail","Application activity is unavailable."),"session_id":value.get("activity_session_id"),"generated_at":value.get("generated_at",stamp(now())),"fresh_until":value.get("fresh_until",stamp(now())),"next_sequence":next_sequence,"reset":reset,"gap":gap,"has_more":has_more,"summary":summary,"rule_mutation":(opensnitch.get("capabilities") or {}).get("rule_mutation","UNAVAILABLE"),"events":selected}
def unified_network_activity(since_sequence, limit):
 # Retain the existing stream for installations where the host observer has
 # never started. Once active, display the same canonical rows as History.
 try:
  status=json.loads(FLOW_STATUS_PATH.read_text(encoding="utf-8"))
  if not isinstance(status,dict):
   status={}
 except FileNotFoundError:
  return network_activity(since_sequence,limit)
 except (OSError,ValueError):
  status={}
 try:
  size=max(1,min(120,int(limit)))
  store=user_store()
  start=stamp(now()-dt.timedelta(minutes=30))
  result=store.query({"category":"NETWORK","from":start,"limit":size},read_only=True)
  summary=store.network_window_summary(start)
  live=network_summary()
  details={item["event_id"]:item for item in live.get("activity",[]) if isinstance(item,dict) and item.get("event_id")}
  events=[]
  for value in result["events"]:
   event=_with_network_location(value)
   source=details.get((event.get("details") or {}).get("application_event_id") or event["event_id"])
   if source and source.get("executable"):
    event["executable"]=source["executable"]
    event["pid"]=source.get("pid")
   events.append(event)
  checked=event_time(status.get("at"))
  decisions = live.get("opensnitch") or {}
  deadline = event_time(live.get("fresh_until"))
  current = now().timestamp()
  complete = type(status.get("missed")) is int and status["missed"] == 0
  tracking = checked is not None and 0 <= current-checked <= 20 and status.get("state")=="OPERATING" and complete
  deciding = decisions.get("state")=="OPERATING" and deadline is not None and current < deadline
  available = tracking and deciding
  detail = ("Host flow and decision history is available." if available else
            "Host flows are available. Application decisions are missing or stale." if tracking else
            "Host flow evidence is delayed or incomplete.")
  return {"schema":"greyward.security.network.activity/v1","state":"OPERATING" if available else "DEGRADED",
          "detail":detail,
          "session_id":"unified-network-history","next_sequence":0,"reset":True,"unified_snapshot":True,
          "gap":not tracking,"has_more":False,"events":assess_network(events),
          "rule_mutation":((live.get("opensnitch") or {}).get("capabilities") or {}).get("rule_mutation","UNAVAILABLE"),
          "summary":summary}
 except (OSError,ValueError,TypeError,sqlite3.Error,TelemetryError,AttributeError):
  result = network_activity(since_sequence,limit)
  return dict(result,state="DEGRADED",gap=True,detail="Host history unavailable. Showing application decisions only.")


def history_evidence(event_ids=(), *, recent=False, category=""):
 fallback = {"schema": HISTORY_SCHEMA, "state": "UNAVAILABLE", "events": []}
 try:
  request = {"ids": [] if recent else list(event_ids)[:HISTORY_LIMIT], "recent": recent, "category": category}
  bus = dbus.SystemBus()
  proxy = dbus.Interface(bus.get_object(HISTORY_BUS, HISTORY_OBJECT, introspect=False), HISTORY_BUS)
  result = json.loads(str(proxy.ReadEvidence(json.dumps(request), timeout=1.5)))
  if result.get("schema") == HISTORY_SCHEMA and isinstance(result.get("events"), list):
   return result
 except (OSError, ValueError, TypeError, AttributeError, dbus.DBusException):
  pass
 return fallback


def attach_history_evidence(result, filters):
 category = filters.get("category") or ""
 rows = result.get("events", [])
 for row in rows:
  row["provenance"] = {"state": "EVIDENCE_UNAVAILABLE" if row.get("category") in {"APPLICATION_SECURITY", "FILE_SECURITY"} else "LOCAL_ACTIVITY"}
 if category not in ("", "APPLICATION_SECURITY", "FILE_SECURITY"):
  return result
 # An invalid local ID must not suppress all independent system evidence.
 ids = [row["event_id"] for row in rows
        if row.get("category") in {"APPLICATION_SECURITY", "FILE_SECURITY"}
        and isinstance(row.get("event_id"),str) and HISTORY_REFERENCE.fullmatch(row["event_id"])]
 limit = int(filters.get("limit", HISTORY_LIMIT))
 # Only the unfiltered first history page can include journal-only rows.
 # Never widen a scoped request or change its SQLite continuation cursor.
 recent = (filters.get("scope") == "SECURITY" and 1 <= limit <= HISTORY_LIMIT
           and not any(v for k,v in filters.items() if k not in {"scope","limit","category"}))
 if not ids and not recent:
  return result
 proof = history_evidence(ids, recent=recent, category=category)
 if proof.get("state") != "AVAILABLE":
  return {**result, "journal_state":"UNAVAILABLE"}
 journal_rows = {row["event_id"]: row for row in proof["events"][:HISTORY_LIMIT]}
 merged = [journal_rows.pop(row["event_id"], row) for row in rows]
 if recent:
  # Supplemental rows have no SQLite cursor. Keep every local page row
  # so a burst of system events cannot push items past the cursor.
  merged.extend(list(journal_rows.values())[:limit])
  merged.sort(key=lambda row: event_time(row.get("occurred_at") or "") or 0, reverse=True)
 return {**result, "events": merged, "journal_state":"AVAILABLE"}


def telemetry_query(payload):
 def unavailable(error):
  return {"schema":QUERY_SCHEMA,"generated_at":stamp(now()),"events":[],"truncated":False,
          "source_state":{"source":"greyward-sqlite-history","state":"UNAVAILABLE","reason":str(error)[:160]}}
 try:
  filters=json.loads(payload) if isinstance(payload,str) else payload
  if not isinstance(filters,dict): raise TelemetryError("Telemetry query must be an object.")
  try:
   result=user_store().query(filters,read_only=True)
  except (TelemetryError,OSError,sqlite3.Error) as error:
   result=unavailable(error)
  return attach_history_evidence(result, filters)
 except (TypeError,ValueError,OverflowError,RecursionError,TelemetryError) as error:
  return unavailable(error)


def telemetry_related(payload):
 event_id=""
 try:
  request=json.loads(payload) if isinstance(payload,str) else payload
  if not isinstance(request,dict) or not isinstance(request.get("event_id"),str): raise TelemetryError("A telemetry event ID is required.")
  event_id=request["event_id"]
  options=request.get("options") or {}
  limit=options.get("limit",128) if isinstance(options,dict) else 128
  store=user_store(); return store.related(event_id,limit,read_only=True)
 except (TelemetryError,TypeError,ValueError,json.JSONDecodeError) as error:
  return {"schema":QUERY_SCHEMA,"generated_at":stamp(now()),"seed_event_id":str(event_id)[:96],"events":[],"source_state":{"source":"greyward-sqlite-history","state":"UNAVAILABLE","reason":str(error)[:160]}}
def _secure_dns_call(method,payload=None):
 try:
  proxy=dbus.Interface(dbus.SystemBus().get_object(SECURE_DNS_BUS,SECURE_DNS_OBJECT),SECURE_DNS_INTERFACE)
  call=proxy.get_dbus_method(method,SECURE_DNS_INTERFACE)
  raw=call(timeout=DBUS_CALL_TIMEOUT) if payload is None else call(str(payload),timeout=DBUS_CALL_TIMEOUT)
  return json.loads(str(raw))
 except (OSError,TypeError,ValueError,json.JSONDecodeError,dbus.DBusException): return None
def secure_dns_state():
 value=_secure_dns_call("GetState")
 if isinstance(value,dict) and value.get("schema")=="greyward.secure-dns/v1":
  return value
 # Only the owner tracks the observation lease. A live unit or an old
 # /run file cannot establish that the current network is protected.
 return {"schema":"greyward.secure-dns/v1","effective_policy":"Unavailable",
         "effective_owner":"None","effective_transport":"None","encryption":"Unknown",
         "validation":"Unknown","degradation_reason":"ServiceUnavailable",
         "runtime_mutation":"DISABLED_READ_ONLY","continuity":"UNKNOWN"}
def _profile_helper():
 override=os.environ.get("GREYWARD_SECURITY_PROFILE_HELPER")
 candidates=([Path(override)] if override else [])+list(PROFILE_HELPER_CANDIDATES)
 return next((item for item in candidates if item.is_file() and os.access(item,os.X_OK)),None)
def _profile_call(operation,profile=None):
 with PROFILE_CALL_LOCK:
  helper=_profile_helper()
  if helper is None: return {"ok":False,"state":"UNAVAILABLE","profile":None,"available":False,"detail":"GREYWARD privacy profile control is unavailable."}
  args=[str(helper),operation]
  if profile is not None: args.append(str(profile))
  try: result=subprocess.run(args,capture_output=True,text=True,timeout=15,check=False)
  except (OSError,subprocess.SubprocessError): return {"ok":False,"state":"UNAVAILABLE","profile":None,"available":False,"detail":"GREYWARD privacy profile control is unavailable."}
  try: value=json.loads(result.stdout.strip())
  except (TypeError,json.JSONDecodeError): return {"ok":False,"state":"REFUSED","profile":None,"available":True,"detail":"Privacy profile control returned an invalid result."}
  if not isinstance(value,dict): return {"ok":False,"state":"REFUSED","profile":None,"available":True,"detail":"Privacy profile control returned an invalid result."}
  value["available"]=True
  value["detail"]=str(value.get("detail") or "")[:240]
  return value
def _update_transaction():
 try: value=json.loads(TRANSACTION_PATH.read_text(encoding="utf-8"))
 except (OSError,json.JSONDecodeError): return {"phase":"IDLE"}
 if not isinstance(value,dict): return {"phase":"IDLE"}
 phase=str(value.get("phase") or "IDLE").upper()
 if phase in {"RESTARTING","READY_TO_RESTART"}:
  from greyward_security_context.update_center import offline_marker_identity, restart_matches
  try: boot_id=Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
  except OSError: boot_id=""
  # Only the updater can reconcile a new boot against root DNF history.
  if not restart_matches(value,boot_id,offline_marker_identity()):
   return {"phase":"FAILED","restart_required":"UNKNOWN","error":"Review the update in Update Center."}
 return value
def _network_rules_call(member, payload, timeout=8):
 if member not in {"GetRules", "Preview", "Apply", "Cancel", "SetRule", "RemoveRule", "SetThreatException", "SetThreatIntelEnabled"}: raise ValueError("Unsupported network rule operation.")
 if not isinstance(payload, str) or len(payload.encode("utf-8")) > 1048576 or "\x00" in payload:
  return {"ok":False,"state":"INVALID","detail":"Network request exceeds its size limit."}
 bus=dbus.SystemBus(private=True,mainloop=dbus.mainloop.NULL_MAIN_LOOP)
 bus.set_exit_on_disconnect(False)
 try:
  result=bus.call_blocking("systems.mantis.greyward.OpenSnitchPolicy1","/systems/mantis/greyward/OpenSnitchPolicy1","systems.mantis.greyward.OpenSnitchPolicy1",member,"s",(payload,),timeout=timeout)
  return json.loads(str(result))
 except (dbus.DBusException,ValueError,TypeError) as error:
  return {"ok":False,"state":"UNAVAILABLE","detail":"The network rule request did not complete. Its outcome is unknown; refresh the rules before retrying."}
 finally:
  bus.close()

def _with_policy_summary(value):
 from greyward_security_context.port_events import recent
 if "port_requests" in value:
  value["port_requests"]=recent(value["port_requests"],os.getuid())
 # This cached dashboard view exposes aggregates. The Rules manager uses the
 # peer-scoped GetRules API for its paginated, detailed listing.
 rules = [item for item in value.get("rules", []) if isinstance(item, dict) and item.get("source") != "GREYWARD"]
 value.update(rules=rules[-128:], rules_total=len(rules), rules_truncated=len(rules) > 128)
 value["policy"] = {"state": "UNAVAILABLE"}
 try:
  result = json.loads(str(dbus.SystemBus().call_blocking(
   "systems.mantis.greyward.OpenSnitchPolicy1", "/systems/mantis/greyward/OpenSnitchPolicy1",
   "systems.mantis.greyward.OpenSnitchPolicy1", "GetPolicySummary", "", (), timeout=DBUS_CALL_TIMEOUT)))
  if isinstance(result, dict) and result.get("ok") is True:
   requests = result.pop("port_requests", [])
   if "port_requests" not in value and isinstance(requests,list):
    value["port_requests"] = recent(requests,os.getuid())
   value["policy"] = result
 except (dbus.DBusException, AttributeError, TypeError, ValueError, RecursionError):
  pass
 return value


class UsbContext:
 def __init__(self): self.adapter=UsbGuardAdapter(); self.events=[]; self.blocked=set(); self.telemetry=user_store(); import_root_spool(self.telemetry)
 def invalidate_devices(self):
  # A signal can arrive while a collector is waiting on the provider.
  self._device_generation=object()
  self._device_cache=None
 def devices(self,*,background=False):
  generation=getattr(self,"_device_generation",None)
  cached=getattr(self,"_device_cache",None)
  if cached and cached[2] is generation:
   # Only the signal-subscribed shell may reuse a successful inventory
   # between full refreshes. Reviews and errors retain the shorter bound.
   ttl=10 if background and cached[1][1] is None else 2
   if time.monotonic()-cached[0]<ttl: return cached[1]
  try: result=(self.adapter.list_devices(),None)
  except UsbGuardError as error: result=([],str(error))
  if generation is not getattr(self,"_device_generation",None):
   return [],"USB inventory changed during collection."
  self._device_cache=(time.monotonic(),result,generation)
  return result
 def device_overview(self,raw_devices=None,devices_error=None):
  raw,error=(self.devices() if raw_devices is None else (raw_devices,devices_error))
  if error: return {"source_state":"UNAVAILABLE","reason":error,"devices":[]}
  live=live_inventory(raw)
  try:
   result=self._device_history(raw)
  except (TelemetryError,OSError,sqlite3.Error):
   result={"source_state":"UNAVAILABLE","reason":"Device history is unavailable.","devices":[]}
  result["live_devices"]=live
  result["observed_at"]=stamp(now())
  return result
 def _device_history(self,raw):
  try: previous={item.get("identity_id"):item for item in self.telemetry.list_devices().get("devices",[]) if item.get("identity_id")}
  except (TelemetryError,OSError): previous={}
  observations=[]; current_ids=set(); uncertain=[]
  for item in raw:
   if item.get("controller") or not str(item.get("device_class") or "").startswith("EXTERNAL_"): continue
   identity,confidence=derive_device_identity(item.get("identity_metadata") or {})
   if not identity:
    uncertain.append({"identity_id":None,"identity_confidence":"LOW","name":item.get("name") or "External device","device_class":item.get("device_class") or "EXTERNAL_UNKNOWN","trusted":item.get("trusted",False),"reviewed":False,"connected":True,"state":item.get("state") or "UNKNOWN","first_seen":stamp(now()),"last_seen":stamp(now())})
    continue
   observed=stamp(now()); current_ids.add(identity)
   observation={"identity_id":identity,"identity_confidence":confidence,"name":item.get("name") or "External device","device_class":item.get("device_class") or "EXTERNAL_UNKNOWN","trusted":item.get("trusted",False),"state":item.get("state") or "UNKNOWN","observed_at":observed}
   observations.append(observation)
   old=previous.get(identity)
   if not old or not old.get("connected"):
    record_event(telemetry_event(event_id=f"device-{identity}-connected-{observed}",occurred_at=observed,component="greyward-usb",source="usbguard/dbus",category="DEVICES",event_type="DEVICE_CONNECTED",action="CONNECT",outcome="SUCCESS",severity="NOTICE",assessment="NOTEWORTHY" if not item.get("trusted") else "NORMAL",details={"device_class":observation["device_class"],"identity_confidence":confidence},quality={"source_state":"AVAILABLE","attribution":"EXACT","confidence":confidence.lower()},retention_class="semantic"),self.telemetry)
  result=self.telemetry.sync_devices(observations)
  for old_id,old in previous.items():
   if old.get("connected") and old_id not in current_ids:
    observed=stamp(now())
    record_event(telemetry_event(event_id=f"device-{old_id}-disconnected-{observed}",occurred_at=observed,component="greyward-usb",source="usbguard/dbus",category="DEVICES",event_type="DEVICE_DISCONNECTED",action="DISCONNECT",outcome="SUCCESS",severity="INFO",assessment="NOTEWORTHY",details={"device_class":old.get("device_class")},quality={"source_state":"AVAILABLE","attribution":"EXACT","confidence":"EXACT"},retention_class="semantic"),self.telemetry)
  result["devices"] = uncertain + result.get("devices", [])
  return result
 def events_for(self,devices):
  active={item["device_id"] for item in devices if item["state"] in ("BLOCK","REJECT")}
  self.events=[event for event in self.events if event.get("kind") != "USB_DEVICE_BLOCKED" or event.get("event_id", "").removeprefix("usbguard-") in active]
  for item in devices:
   if item["device_id"] not in active or item["device_id"] in self.blocked: continue
   event_id="usbguard-"+item["device_id"]; self.events=[event for event in self.events if event["event_id"]!=event_id]
   self.events.append({"event_id":event_id,"kind":"USB_DEVICE_BLOCKED","notification":"ACTION_REQUIRED","occurred_at":stamp(now()),"title":"USB device blocked","detail":f"{item['name']} is blocked. Review it in the GREYWARD taskbar panel.","source":"usbguard/dbus"})
  self.blocked=active
 def record_scan(self,value,file_ref=None,scan_context="FILE"):
  context=scan_context if scan_context in {"FILE","REMOVABLE_MEDIA","HIGH_RISK_PATH"} else "FILE"
  threat=value.get("state")=="THREAT"; detection=value.get("detection_name") or "Known threat"
  event={"event_id":"clamav-"+value["state"]+"-"+context+"-"+stamp(now()),"kind":"USB_SCAN_RESULT","notification":"HISTORY_ONLY","occurred_at":stamp(now()),"title":"Removable media threat detected" if context=="REMOVABLE_MEDIA" and threat else ("File threat detected" if threat else "File scan result"),"detail":value["detail"],"source":"clamav/fd-scan","state":value["state"],"scan_context":context}
  if file_ref: event["file_ref"]=file_ref
  self.events=(self.events+[event])[-64:]
 def summary(self):
  try: value=json.loads(STATE_PATH.read_text(encoding="utf-8"))
  except (OSError,ValueError,RecursionError): value=None
  # Refreshing USB information must never make expired network evidence current.
  if (not isinstance(value,dict) or value.get("schema")!=SCHEMA
      or not current_projection(value,now(),lifetime=120)
      or type(value.get("review_count")) is not int
      or value.get("state") not in ("SECURE","REVIEW NEEDED","UNAVAILABLE")
      or any(not isinstance(value.get(k),list) or not all(isinstance(row,dict) for row in value[k])
             for k in ("live_states","recent_events"))):
   value=unavailable_summary()
  devices,error=self.devices(); blocked=[item for item in devices if item["state"] in ("BLOCK","REJECT")]; current=now()
  device_state=self.device_overview(raw_devices=devices,devices_error=error)
  if error: value["live_states"].append({"kind":"REVIEW NEEDED","state":"UNAVAILABLE","detail":"USBGuard state is unavailable.","observed_at":stamp(current)})
  elif blocked:
   value["state"]="REVIEW NEEDED"; value["review_count"]=int(value.get("review_count",0))+len(blocked); value["live_states"].append({"kind":"REVIEW NEEDED","state":"REVIEW NEEDED","detail":f"{len(blocked)} USB device(s) are blocked pending review.","observed_at":stamp(current)})
  if not error: self.events_for(devices)
  for event in value.get("recent_events",[]):
   if event.get("kind")=="USB_SCAN_RESULT" and not event.get("scan_context"):
    event["scan_context"]="REMOVABLE_MEDIA" if "removable" in str(event.get("title","")).lower() else "FILE"
    event["notification"]="HISTORY_ONLY"
  value["recent_events"]=(value.get("recent_events",[])+self.events)[-64:]
  if any(item.get("state") == "UNAVAILABLE" for item in value.get("live_states", [])): value["state"]="UNAVAILABLE"
  value["usb"]={"state":"UNAVAILABLE" if error else ("BLOCKED" if blocked else "CLEAR"),"blocked_count":len(blocked),"device_state":device_state}
  return value
class SensorContext:
 def __init__(self): self.active={}; self.events=[]; self.last_sensors=[]; self.last_screen_shares=[]; self.last_error="PipeWire monitor has not started."; self.last_observed=None; self.monitor=PipeWireMonitor()
 def start(self,callback): self.monitor.start(callback)
 def observe(self):
  activity,error,_observed=self.monitor.snapshot(); self.last_sensors=list(activity["sensors"]); self.last_screen_shares=list(activity["screen_shares"]); self.last_error=error; self.last_observed=now(); return self.last_sensors,self.last_error,self.last_observed
 def augment(self,value):
  sensors,error,current=self.observe(); next_active={(item["kind"],item.get("application") or ""):item for item in sensors}
  for key,item in next_active.items():
   if key in self.active: continue
   name=item["application"] or "An application"; label="microphone" if item["kind"]=="MICROPHONE" else "camera"
   self.events.append({"event_id":"sensor-start-"+item["kind"]+"-"+(item["application"] or "ambiguous")+"-"+stamp(current),"kind":item["kind"]+"_STARTED","notification":"ONGOING_STATE","occurred_at":stamp(current),"title":label.capitalize()+" in use","detail":name+" is using your "+label+"." if item["application"] else "An application is using your "+label+".","source":"pipewire/metadata"})
  for key,item in self.active.items():
   if key in next_active: continue
   label="microphone" if item["kind"]=="MICROPHONE" else "camera"
   self.events.append({"event_id":"sensor-stop-"+item["kind"]+"-"+(item.get("application") or "ambiguous")+"-"+stamp(current),"kind":item["kind"]+"_STOPPED","notification":"HISTORY_ONLY","occurred_at":stamp(current),"title":label.capitalize()+" no longer in use","detail":"Sensor use ended.","source":"pipewire/metadata"})
  self.active=next_active; self.events=self.events[-64:]
  if error: value["live_states"].append({"kind":"REVIEW NEEDED","state":"UNAVAILABLE","detail":"PipeWire sensor context is unavailable.","observed_at":stamp(current)})
  for item in sensors:
   label="microphone" if item["kind"]=="MICROPHONE" else "camera"; name=item["application"] or "An application"
   value["live_states"].append({"kind":item["kind"],"state":"ACTIVE","detail":name+" is using your "+label+"." if item["application"] else "An application is using your "+label+"; attribution="+item["attribution"]+".","observed_at":stamp(current)})
  if any(item.get("state") == "UNAVAILABLE" for item in value.get("live_states", [])): value["state"]="UNAVAILABLE"
  value["recent_events"]=(value.get("recent_events",[])+self.events)[-64:]
  return value

class PortalContext:
 def __init__(self,bus,callback):
  self.bus=bus; self.callback=callback; self.available=False
  bus.add_signal_receiver(self._owner_changed,signal_name="NameOwnerChanged",dbus_interface="org.freedesktop.DBus",arg0="org.freedesktop.portal.Desktop")
  bus.add_signal_receiver(self._session_closed,signal_name="Closed",dbus_interface="org.freedesktop.portal.Session",bus_name="org.freedesktop.portal.Desktop")
  self._refresh()
 def _refresh(self):
  try: available=bool(self.bus.name_has_owner("org.freedesktop.portal.Desktop"))
  except dbus.DBusException: available=False
  if available != self.available:
   self.available=available; self.callback()
 def _owner_changed(self,*_args): self._refresh()
 def _session_closed(self,*_args): self.callback()

class ClipboardObserver:
 def __init__(self,callback): self.callback=callback; self.process=None; self.thread=None; self.available=False; self._initial=True
 def start(self):
  if not os.environ.get("WAYLAND_DISPLAY") or shutil.which("wl-paste") is None: return False
  try:
   self.process=subprocess.Popen(["wl-paste","--type","text/plain","--watch",sys.executable,"-m","greyward_security_context.clipboard_watch"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1)
  except (OSError,subprocess.SubprocessError): return False
  self.available=True; self.thread=threading.Thread(target=self._read,daemon=True); self.thread.start(); return True
 def _read(self):
  if self.process is None or self.process.stdout is None: return
  for line in self.process.stdout:
   try: value=json.loads(line)
   except (TypeError,json.JSONDecodeError): continue
   if self._initial: self._initial=False; continue
   self.callback(value.get("category") if isinstance(value,dict) else None)
 def stop(self):
  if self.process is not None and self.process.poll() is None: self.process.terminate()
  self.process=None

class SecurityContext(dbus.service.Object):

 def __init__(self,bus,usb,sensors,persistence=None):
  self._application_bus=bus; self.application_workflows=ApplicationSecurityWorkflows()
  super().__init__(bus,OBJECT_PATH); self.usb=usb; self.sensors=sensors; self.persistence=persistence or PersistenceMonitor(); self.safe_open_processes={}; self.privacy_capsule=PrivacyCapsule(); self._capsule_lock=threading.Lock(); self._summary_cache=None; self._summary_cache_at=0.0; self._summary_cache_lock=threading.Lock(); self.clipboard_category=None; self.clipboard_observed_at=None; self.clipboard_observer=ClipboardObserver(lambda category: GLib.idle_add(self._on_clipboard_category,category)); self.portal=PortalContext(bus,lambda: GLib.idle_add(self._on_privacy_source_changed))
  if graphical_session_available():
   self.sensors.start(lambda: GLib.idle_add(self._on_privacy_source_changed))
   self.clipboard_observer.start()

 def _invalidate_caches(self):
  if hasattr(self,"usb"): self.usb.invalidate_devices()
  with self._summary_cache_lock:
   self._summary_cache=None; self._summary_cache_at=0.0
  _invalidate_shared_caches()

 def _on_clipboard_category(self,category):
  self.clipboard_category=str(category)[:48] if category else None; self.clipboard_observed_at=now(); self.refresh_privacy_capsule(); return False

 def _on_privacy_source_changed(self):
  self.refresh_privacy_capsule()
  if hasattr(self,"shell_runtime"): self.shell_runtime.invalidate()
  return False

 def _capsule_signal(self,signal_id,category,capability,state,title,detail=None,application=None,device=None,actions=None,reason=None,fresh_seconds=30):
  current=now(); value={"signal_id":signal_id,"category":category,"capability":capability,"state":state,"title":title,"observed_at":stamp(current),"fresh_until":stamp(current+dt.timedelta(seconds=fresh_seconds))}
  if detail: value["detail"]=str(detail)[:240]
  if application: value["application"]=str(application)[:80]
  if device: value["device"]=str(device)[:120]
  if actions: value["actions"]=list(actions)[:2]
  if reason: value["reason"]=str(reason)[:160]
  return value

 def _capsule_fixture_inputs(self):
  """Read an explicit development-only capsule fixture, when configured.

  The fixture is deliberately opt-in through the user service environment and
  is intended for visual QA only.  It never becomes a production provider and
  remains outside telemetry, SQLite, and the normal capsule sources.
  """
  fixture_path=os.environ.get("GREYWARD_PRIVACY_CAPSULE_FIXTURE")
  if not fixture_path: return None
  try: value=json.loads(Path(fixture_path).read_text(encoding="utf-8"))
  except (OSError,json.JSONDecodeError): return ([],now())
  if not isinstance(value,dict) or not isinstance(value.get("signals"),list): return ([],now())
  signals=[]
  for item in value["signals"][:16]:
   if not isinstance(item,dict): continue
   try: fresh_seconds=int(item.get("fresh_seconds",30))
   except (TypeError,ValueError): fresh_seconds=30
   signals.append(self._capsule_signal(
    str(item.get("signal_id") or "fixture")[:96],
    str(item.get("category") or "ACTIVE_SENSOR")[:64],
    str(item.get("capability") or "SUPPORTED")[:32],
    str(item.get("state") or "INACTIVE")[:32],
    str(item.get("title") or "Privacy activity")[:120],
    detail=item.get("detail"), application=item.get("application"),
    device=item.get("device"), actions=item.get("actions"),
    reason=item.get("reason"), fresh_seconds=fresh_seconds))
  return signals,now()

 def _capsule_inputs(self,usb_sample=None):
  fixture=self._capsule_fixture_inputs()
  if fixture is not None: return fixture
  current=now(); signals=[]
  sensor_error=self.sensors.last_error
  observed=self.sensors.last_sensors
  for kind,label in (("MICROPHONE","Microphone"),("CAMERA","Camera")):
   items=[item for item in observed if item.get("kind")==kind]
   if sensor_error:
    signals.append(self._capsule_signal(kind.lower(),"ACTIVE_SENSOR","SUPPORTED","UNAVAILABLE",f"{label} activity unavailable",detail="PipeWire sensor context is unavailable.",reason=str(sensor_error)))
   elif not items:
    signals.append(self._capsule_signal(kind.lower(),"ACTIVE_SENSOR","SUPPORTED","INACTIVE",f"{label} inactive"))
   else:
    for item in items[:8]:
     app=item.get("application") or "Unknown application"; identity=f"{kind.lower()}:{item.get('application') or 'ambiguous'}"
     signals.append(self._capsule_signal(identity,"ACTIVE_SENSOR","SUPPORTED","ACTIVE",f"{label} in use",detail=f"{app} is using your {label.lower()}.",application=item.get("application"),actions=["open_privacy"]))

  shares=self.sensors.last_screen_shares
  if sensor_error:
   signals.append(self._capsule_signal("screen-share","SCREEN_SHARE","SUPPORTED","UNAVAILABLE","Screen sharing activity unavailable",reason=str(sensor_error)))
  elif not self.portal.available:
   signals.append(self._capsule_signal("screen-share","SCREEN_SHARE","SUPPORTED","UNAVAILABLE","Screen sharing portal unavailable",reason="PORTAL_OWNER_UNAVAILABLE"))
  elif not shares:
   signals.append(self._capsule_signal("screen-share","SCREEN_SHARE","SUPPORTED","INACTIVE","Screen sharing inactive"))
  else:
   for item in shares[:8]:
    application=item.get("application") or "Unknown application"
    identity="screen-share:"+(item.get("application") or "ambiguous")
    signals.append(self._capsule_signal(identity,"SCREEN_SHARE","SUPPORTED","ACTIVE","Screen sharing active",detail=f"{application} is sharing a screen.",application=item.get("application"),actions=["open_privacy"]))
  if self.clipboard_observer.available:
   if self.clipboard_category:
    signals.append(self._capsule_signal("clipboard","SENSITIVE_DATA","SUPPORTED","ACTIVE","Sensitive clipboard detected",detail=f"Category: {self.clipboard_category}.",actions=["clear_clipboard","open_privacy"],fresh_seconds=30))
   else:
    signals.append(self._capsule_signal("clipboard","SENSITIVE_DATA","SUPPORTED","INACTIVE","Sensitive clipboard inactive"))
  else:
   signals.append(self._capsule_signal("clipboard","SENSITIVE_DATA","DEFERRED","DEFERRED","Sensitive clipboard unavailable",reason="REQUIRES_TEXT_ONLY_CLIPBOARD_OBSERVER"))

  try: devices,device_error=usb_sample if usb_sample is not None else self.usb.devices()
  except Exception as error: devices,device_error=[],str(error)
  if device_error:
   signals.append(self._capsule_signal("usb","USB_DEVICE","SUPPORTED","UNAVAILABLE","USB activity unavailable",reason=str(device_error)))
  else:
   external=[item for item in devices if str(item.get("device_class") or "").startswith("EXTERNAL_")]
   if not external: signals.append(self._capsule_signal("usb","USB_DEVICE","SUPPORTED","INACTIVE","No new USB device"))
   for item in external[:8]:
    device_id=str(item.get("device_id") or item.get("name") or "external")[:80]
    state="ACTIVE" if str(item.get("state") or "").upper() in {"BLOCK","REJECT"} else "INFO"
    signals.append(self._capsule_signal(f"usb:{device_id}","USB_DEVICE","SUPPORTED",state,"USB device connected",detail=str(item.get("name") or "External device")[:160],device=item.get("name"),actions=["open_devices"]))

  signals.append(self._capsule_signal("secure-dns","DEGRADED_PROTECTION","SUPPORTED",
                                      **dns_signal(secure_dns_state())))

  # OpenSnitch currently exposes activity but not application RX/TX counters.
  # Do not turn connection counts into a throughput claim.
  signals.append(self._capsule_signal("network-load","UNUSUAL_ACTIVITY","DEFERRED","DEFERRED","Network load unavailable",reason="REQUIRES_DEDICATED_NETWORK_ACCOUNTING"))
  return signals, current

 def refresh_privacy_capsule(self,usb_sample=None):
  try:
   self.sensors.observe()
   signals,current=self._capsule_inputs(usb_sample)
   with self._capsule_lock:
    changed=self.privacy_capsule.update(signals,current)
   if changed: self.PrivacyCapsuleChanged(self.privacy_capsule.revision)
  except Exception:
   # A failed optional source must not take down the existing user-bus API.
   return True
  return True

 def _user_home(self):
  if getpwuid is None: raise PermissionError("The requesting user's home is unavailable.")
  try: return Path(getpwuid(os.getuid()).pw_dir).resolve()
  except (KeyError,OSError) as error: raise PermissionError("The requesting user's home is unavailable.") from error

 def _remove_quarantine_source(self,pending):
   uid=os.getuid(); source=Path(str(pending.get("source_path") or "")); expected=str(pending.get("file_hash") or "")
   if not source.is_absolute() or not source.is_file(): raise ValueError("The detected source is no longer a regular file.")
   try:
    resolved=source.resolve(strict=True)
   except (OSError,RuntimeError) as error:
    raise ValueError("The detected source is no longer a regular file.") from error
   if resolved != source or source.is_symlink(): raise ValueError("Symlinks are not valid quarantine sources.")
   _unlink_verified_source(source, expected or None, uid)

 def _open_restore_parent(self, destination, uid):
  """Open the user-home destination parent without following aliases."""
  home=self._user_home()
  try:
   resolved=destination.resolve(strict=False)
   resolved.relative_to(home)
   relative=destination.relative_to(home)
  except (OSError,RuntimeError,ValueError) as error:
   raise PermissionError("Restore destinations must be inside the requesting user's home.") from error
  parts=relative.parts
  if len(parts)<1 or any(part in {".",".."} for part in parts):
   raise PermissionError("Restore destinations must be inside the requesting user's home.")
  nofollow=getattr(os,"O_NOFOLLOW",0); directory=getattr(os,"O_DIRECTORY",0)
  if not nofollow or not directory or os.open not in getattr(os,"supports_dir_fd",set()):
   raise OSError("The platform cannot safely create a restore destination.")
  flags=os.O_RDONLY|directory|nofollow
  parent_fd=os.open(str(home),flags)
  try:
   if os.fstat(parent_fd).st_uid != uid:
    raise PermissionError("The requesting user's home is not owned by that user.")
   for part in parts[:-1]:
    try:
     child_fd=os.open(part,flags,dir_fd=parent_fd)
    except FileNotFoundError:
     os.mkdir(part,0o700,dir_fd=parent_fd)
     child_fd=os.open(part,flags,dir_fd=parent_fd)
    metadata=os.fstat(child_fd)
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != uid:
     os.close(child_fd)
     raise PermissionError("The restore destination contains an unsafe directory.")
    os.close(parent_fd)
    parent_fd=child_fd
   return parent_fd,parts[-1]
  except BaseException:
   try: os.close(parent_fd)
   except OSError: pass
   raise

 @staticmethod
 def _create_restore_temp(parent_fd):
  flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0)
  for _ in range(8):
   name=".greyward-restore-"+uuid.uuid4().hex
   try: return os.open(name,flags,0o600,dir_fd=parent_fd),name
   except FileExistsError: continue
  raise FileExistsError("A temporary restore destination could not be allocated.")

 def _create_restore_copy(self,pending):
  uid=os.getuid(); transfer=Path(str(pending.get("transfer_path") or "")); destination=Path(str(pending.get("destination") or "")); expected=str(pending.get("file_hash") or "")
  transfer_root=Path("/run/greyward-file-security") / str(uid)
  if not transfer.is_file() or transfer.is_symlink() or transfer.parent != transfer_root: raise ValueError("The prepared restore object is unavailable.")
  parent_fd,final_name=self._open_restore_parent(destination,uid)
  source_fd=-1; descriptor=-1; temporary=None
  try:
   source_fd=_open_readonly_nofollow(transfer)
   source_metadata=os.fstat(source_fd)
   if not stat.S_ISREG(source_metadata.st_mode) or source_metadata.st_uid != 0 or source_metadata.st_mode & 0o027:
    raise PermissionError("The prepared restore object is unavailable.")
   descriptor,temporary=self._create_restore_temp(parent_fd)
   digest=hashlib.sha256()
   with os.fdopen(descriptor,"wb") as output, os.fdopen(source_fd,"rb") as source:
    descriptor=-1; source_fd=-1
    for chunk in iter(lambda: source.read(1024*1024),b""): output.write(chunk); digest.update(chunk)
    output.flush(); os.fsync(output.fileno())
   if expected and digest.hexdigest()!=expected: raise ValueError("The staged restore object changed during copy.")
   os.link(temporary,final_name,src_dir_fd=parent_fd,dst_dir_fd=parent_fd,follow_symlinks=False)
   os.unlink(temporary,dir_fd=parent_fd)
   temporary=None
   metadata=os.stat(final_name,dir_fd=parent_fd,follow_symlinks=False)
   if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != uid:
    raise PermissionError("The restored file could not be assigned to the requesting user.")
   return str(destination)
  finally:
   if source_fd>=0:
    try: os.close(source_fd)
    except OSError: pass
   if descriptor>=0:
    try: os.close(descriptor)
    except OSError: pass
   if temporary:
    try: os.unlink(temporary,dir_fd=parent_fd)
    except FileNotFoundError: pass
   try: os.close(parent_fd)
   except OSError: pass

 def _merge_file_activity(self,value):
  activity=list(value.get("activity") or []) if isinstance(value,dict) else []
  try:
   own=user_store().query({"category":"FILE_SECURITY","limit":128})
   activity.extend(file_activity_items(own.get("events",[]),128))
  except (OSError,TelemetryError,TypeError,ValueError): pass
  unique={str(item.get("event_id")):item for item in activity if isinstance(item,dict) and item.get("event_id")}
  value["activity"]=sorted(unique.values(),key=lambda item:(str(item.get("occurred_at") or ""),str(item.get("event_id") or "")),reverse=True)[:128]
  return value
 def augment_persistence(self,value):
  import hashlib
  self.persistence.scan()
  for change in self.persistence.recent_changes():
   fingerprint=change["category"]+"|"+change["id"]+"|"+change["change"]+"|"+str(change['observed_at'])
   value.setdefault("recent_events",[]).append({"event_id":"persistence-"+hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:24],"kind":"PERSISTENCE_CHANGE_DETECTED","notification":"ACTION_REQUIRED","occurred_at":stamp(now()),"title":change["title"],"detail":change["detail"],"source":"user-startup-surfaces","category":change["category"]})
  value["recent_events"] = value.get("recent_events",[])[-64:]
  return value
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetApplicationCoverage(self):
  return json.dumps(ApplicationSecurityReads().coverage(),separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetAdministrationState(self):
  return self._application_workflow(self.application_workflows.administration_state)
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s",sender_keyword="sender")
 def OpenAdministration(self,sender=None):
  self._application_actor(sender)
  return self._application_workflow(self.application_workflows.open_administration)
 def _application_actor(self,sender):
  try:
   credentials=self._application_bus.call_blocking("org.freedesktop.DBus","/org/freedesktop/DBus","org.freedesktop.DBus","GetConnectionCredentials","s",(sender,),timeout=2)
   uid=int(credentials["UnixUserID"]); pid=int(credentials["ProcessID"])
   if uid != os.getuid() or pid <= 0: raise ValueError()
   path=Path(f"/proc/{pid}/stat")
   if path.stat().st_uid != uid: raise ValueError()
   value=path.read_text(encoding="utf-8"); start=int(value.rsplit(")",1)[1].split()[19])
   return (uid,pid,start)
  except (OSError,ValueError,KeyError,IndexError,dbus.DBusException):
   raise dbus.DBusException("Application Security caller could not be verified.",name=BUS_NAME+".ApplicationSecurityUnavailable")
 def _application_workflow(self,call):
  try: return json.dumps(call(),separators=(",",":"))
  except (ApplicationReadError,TypeError,ValueError,OverflowError):
   raise dbus.DBusException("Application Security refused the reviewed operation.",name=BUS_NAME+".ApplicationSecurityUnavailable")
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def ListApplicationAccessGrants(self):
  return self._application_workflow(self.application_workflows.grants)
 @dbus.service.method(BUS_NAME,in_signature="hsst",out_signature="s",sender_keyword="sender")
 def PreviewProtectedResource(self,directory,category,label,revision,sender=None):
  actor=self._application_actor(sender)
  return self._application_workflow(lambda:self.application_workflows.preview(actor,"PreviewResourceRegistration","hsst",(directory,str(category),str(label),int(revision))))
 @dbus.service.method(BUS_NAME,in_signature="sast",out_signature="s",sender_keyword="sender")
 def PreviewApplicationGrant(self,path,resources,revision,sender=None):
  actor=self._application_actor(sender)
  return self._application_workflow(lambda:self.application_workflows.preview(actor,"PreviewPolicyChange","sast",(str(path),list(map(str,resources)),int(revision))))
 @dbus.service.method(BUS_NAME,in_signature="sst",out_signature="s",sender_keyword="sender")
 def PreviewApplicationRevocation(self,grant,path,revision,sender=None):
  actor=self._application_actor(sender)
  return self._application_workflow(lambda:self.application_workflows.preview(actor,"PreviewGrantRevocation","sst",(str(grant),str(path),int(revision))))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s",sender_keyword="sender")
 def ApplyApplicationPolicy(self,operation,sender=None):
  actor=self._application_actor(sender)
  return self._application_workflow(lambda:self.application_workflows.operation(actor,str(operation),"ApplyPolicyChange"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s",sender_keyword="sender")
 def GetApplicationOperation(self,operation,sender=None):
  actor=self._application_actor(sender)
  return self._application_workflow(lambda:self.application_workflows.operation(actor,str(operation)))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s",sender_keyword="sender")
 def CancelApplicationOperation(self,operation,sender=None):
  actor=self._application_actor(sender)
  return self._application_workflow(lambda:self.application_workflows.operation(actor,str(operation),"CancelOperation"))
 @dbus.service.method(BUS_NAME,in_signature="hb",out_signature="s",sender_keyword="sender")
 def PrepareApplicationLaunch(self,selected,graphical,sender=None):
  actor=self._application_actor(sender)
  return self._application_workflow(lambda:self.application_workflows.prepare_launch(actor,selected,bool(graphical)))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s",sender_keyword="sender")
 def StartApplicationLaunch(self,reference,sender=None):
  actor=self._application_actor(sender)
  def start():
   process,receipt=self.application_workflows.start_launch(actor,str(reference))
   monitor_safe_open(process,lambda code:self._application_launch_finished(str(reference),code))
   return receipt
  return self._application_workflow(start)
 def _application_launch_finished(self,reference,code):
  # Exit status describes the workload, not protection or malware evidence.
  try:
   record_event(telemetry_event(component="greyward-application-security",source="root-workload-readback",category="APPLICATION_SECURITY",event_type="ISOLATED_LAUNCH_EXIT",action="RUN",outcome="SUCCESS" if code==0 else "UNKNOWN" if code is None else "FAILURE",correlation={"launch_ref":reference},details={"exit_code":code},quality={"source_state":"AVAILABLE" if code is not None else "UNAVAILABLE","attribution":"EXACT","confidence":"EXACT"},retention_class="semantic"),self.usb.telemetry)
  except (OSError,ValueError,TelemetryError): pass
 @dbus.service.method(BUS_NAME,in_signature="ubts",out_signature="s")
 def ListApplications(self,limit,has_revision,revision,after):
  try:
   value=ApplicationSecurityReads().applications(int(limit),bool(has_revision),int(revision),str(after))
  except ApplicationReadError:
   value=unavailable_application_read()
  return json.dumps(value,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def GetApplication(self,installation_ref):
  try:
   value=ApplicationSecurityReads().application(str(installation_ref))
  except ApplicationReadError:
   value=unavailable_application_read()
  return json.dumps(value,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="ubts",out_signature="s")
 def ListProtectedResources(self,limit,has_revision,revision,after):
  try:
   value=ApplicationSecurityReads().resources(int(limit),bool(has_revision),int(revision),str(after))
  except ApplicationReadError:
   value=unavailable_application_read()
  return json.dumps(value,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def GetProtectedResource(self,resource_ref):
  try:
   value=ApplicationSecurityReads().resource(str(resource_ref))
  except ApplicationReadError:
   value=unavailable_application_read()
  return json.dumps(value,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetSummary(self):
  with self._summary_cache_lock:
   current=time.monotonic()
   if self._summary_cache and current-self._summary_cache_at < SUMMARY_CACHE_SECONDS:
    return self._summary_cache
   value=apply_authoritative_posture(self.augment_persistence(self.sensors.augment(self.usb.summary())))
   try: value["clamav"]=clamav_status()
   except Exception as error: value["clamav"]={"engine_version":None,"database_timestamp":None,"database_age_seconds":None,"last_successful_update":None,"update_failure_state":str(error)[:240],"database_version":None,"status":"UNAVAILABLE"}
   encoded=json.dumps(value,sort_keys=True,separators=(",",":")); runtime=Path(os.environ.get("XDG_RUNTIME_DIR","/tmp")); (runtime/"greyward-security-context-summary.json").write_text(encoded,encoding="utf-8"); self._summary_cache=encoded; self._summary_cache_at=current; return encoded
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetShellSummary(self):
  return SecurityContext.shell_sample(self)[0]
 def shell_sample(self):
  # One observation for both projections. The D-Bus method still exports
  # only the bounded shell summary, never the detailed network snapshot.
  try: summary=json.loads(self.GetSummary())
  except Exception: summary=unavailable_summary()
  summary_observed_at=now()
  try: network=network_summary()
  except Exception: network=unavailable_network_summary()
  try:
   clamav=summary.get("clamav") if isinstance(summary,dict) else None
   profile=_profile_call("--read")
   store=user_store()
   digest=build_security_digest(summary,network=network,device_state=summary.get("usb",{}).get("device_state") if isinstance(summary,dict) else None,store=store,now_value=summary_observed_at)
   try: dns=secure_dns_state()
   except Exception: dns={}
   # DNS GetState refreshes its observation after the summary sample. Compare
   # that evidence against completion time without renewing the posture lease.
   value=build_shell_summary(summary,network,clamav,profile,_update_transaction(),now_value=summary_observed_at,security_digest=digest,secure_dns=dns,vpn_now_value=now())
  except Exception:
   # Keep the shell contract callable when an optional provider, state file,
   # or bounded history store is unavailable. The returned projection is
   # explicitly unavailable instead of turning the D-Bus call into a
   # transient transport failure.
   value=build_shell_summary(unavailable_summary(),unavailable_network_summary(),{"status":"UNAVAILABLE"},{"available":False,"profile":None},{},now_value=now(),secure_dns={})
  encoded=json.dumps(value,sort_keys=True,separators=(",",":"))
  _write_shell_summary_cache(encoded)
  return encoded,network
 @dbus.service.signal(BUS_NAME,signature="t")
 def ShellSummaryChanged(self,revision): pass
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetShellPresentation(self):
  view=self.shell_runtime.read()
  view["deliveries"]=self.shell_runtime.router.bindings(view.get("notification_items", []))
  return json.dumps(view,sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def RespondFileNotice(self,payload):
  from .notice_response import respond
  try:
   state=respond(self,payload)
  except (OSError,ValueError,TypeError,KeyError,AttributeError,dbus.DBusException):
   state="UNCONFIRMED"
  finally:
   self.shell_runtime.invalidate_files()
  return json.dumps({"state":state},separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetNotificationPreferences(self):
  return json.dumps(self.shell_runtime.notice_preferences.read(),separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="b",out_signature="s")
 def SetSensorStartNotifications(self,enabled):
  value=self.shell_runtime.notice_preferences.set_sensor_start(bool(enabled))
  self.shell_runtime.invalidate()
  return json.dumps(value,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="ss",out_signature="s")
 def RequestUsbTrust(self,connection_ref,mode):
  return json.dumps(self.shell_runtime.trust(str(connection_ref),str(mode)),separators=(",",":"))
 def start_shell_runtime(self,bus):
  from greyward_security_context.shell_runtime import ShellRuntime
  self.arrival_scanner=ArrivalScanner()
  self.shell_runtime=ShellRuntime(self,bus,active=graphical_session_available())
  if graphical_session_available(): self.arrival_scanner.start()
 def reconcile_history(self):
  # Background ingestion owns root import and bounded legacy finding migration.
  # Historical projections never create/migrate storage or derive findings.
  try:
   store=user_store()
   if not hasattr(self,"_spool_checkpoints"): self._spool_checkpoints={}
   imported=import_root_spool(store,checkpoints=self._spool_checkpoints)
   migration=store.reconcile_findings()
   for path in (INBOUND_SPOOL_PATH,FLOW_SPOOL_PATH):
    import_root_spool(store,path,checkpoints=self._spool_checkpoints)
   store.reconcile_network_verdicts()
   if time.monotonic()-getattr(self,"_network_deduplicated_at",0) >= 10:
    store.reconcile_network_duplicates(running_opensnitch_activity(),match_opensnitch)
    self._network_deduplicated_at=time.monotonic()
   try: local=local_activity.migrate(store)
   except (TelemetryError,OSError,ValueError): local={"complete":False,"state":"UNAVAILABLE"}
   return {"state":"AVAILABLE","import":imported,"migration":migration,"local_activity":local}
  except (TelemetryError,OSError):
   return {"state":"UNAVAILABLE","reason":"Telemetry reconciliation is unavailable."}
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetLocalActivity(self):
  try: value=local_activity.read()
  except (TelemetryError,OSError,ValueError,sqlite3.Error): value={"schema":local_activity.SCHEMA,"state":"UNAVAILABLE","items":None}
  return json.dumps(value,sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def RecordLocalActivity(self,payload):
  # Presentation-only metadata; never a root event, policy result or finding.
  try: value=local_activity.record(str(payload))
  except (TelemetryError,OSError,ValueError,TypeError,sqlite3.Error): value={"schema":local_activity.SCHEMA,"state":"UNAVAILABLE","items":None}
  return json.dumps(value,sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def ClearLocalActivity(self):
  try: value=local_activity.clear()
  except (TelemetryError,OSError,ValueError,sqlite3.Error): value={"schema":local_activity.SCHEMA,"state":"UNAVAILABLE","items":None}
  return json.dumps(value,sort_keys=True,separators=(",",":"))
 @dbus.service.signal(BUS_NAME,signature="t")
 def PrivacyCapsuleChanged(self,revision): pass
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetPrivacyCapsule(self):
  return json.dumps(self.privacy_snapshot(),sort_keys=True,separators=(",",":"))
 def privacy_snapshot(self,usb_sample=None):
  self.refresh_privacy_capsule(usb_sample)
  with self._capsule_lock:
   return self.privacy_capsule.snapshot()
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def ClearClipboard(self,event_id):
  with self._capsule_lock: snapshot=self.privacy_capsule.snapshot()
  current=next((item for item in snapshot.get("signals",[]) if item.get("signal_id")=="clipboard" and item.get("state")=="ACTIVE"),None)
  if current is None or (event_id and str(event_id)!=str(current.get("event_id"))):
   return json.dumps({"ok":False,"state":"STALE","detail":"The sensitive clipboard event is no longer current."},separators=(",",":"))
  if shutil.which("wl-copy") is None:
   return json.dumps({"ok":False,"state":"UNAVAILABLE","detail":"The Wayland clipboard action is unavailable."},separators=(",",":"))
  try: result=subprocess.run(["wl-copy","--clear"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=4,check=False)
  except (OSError,subprocess.SubprocessError): result=None
  if result is None or result.returncode != 0:
   return json.dumps({"ok":False,"state":"FAILED","detail":"The clipboard could not be cleared."},separators=(",",":"))
  self.clipboard_category=None; self.clipboard_observed_at=now(); self.refresh_privacy_capsule()
  return json.dumps({"ok":True,"state":"CLEARED","detail":"Clipboard cleared."},separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetClamAvStatus(self):
  try: value=clamav_status()
  except Exception as error: value={"engine_version":None,"database_timestamp":None,"database_age_seconds":None,"last_successful_update":None,"update_failure_state":str(error)[:240],"database_version":None,"status":"UNAVAILABLE"}
  return json.dumps(value,sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetWeeklySummary(self):
  value=self.augment_persistence(self.sensors.augment(self.usb.summary()))
  return json.dumps(weekly_summary(value.get("recent_events",[])),sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def Refresh(self):
  self._invalidate_caches()
  return self.GetSummary()
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetNetworkProtection(self):
  value=network_summary(); value["secure_dns"]=secure_dns_state(); return json.dumps(value,sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s",async_callbacks=("reply","error"))
 def GetBehavioralIntelligence(self,payload,reply,error):
  unavailable=json.dumps({"schema":"greyward.intelligence/v1","sensor":{"state":"UNAVAILABLE"},"events":[],"incidents":[]})
  try:
   filters=json.loads(payload or '{}')
   if not isinstance(filters,dict) or len(payload)>4096: raise ValueError()
  except (ValueError,TypeError): reply(unavailable); return
  if not hasattr(self,'_intelligence_slots'): self._intelligence_slots=threading.BoundedSemaphore(2)
  if not self._intelligence_slots.acquire(blocking=False): reply(unavailable); return
  def collect():
   def receipt(path):
    bus=dbus.SystemBus(private=True,mainloop=dbus.mainloop.NULL_MAIN_LOOP)
    bus.set_exit_on_disconnect(False)
    try:
     name='systems.mantis.greyward.ClamAvScan1'
     proxy=dbus.Interface(bus.get_object(name,'/systems/mantis/greyward/ClamAvScan1',introspect=False),name)
     return str(proxy.GetFileScanInfo(path,timeout=4))
    finally: bus.close()
   try:
    evidence=intelligence_client.review_file(filters,receipt)
    result=json.dumps(self.shell_runtime.reviews.annotate(evidence),separators=(',',':'))
   except Exception: result=unavailable
   finally: self._intelligence_slots.release()
   GLib.idle_add(reply,result)
  threading.Thread(target=collect,daemon=True).start()
 @dbus.service.method(BUS_NAME,in_signature="ss",out_signature="s",sender_keyword="sender",async_callbacks=("reply","error"))
 def ReviewBehavioralIncident(self,case_id,revision,reply,error,sender=None):
  # This is an acknowledgement only. No write method on the privileged sensor.
  def respond(state):
   reply(json.dumps({"state":state},separators=(",",":")))
  if not (re.fullmatch('incident-[0-9a-f]{24}',case_id) and re.fullmatch('[0-9a-f]{32}',revision)):
   respond('INVALID'); return
  try:
   uid,pid,start=self._application_actor(sender)
   if not os.path.samefile(f'/proc/{pid}/exe','/usr/bin/greyward-security-center'):
    respond('REFUSED'); return
  except (OSError,dbus.DBusException):
   respond('REFUSED'); return
  if not hasattr(self,'_intelligence_slots'): self._intelligence_slots=threading.BoundedSemaphore(2)
  if not self._intelligence_slots.acquire(blocking=False): respond('BUSY'); return
  def finish(evidence):
   try: state=self.shell_runtime.mark_reviewed(str(case_id),str(revision),evidence)
   except Exception: state='UNAVAILABLE'
   finally: self._intelligence_slots.release()
   respond(state)
   return False
  def verify():
   # The sensor derives the owner from the caller, never from the webview.
   try: evidence=intelligence_client.snapshot({'incident_id':str(case_id),'limit':1})
   except Exception: evidence={}
   GLib.idle_add(finish,evidence)
  threading.Thread(target=verify,daemon=True).start()
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetThreatProtection(self):
  value=network_summary()
  threat=value.get("threat_intel") if isinstance(value,dict) else None
  if not isinstance(threat,dict): threat={"enabled":False,"provider":"feodo-recommended","state":"ERROR","indicator_count":0,"recent_blocked_connections":[],"exceptions":[]}
  return json.dumps(threat,sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s",async_callbacks=("reply","error"))
 def SetThreatProtectionEnabled(self,payload,reply,error):
  self._network_policy_async("SetThreatIntelEnabled",payload,reply)
 @dbus.service.method(BUS_NAME,in_signature="tu",out_signature="s")
 def GetNetworkActivity(self,since_sequence,limit):
  return json.dumps(unified_network_activity(since_sequence,limit),sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def GetSecurityCenterDigest(self,payload):
  try: options=json.loads(payload) if isinstance(payload,str) and payload else {}
  except json.JSONDecodeError: options={}
  summary=json.loads(self.GetSummary()); network=network_summary(); devices=self.usb.device_overview()
  store=user_store()
  return json.dumps(build_security_digest(summary,network=network,device_state=devices,store=store,now_value=now()),sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def GetNetworkHistory(self,payload):
  try:
   filters=json.loads(payload) if isinstance(payload,str) else payload
   if not isinstance(filters,dict): raise TelemetryError("Network history query must be an object.")
   filters.update({"category":"NETWORK","limit":min(int(filters.get("limit",128)),256)})
   store=user_store()
   result=store.query(filters,read_only=True)
   selected=[_with_network_location(event) for event in result.get("events",[]) if isinstance(event,dict)]
   context=[];partial=False
   if selected:
    times=[event_time(event.get("occurred_at")) for event in selected]
    times=[v for v in times if v is not None]
    if times:
     window={"category":"NETWORK","limit":512,"from":dt.datetime.fromtimestamp(min(times)-60,dt.timezone.utc).isoformat().replace('+00:00','Z'),"to":dt.datetime.fromtimestamp(max(times),dt.timezone.utc).isoformat().replace('+00:00','Z')}
     observed=store.query(window,read_only=True);context=observed.get("events",[]);partial=bool(observed.get("truncated"))
   result["events"]=assess_network(selected,observations=context,context_partial=partial)
   return json.dumps(result,sort_keys=True,separators=(",",":"))
  except (TelemetryError,TypeError,ValueError,json.JSONDecodeError) as error:
   return json.dumps({"schema":QUERY_SCHEMA,"events":[],"truncated":False,"source_state":{"state":"UNAVAILABLE","reason":str(error)[:160]}},separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetDeviceOverview(self):
  # Explicit reviews must not reuse a pre-unplug snapshot.
  self.usb.invalidate_devices()
  state=self.usb.device_overview()
  state["summary"]=device_summary(state,now())
  return json.dumps(state,sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def GetCapabilityHistory(self,payload):
  try:
   filters=json.loads(payload) if isinstance(payload,str) else payload
   if not isinstance(filters,dict): raise TelemetryError("Capability history query must be an object.")
   filters["limit"]=min(int(filters.get("limit",64)),128)
   if filters.get("capability"):
    filters["component"]=str(filters.pop("capability"))[:96]
   store=user_store(); return json.dumps(store.query(filters,read_only=True),sort_keys=True,separators=(",",":"))
  except (TelemetryError,TypeError,ValueError,json.JSONDecodeError) as error:
   return json.dumps({"schema":QUERY_SCHEMA,"events":[],"truncated":False,"source_state":{"state":"UNAVAILABLE","reason":str(error)[:160]}},separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def QueryTelemetry(self,payload):
  return json.dumps(telemetry_query(payload),sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetHistoryEvidence(self):
  return json.dumps(history_evidence(recent=True),sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def GetRelatedTelemetry(self,payload):
  return json.dumps(telemetry_related(payload),sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def StartScan(self,payload):
  try:
   request=json.loads(payload) if isinstance(payload,str) else payload
   if not isinstance(request,dict): raise ValueError("Scan request must be an object.")
   mode=str(request.get("mode") or "").upper()
   proxy=dbus.Interface(dbus.SystemBus().get_object("systems.mantis.greyward.ClamAvScan1","/systems/mantis/greyward/ClamAvScan1"),"systems.mantis.greyward.ClamAvScan1")
   return proxy.StartScan(json.dumps(request,separators=(",",":")),timeout=FILE_SECURITY_DBUS_TIMEOUT)
  except (ValueError,TypeError,json.JSONDecodeError,PermissionError,RuntimeError,dbus.DBusException,TelemetryError) as error:
   return json.dumps({"state":"FAILED","detail":str(error)[:320]},separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def GetFileScanInfo(self,path):
  try:
   proxy=dbus.Interface(dbus.SystemBus().get_object("systems.mantis.greyward.ClamAvScan1","/systems/mantis/greyward/ClamAvScan1"),"systems.mantis.greyward.ClamAvScan1")
   return proxy.GetFileScanInfo(path,timeout=FILE_SECURITY_DBUS_TIMEOUT)
  except (dbus.DBusException,OSError,ValueError,TelemetryError):
   return json.dumps({"state":"UNAVAILABLE","validity":"UNKNOWN","detail":"Scan information is unavailable."},separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def GetScanStatus(self,operation_id):
  try:
   proxy=dbus.Interface(dbus.SystemBus().get_object("systems.mantis.greyward.ClamAvScan1","/systems/mantis/greyward/ClamAvScan1"),"systems.mantis.greyward.ClamAvScan1")
   return proxy.GetScanStatus(operation_id,timeout=FILE_SECURITY_DBUS_TIMEOUT)
  except dbus.DBusException:
   return json.dumps({"state":"UNAVAILABLE","detail":"Scan history is unavailable."},sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def CancelScan(self,operation_id):
  try:
   proxy=dbus.Interface(dbus.SystemBus().get_object("systems.mantis.greyward.ClamAvScan1","/systems/mantis/greyward/ClamAvScan1"),"systems.mantis.greyward.ClamAvScan1")
   return proxy.CancelScan(operation_id,timeout=FILE_SECURITY_DBUS_TIMEOUT)
  except dbus.DBusException:
   return json.dumps({"state":"UNAVAILABLE","detail":"Scan cancellation is unavailable."},sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def ListFileDetections(self,payload):
  try:
   request=json.loads(payload) if isinstance(payload,str) and payload else {}
   if not isinstance(request,dict): raise ValueError("Detection query must be an object.")
   try:
    proxy=dbus.Interface(dbus.SystemBus().get_object("systems.mantis.greyward.ClamAvScan1","/systems/mantis/greyward/ClamAvScan1"),"systems.mantis.greyward.ClamAvScan1")
    return proxy.ListFileDetections(json.dumps(request,separators=(",",":")),timeout=FILE_SECURITY_DBUS_TIMEOUT)
   except dbus.DBusException:
    return json.dumps({"schema":"greyward.file-security.detections/v1","state":"UNAVAILABLE","detections":[]})
  except (ValueError,TypeError,json.JSONDecodeError,TelemetryError) as error:
   return json.dumps({"schema":"greyward.file-security.detections/v1","state":"UNAVAILABLE","detections":[],"detail":str(error)[:240]},separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetFileSecuritySummary(self):
  try:
   try:
    proxy=dbus.Interface(dbus.SystemBus().get_object("systems.mantis.greyward.ClamAvScan1","/systems/mantis/greyward/ClamAvScan1"),"systems.mantis.greyward.ClamAvScan1")
    value=json.loads(str(proxy.GetFileSecuritySummary(timeout=FILE_SECURITY_DBUS_TIMEOUT)))
    if isinstance(value.get("clamav"),dict):
     value["clamav"]=with_update_health(value["clamav"])
    value["arrival_scanning"]=self.arrival_scanner.snapshot()
    return json.dumps(self._merge_file_activity(value),sort_keys=True,separators=(",",":"))
   except dbus.DBusException:
    # Session activity is useful context but cannot attest to system scan results.
    return json.dumps(self._merge_file_activity({"schema":"greyward.file-security/v1","state":"UNAVAILABLE",
     "detections_state":"UNAVAILABLE","active_scan":None,"latest_scan":None,"detections":[],
     "clamav":clamav_status()}),sort_keys=True,separators=(",",":"))
  except (TelemetryError,OSError,TypeError,ValueError,json.JSONDecodeError) as error:
   return json.dumps({"schema":"greyward.file-security/v1","state":"UNAVAILABLE","active_scan":None,"latest_scan":None,"detections":[],"detail":str(error)[:240]},separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def ReviewDetection(self,payload):
  try:
   proxy=dbus.Interface(dbus.SystemBus().get_object("systems.mantis.greyward.ClamAvScan1","/systems/mantis/greyward/ClamAvScan1"),"systems.mantis.greyward.ClamAvScan1")
   return proxy.ReviewDetection(payload,timeout=FILE_SECURITY_DBUS_TIMEOUT)
  except dbus.DBusException:
   return json.dumps({"state":"UNAVAILABLE"})
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def QuarantineDetection(self,detection_id):
  try:
   proxy=dbus.Interface(dbus.SystemBus().get_object("systems.mantis.greyward.ClamAvScan1","/systems/mantis/greyward/ClamAvScan1"),"systems.mantis.greyward.ClamAvScan1")
   pending=json.loads(str(proxy.QuarantineDetection(detection_id,timeout=FILE_SECURITY_DBUS_TIMEOUT)))
   if pending.get("state")!="QUARANTINE_PENDING": return json.dumps(pending,separators=(",",":"))
   try:
    self._remove_quarantine_source(pending)
   except (OSError,ValueError,PermissionError) as error:
    return proxy.FailQuarantine(detection_id,str(error)[:320],timeout=FILE_SECURITY_DBUS_TIMEOUT)
   return proxy.CompleteQuarantine(detection_id,timeout=FILE_SECURITY_DBUS_TIMEOUT)
  except (OSError,ValueError,PermissionError,TelemetryError,dbus.DBusException,TypeError,json.JSONDecodeError) as error:
   return json.dumps({"state":"QUARANTINE_FAILED","detail":str(error)[:320]},separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def RestoreDetection(self,payload):
  try:
   request=json.loads(payload) if isinstance(payload,str) else payload
   if not isinstance(request,dict) or not request.get("detection_id"): raise ValueError("A detection ID is required.")
   proxy=dbus.Interface(dbus.SystemBus().get_object("systems.mantis.greyward.ClamAvScan1","/systems/mantis/greyward/ClamAvScan1"),"systems.mantis.greyward.ClamAvScan1")
   detection_id=str(request["detection_id"]); pending=json.loads(str(proxy.RestoreDetection(detection_id,str(request.get("destination") or ""),timeout=FILE_SECURITY_DBUS_TIMEOUT)))
   if pending.get("state")!="RESTORE_PENDING": return json.dumps(pending,separators=(",",":"))
   try:
    destination=self._create_restore_copy(pending)
   except (OSError,ValueError,PermissionError) as error:
    return proxy.FailRestore(detection_id,str(error)[:320],timeout=FILE_SECURITY_DBUS_TIMEOUT)
   return proxy.CompleteRestore(detection_id,destination,timeout=FILE_SECURITY_DBUS_TIMEOUT)
  except (OSError,ValueError,TypeError,json.JSONDecodeError,PermissionError,TelemetryError,dbus.DBusException) as error:
   return json.dumps({"state":"RESTORE_FAILED","detail":str(error)[:320]},separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def DeleteDetection(self,detection_id):
  try:
   proxy=dbus.Interface(dbus.SystemBus().get_object("systems.mantis.greyward.ClamAvScan1","/systems/mantis/greyward/ClamAvScan1"),"systems.mantis.greyward.ClamAvScan1")
   return proxy.DeleteDetection(detection_id,timeout=FILE_SECURITY_DBUS_TIMEOUT)
  except (OSError,ValueError,PermissionError,TelemetryError,dbus.DBusException) as error:
   return json.dumps({"state":"DELETE_FAILED","detail":str(error)[:320]},separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetPrivacyConnections(self):
  from greyward_security_context.privacy_connections import activity, temporary_address
  dns=secure_dns_state()
  summary=activity(network_summary(),now())
  summary["country"]=_secure_dns_call("GetCountryRefresh")
  summary["temporary"]=temporary_address(dns.get("link"))
  summary["resolver"]=dns.get("provider")
  summary["transport"]=dns.get("effective_transport")
  return json.dumps(summary,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s",async_callbacks=("reply","error"))
 def SetCountryRefresh(self,selection,reply,error):
  self._network_policy_async("SetCountryRefresh",selection,reply)
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def GetSecureDnsState(self): return json.dumps(secure_dns_state(),sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s",async_callbacks=("reply","error"))
 def SetSecureDnsMode(self,mode,reply,error):
  self._network_policy_async("SetMode",mode,reply)
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s",async_callbacks=("reply","error"))
 def SetSecureDnsProvider(self,provider,reply,error):
  self._network_policy_async("SetProvider",provider,reply)
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def RetrySecureDns(self): return json.dumps(_secure_dns_call("RetrySecureDns") or {"ok":False,"state":"UNAVAILABLE","detail":"Secure DNS policy service is unavailable."},sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def SetPrivacyProfile(self,profile):
  target=str(profile or "").strip().upper()
  if target not in {"STANDARD","PRIVATE","TRAVEL"}:
   return json.dumps({"ok":False,"state":"INVALID","profile":None,"detail":"Only Standard, Private, or Travel profiles are supported."},separators=(",",":"))
  value=_profile_call("--set",target)
  if value.get("ok") is True and str(value.get("profile") or "").upper()==target: self._invalidate_caches()
  return json.dumps(value,sort_keys=True,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def NetworkRulesList(self,payload):
  result=_network_rules_call("GetRules",str(payload))
  if result.get("ok") and result.get("provider")=="application":
   try: result["installed_applications"]=installed_catalog()
   except Exception: result["installed_applications"]={"items":[],"total":0,"unavailable":True}
  return json.dumps(result,separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def NetworkRulesPreview(self,payload):
  return json.dumps(_network_rules_call("Preview",str(payload)),separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def NetworkRulesCancel(self,payload):
  return json.dumps(_network_rules_call("Cancel",str(payload)),separators=(",",":"))
 def _network_policy_async(self,member,payload,reply):
  if not NETWORK_RULES_SLOTS.acquire(blocking=False):
   reply(json.dumps({"ok":False,"state":"BUSY","detail":"Another network review is in progress."}))
   return
  def work():
   try:
    if member in ("SetMode","SetProvider","SetCountryRefresh"):
     bus=dbus.SystemBus(private=True,mainloop=dbus.mainloop.NULL_MAIN_LOOP)
     bus.set_exit_on_disconnect(False)
     try:
      proxy=bus.get_object(SECURE_DNS_BUS,SECURE_DNS_OBJECT,introspect=False)
      result=json.loads(str(proxy.get_dbus_method(member,SECURE_DNS_INTERFACE)(str(payload),timeout=120)))
     finally: bus.close()
    else: result=_network_rules_call(member,str(payload),120)
   except Exception:
    result={"ok":False,"state":"UNAVAILABLE","detail":"The network policy operation did not complete."}
   finally: NETWORK_RULES_SLOTS.release()
   def finish():
    if result.get("ok") is True: self._invalidate_caches()
    reply(json.dumps(result,separators=(",",":")))
    return False
   GLib.idle_add(finish)
  threading.Thread(target=work,daemon=True).start()
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s",async_callbacks=("reply","error"))
 def NetworkRulesApply(self,payload,reply,error):
  self._network_policy_async("Apply",payload,reply)
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s",async_callbacks=("reply","error"))
 def NetworkSetRule(self,payload,reply,error):
  self._network_policy_async("SetRule",payload,reply)
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s",async_callbacks=("reply","error"))
 def NetworkSetThreatException(self,payload,reply,error):
  self._network_policy_async("SetThreatException",payload,reply)
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s",async_callbacks=("reply","error"))
 def NetworkRemoveRule(self,rule_id,reply,error):
  self._network_policy_async("RemoveRule",rule_id,reply)
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def NetworkPromptDecision(self,payload):
  return json.dumps({"ok":False,"state":"DEFERRED","detail":"Interactive OpenSnitch decisions are not enabled until the end-to-end prompt lifecycle is validated."},separators=(",",":"))
 @dbus.service.method(BUS_NAME,in_signature="",out_signature="s")
 def ListUsbDevices(self):
  devices,error=self.usb.devices(); safe=[]
  for item in devices:
   value=dict(item); value.pop("identity_metadata",None); safe.append(value)
  return json.dumps({"schema":SCHEMA,"devices":safe,"error":error},sort_keys=True,separators=(",",":"))
 def _safe_open_event(self,event_id,title,detail,file_ref=None,outcome="SUCCESS"):
  self.usb.events=[event for event in self.usb.events if event["event_id"]!=event_id]
  event={"event_id":event_id,"kind":"SAFE_OPEN_RESULT","notification":"HISTORY_ONLY","occurred_at":stamp(now()),"title":title,"detail":detail[:320],"source":"safe-open/application-guard"}
  if file_ref: event["file_ref"]=file_ref
  self.usb.events.append(event)
  self._record_file_security_event("SAFE_OPEN_RESULT", "OPEN", outcome, file_ref, {"message":detail[:320]})
 def _record_file_security_event(self,event_type,action,outcome,file_ref=None,details=None):
  record_event(telemetry_event(component="greyward-file-security",source="security-context",category="FILE_SECURITY",event_type=event_type,action=action,outcome=outcome,severity="NOTICE" if outcome in {"SUCCESS","STARTED"} else "ERROR",assessment="NOTEWORTHY" if outcome in {"SUCCESS","STARTED"} else "FAILED",correlation={"file_ref":file_ref} if file_ref else {},details={"result":outcome,**(details or {})},quality={"source_state":"AVAILABLE","attribution":"EXACT","confidence":"EXACT"},retention_class="semantic"),self.usb.telemetry)
 def _safe_open_finished(self,event_id,code):
  entry=self.safe_open_processes.pop(event_id,None)
  file_ref=entry[1] if entry else None
  outcome="SUCCESS" if code == 0 else "UNKNOWN" if code is None else "FAILURE"
  title="Safe Open context exited" if outcome == "SUCCESS" else "Safe Open context failed"
  detail="The disposable restricted context exited and its temporary namespace was cleaned up." if outcome == "SUCCESS" else "The disposable restricted context exited without opening the file successfully."
  if code is None:
   title="Safe Open result unavailable"
   detail="The workload outcome could not be read. No successful exit or cancellation is assumed."
  self._safe_open_event(event_id,title,detail,file_ref,outcome)
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s",sender_keyword="sender")
 def SafeOpen(self,path,sender=None):
  try:
   process,selected=launch_safe_open(path,workflows=self.application_workflows,actor=self._application_actor(sender))
  except SafeOpenError as error:
   ref=_file_ref(Path(path).expanduser()) if isinstance(path,str) and len(path)<=4096 and "\0" not in path else None
   event_id="safe-open-failed-"+uuid.uuid4().hex
   self._safe_open_event(event_id,"Safe Open refused",redact_error(error),ref,outcome="FAILURE")
   return json.dumps({"ok":False,"state":"FAILED","detail":redact_error(error)},separators=(",",":"))
  ref=_file_ref(selected)
  event_id="safe-open-"+uuid.uuid4().hex
  self.safe_open_processes[event_id]=(process,ref)
  self._safe_open_event(event_id,"Safe Open starting","Safe Open is preparing a disposable restricted context. Its result will be recorded when it exits.",ref,outcome="STARTED")
  monitor_safe_open(process,lambda code:self._safe_open_finished(event_id,code))
  return json.dumps({"ok":True,"state":"LAUNCHED","detail":"Application Guard established selected-file isolation with a private display and no network. Session protection remains separately reported."},separators=(",",":"))
 def scan_high_risk_path(self,path):
  try:
   if not permitted(path, os.getuid()): return {"state":"ERROR","detail":"Only regular files owned by your user can be scanned."}
   proxy=dbus.Interface(dbus.SystemBus().get_object("systems.mantis.greyward.ClamAvScan1","/systems/mantis/greyward/ClamAvScan1"),"systems.mantis.greyward.ClamAvScan1")
   return json.loads(proxy.ScanPath(path,timeout=FILE_SECURITY_DBUS_TIMEOUT))
  except FileNotFoundError: return {"state":"SOURCE_REMOVED","detail":"The scan source was removed before scanning began."}
  except dbus.DBusException: return {"state":"UNAVAILABLE","detail":"ClamAV scanning is unavailable."}
 @dbus.service.method(BUS_NAME,in_signature="s",out_signature="s")
 def ScanHighRiskPath(self,path):
  value=self.scan_high_risk_path(path)
  self.usb.record_scan(value,_file_ref(Path(path).resolve()),scan_context(path))
  if hasattr(self,"shell_runtime"): self.shell_runtime.invalidate()
  return json.dumps(value,separators=(",",":"))
def main():
 # Required before observers/collectors create threads using GLib D-Bus.
 dbus.mainloop.glib.threads_init()
 dbus.mainloop.glib.DBusGMainLoop(set_as_default=True); bus=dbus.SessionBus(); name=dbus.service.BusName(BUS_NAME,bus=bus); service=SecurityContext(bus,UsbContext(),SensorContext()); service.start_shell_runtime(bus); GLib.MainLoop().run()
if __name__=="__main__": main()
