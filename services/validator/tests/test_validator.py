"""Validator unit tests: completion rules, attribution, credentials, resets and the APIs, with fake services.

Run inside the validator image: python -m unittest discover -s tests -v
"""
from __future__ import annotations

import io
import json
import os
import tempfile
import time
import unittest
from email.message import Message
from pathlib import Path

from nexalink_common.httpd import HTTPError, Request

from validator import api, rules
from validator.clients import ServiceError
from validator.config import Settings
from validator.manifests import ManifestError, check_operation_named, load_labs, parse, values_from_elsewhere
from validator.redismon import parse_args, parse_line
from validator.service import LabService
from validator.store import Store

APP, CORP, CTRL, INET = "172.31.92", "172.31.93", "172.31.94", "203.0.113"
HOOKS_CORP = f"{CORP}.102"      # hooks is worker 2 (octet 102)
IMPORTS_CORP = f"{CORP}.103"


def manifest(lab_id, number, code, worker, ops, values, completion, **extra):
    data = {"id": lab_id, "number": number, "code": code, "title": f"title {code}", "engine": {"worker": worker},
            "application": {"operations": ops}, "values": values, "completion": completion}
    data.update(extra)
    return parse(data, lab_id)


def fixture_labs():
    return [
        manifest("bas-01", 1, "BAS-01", "hooks", ["webhooks.test"],
                 [{"name": "secret", "kind": "token", "seed": ["hooks:hooks.console.delivery_signing_secret"]}],
                 {"type": "value-disclosure", "value": "secret"}),
        manifest("bas-02", 2, "BAS-02", "imports", ["connectors.schema_import"], [],
                 {"type": "target-event", "target": "admin", "event": "workspace.plan_changed",
                  "object": "larkspur-sandbox", "match": {"plan": ["enterprise"]}},
                 reset={"objects": ["admin:workspace.larkspur-sandbox"], "web_datasets": ["workspaces"]}),
        manifest("bas-03", 3, "BAS-03", "previews", ["monitors.create", "monitors.check"],
                 [{"name": "port", "kind": "port", "range": [8000, 8999], "seed": ["ledger:ledger.port.reconcile"]}],
                 {"type": "target-event", "ops": ["monitors.check"], "target": "ledger", "event": "ledger.hit",
                  "object": "reconcile", "match": {"port": ["{port}"]}}),
        manifest("hdr-01", 4, "HDR-01", "feeds", ["referrers.fetch_title"], [], {"type": "callback"}),
        manifest("bld-01", 5, "BLD-01", "connectors", ["monitors.keyword"],
                 [{"name": "key", "kind": "blind", "seed": ["corpsim:corpsim.ci.deploy_token"]}],
                 {"type": "blind-use", "value": "key", "target": "corpsim", "event": "ci.connected",
                  "match": {"token": ["{key}"]}, "oracle": {"target": "corpsim", "event": "ci.settings_read"}}),
        manifest("cld-02", 6, "CLD-02", "media", ["imports.json"], [],
                 {"type": "credential-use"}, cloud={"bucket": "nexalink-imports-backups", "key": "db/dump.sql"}),
        manifest("rins-03", 7, "REST-INS-03", "export", ["api.v1.sync_sources"],
                 [{"name": "pw", "kind": "token", "seed": ["cache-acl:sync", "export:imports.file.sync_redis_password"]},
                  {"name": "key", "kind": "token", "seed": ["cache:nexalink.vault.larkspur.export_key"]}],
                 {"type": "value-disclosure", "value": "key"}, web_modes=["rest.sync.typed"],
                 reset={"cache_keys": ["nexalink.flags.x"]}),
        manifest("sch-02", 8, "SCH-02", "previews", ["sync.source_preview"], [],
                 {"type": "target-event", "target": "cache", "event": "redis.key_set",
                  "object": "nexalink.flags.larkspur.retention_override", "match": {"value": ["1", "true", "on"]}}),
    ]


class FakeHttp:
    def __init__(self, name):
        self.name = name
        self.calls: list[tuple[str, str, dict | None]] = []
        self.info = {"slots": [], "labs": {}}
        self.fail = False
        self.found = False

    def get(self, path, timeout=None):
        self.calls.append(("GET", path, None))
        if self.fail:
            raise ServiceError(f"{self.name} unreachable")
        if path == "/internal/info":
            return {"modes": {}, "datasets": []}
        return self.info

    def post(self, path, body=None, timeout=None):
        self.calls.append(("POST", path, body))
        if self.fail:
            raise ServiceError(f"{self.name} unreachable")
        if path.endswith("/reset") and "/labs/" in path:
            return {"ok": True, "mode": body.get("mode")}
        if path == "/v1/contains":
            return {"found": self.found}
        return {"ok": True}


class FakeRedis:
    def __init__(self):
        self.cmds: list[tuple] = []
        self.data: dict[str, str] = {}

    def commands(self, *cmds):
        self.cmds.extend(cmds)
        out = []
        for c in cmds:
            if c[0] == "SET":
                self.data[c[1]] = c[2]
                out.append("OK")
            elif c[0] == "GET":
                out.append(self.data.get(c[1]))
            elif c[0] == "DEL":
                for k in c[1:]:
                    self.data.pop(k, None)
                out.append(1)
            else:
                out.append("OK")
        return out


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.settings = Settings(database=os.path.join(self.tmp.name, "v.db"), observer_token="obs",
                                 academy_token="aca", target_token="tgt", control_keys={})
        self.clock = Clock()
        self.http: dict[str, FakeHttp] = {}

        def factory(base, header, key):
            fake = FakeHttp(base)
            self.http[base] = fake
            return fake

        self.redis = FakeRedis()
        self.store = Store(self.settings.database)
        self.svc = LabService(self.settings, self.store, fixture_labs() + self.extra_labs(), clock=self.clock,
                              http_factory=factory, redis=self.redis)

    def extra_labs(self):
        return []

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def worker(self, name):
        return self.svc.workers[name]

    def state(self, lab_id):
        return self.store.get(lab_id)

    def value(self, lab_id, name):
        return self.state(lab_id)["vals"][name]

    def job(self, worker, op, lab, mode="vulnerable", inputs=None, job_id="j1"):
        self.svc.observe({"kind": "job.start", "worker": worker, "job_id": job_id, "lab": lab, "op": op, "mode": mode,
                          "trigger": "interactive", "started_at": self.clock.now, "inputs": inputs or {}})
        return job_id

    def end(self, worker, job_id, ok=True, kind=None, at=None):
        self.svc.observe({"kind": "job.end", "worker": worker, "job_id": job_id, "ended_at": at or self.clock.now + 0.5,
                          "ok": ok, "error_kind": kind})

    def output(self, worker, job_id, text):
        self.svc.observe({"kind": "output", "worker": worker, "job_id": job_id, "text": text})


class ValueDisclosure(Base):
    def test_value_in_output_of_vulnerable_job_solves(self):
        secret = self.value("bas-01", "secret")
        j = self.job("hooks", "webhooks.test", "bas-01", inputs={"url": "http://127.0.0.1:8001/"})
        self.svc.observe({"kind": "fetch", "worker": "hooks", "job_id": j, "url": "http://127.0.0.1:8001/",
                          "connected": "127.0.0.1", "port": 8001, "status": 200})
        self.output("hooks", j, json.dumps({"result": {"body": f"signing secret: {secret}"}}))
        self.end("hooks", j)
        st = self.state("bas-01")
        self.assertTrue(st["solved"])
        self.assertIn("127.0.0.1:8001", st["evidence"])
        self.assertEqual(self.svc.solves(0)["solves"][0]["code"], "BAS-01")

    def test_value_split_across_lines_still_counts(self):
        secret = self.value("bas-01", "secret")
        j = self.job("hooks", "webhooks.test", "bas-01")
        self.output("hooks", j, secret[:7] + "\n " + secret[7:])
        self.assertTrue(self.state("bas-01")["solved"])

    def test_value_the_learner_supplied_does_not_count(self):
        secret = self.value("bas-01", "secret")
        j = self.job("hooks", "webhooks.test", "bas-01", inputs={"url": f"http://x/?{secret}"})
        self.output("hooks", j, secret)
        self.end("hooks", j)
        self.assertFalse(self.state("bas-01")["solved"])
        self.assertIn("your own input", self.svc.lab_view(self.svc.lab("bas-01"), detail=True)["activity"][-1]["summary"])

    def test_value_in_an_exploit_file_does_not_count(self):
        self.svc.outside.found = True
        j = self.job("hooks", "webhooks.test", "bas-01")
        self.output("hooks", j, self.value("bas-01", "secret"))
        self.assertFalse(self.state("bas-01")["solved"])

    def test_outside_unreachable_does_not_solve(self):
        self.svc.outside.fail = True
        j = self.job("hooks", "webhooks.test", "bas-01")
        self.output("hooks", j, self.value("bas-01", "secret"))
        self.assertFalse(self.state("bas-01")["solved"])

    def test_secure_job_never_solves_and_counts_blocked(self):
        j = self.job("hooks", "webhooks.test", "bas-01", mode="secure", inputs={"url": "http://127.0.0.1:8001/"})
        self.output("hooks", j, self.value("bas-01", "secret"))
        self.end("hooks", j, ok=False, kind="refused")
        st = self.state("bas-01")
        self.assertFalse(st["solved"])
        self.assertEqual(st["blocked"], 1)
        act = self.svc.lab_view(self.svc.lab("bas-01"), detail=True)["activity"][0]
        self.assertEqual(act["outcome"], "blocked")
        self.assertIn("http://127.0.0.1:8001/", act["summary"])

    def test_op_of_another_lab_is_not_accepted(self):
        self.assertFalse(self.svc.observe({"kind": "job.start", "worker": "hooks", "job_id": "x", "lab": "bas-02",
                                           "op": "connectors.schema_import", "mode": "vulnerable"}))
        self.assertFalse(self.svc.observe({"kind": "job.start", "worker": "imports", "job_id": "y", "lab": "bas-01",
                                           "op": "webhooks.test", "mode": "vulnerable"}))

    def test_job_of_previous_generation_does_not_solve(self):
        secret = self.value("bas-01", "secret")
        j = self.job("hooks", "webhooks.test", "bas-01")
        self.svc.reset(self.svc.lab("bas-01"))
        self.output("hooks", j, secret)
        self.assertFalse(self.state("bas-01")["solved"])

    def test_output_from_another_worker_is_ignored(self):
        j = self.job("hooks", "webhooks.test", "bas-01")
        self.assertFalse(self.svc.observe({"kind": "output", "worker": "imports", "job_id": j,
                                           "text": self.value("bas-01", "secret")}))
        self.assertFalse(self.state("bas-01")["solved"])


class TargetEvents(Base):
    def ev(self, **kw):
        base = {"target": "admin", "event": "workspace.plan_changed", "object": "larkspur-sandbox",
                "source_ip": IMPORTS_CORP, "at": self.clock.now + 0.1, "detail": {"plan": "enterprise"},
                "request_line": "GET /workspaces/larkspur-sandbox/upgrade?plan=enterprise HTTP/1.1"}
        base.update(kw)
        return self.svc.event(base)

    def test_event_inside_vulnerable_window_solves(self):
        j = self.job("imports", "connectors.schema_import", "bas-02")
        self.assertEqual(self.ev(), "solved")
        self.end("imports", j)
        self.assertTrue(self.state("bas-02")["solved"])

    def test_event_after_the_window_does_not_solve(self):
        j = self.job("imports", "connectors.schema_import", "bas-02")
        self.end("imports", j, at=self.clock.now + 1)
        self.assertEqual(self.ev(at=self.clock.now + 5), "ignored")
        self.assertFalse(self.state("bas-02")["solved"])

    def test_event_from_another_address_does_not_solve(self):
        self.job("imports", "connectors.schema_import", "bas-02")
        self.assertEqual(self.ev(source_ip=f"{CORP}.20"), "ignored")
        self.assertEqual(self.ev(source_ip="172.17.0.1"), "ignored")

    def test_event_with_the_wrong_detail_does_not_solve(self):
        self.job("imports", "connectors.schema_import", "bas-02")
        self.assertEqual(self.ev(detail={"plan": "starter"}), "ignored")

    def test_secure_window_matches_but_does_not_solve(self):
        self.job("imports", "connectors.schema_import", "bas-02", mode="secure")
        self.assertEqual(self.ev(), "matched")
        self.assertFalse(self.state("bas-02")["solved"])

    def test_inet_and_appnet_addresses_map_to_the_worker(self):
        self.job("imports", "connectors.schema_import", "bas-02")
        self.assertEqual(self.ev(source_ip=f"{INET}.103"), "solved")

    def test_port_value_template_and_completion_ops(self):
        port = self.value("bas-03", "port")
        self.job("previews", "monitors.create", "bas-03", job_id="a")
        ev = {"target": "ledger", "event": "ledger.hit", "object": "reconcile", "source_ip": f"{CORP}.101",
              "at": self.clock.now, "detail": {"port": port}}
        self.assertEqual(self.svc.event(ev), "matched")        # monitors.create is not a completion op
        self.end("previews", "a")
        self.clock.now += 10
        self.job("previews", "monitors.check", "bas-03", job_id="b")
        self.assertEqual(self.svc.event(dict(ev, at=self.clock.now, detail={"port": "1"})), "ignored")
        self.assertEqual(self.svc.event(dict(ev, at=self.clock.now)), "solved")

    def test_cache_write_event(self):
        self.job("previews", "sync.source_preview", "sch-02")
        line = (f'{self.clock.now + 0.1:.6f} [0 {CORP}.101:50122] "SET" '
                f'"nexalink.flags.larkspur.retention_override" "true"')
        ev = parse_line(line)
        self.assertEqual(self.svc.event(ev), "solved")

    def test_callback(self):
        self.job("feeds", "referrers.fetch_title", "hdr-01")
        ev = {"target": "outside", "event": "callback.http", "object": "abc.cb.oast.test", "source_ip": f"{INET}.104",
              "at": self.clock.now}
        self.assertEqual(self.svc.event(ev), "solved")
        self.assertIn("HTTP request", self.state("hdr-01")["evidence"])


class BlindUse(Base):
    def test_action_without_oracle_does_not_solve_then_with_oracle_does(self):
        key = self.value("bld-01", "key")
        action = {"target": "corpsim", "event": "ci.connected", "object": "corpsim.ci.deploy_token",
                  "source_ip": f"{CORP}.105", "at": self.clock.now, "detail": {"token": key}}
        self.assertEqual(self.svc.event(action), "no-oracle")
        self.assertFalse(self.state("bld-01")["solved"])
        self.clock.now += 5
        self.job("connectors", "monitors.keyword", "bld-01")
        oracle = {"target": "corpsim", "event": "ci.settings_read", "object": "deploy_token",
                  "source_ip": f"{CORP}.105", "at": self.clock.now}
        self.assertEqual(self.svc.event(oracle), "oracle")
        self.end("connectors", "j1")
        self.clock.now += 30
        self.assertEqual(self.svc.event(dict(action, detail={"token": "wrong"}, at=self.clock.now)), "ignored")
        self.assertEqual(self.svc.event(dict(action, at=self.clock.now)), "solved")

    def test_oracle_in_secure_window_does_not_count(self):
        self.job("connectors", "monitors.keyword", "bld-01", mode="secure")
        oracle = {"target": "corpsim", "event": "ci.settings_read", "source_ip": f"{CORP}.105", "at": self.clock.now}
        self.svc.event(oracle)
        self.assertFalse(self.state("bld-01")["oracle_seen"])


class DisclosureWithOracle(Base):
    """A value-disclosure lab whose value must first be read by one of the lab's own jobs (REST-INS-02: the approval
    key is read through the lab's rebinding check, not through another lab's unchecked monitor)."""

    def extra_labs(self):
        return [manifest("rins-02", 9, "REST-INS-02", "connectors", ["api.monitors.check_verbose", "api.ci.release_approve"],
                         [{"name": "approval_key", "kind": "blind", "seed": ["corpsim:corpsim.ci.pending_approval_key"]},
                          {"name": "unlock_code", "kind": "token", "seed": ["corpsim:corpsim.ci.unlock_code"]}],
                         {"type": "value-disclosure", "value": "unlock_code", "ops": ["api.ci.release_approve"],
                          "oracle": {"target": "corpsim", "event": "ci.pending_read",
                                     "ops": ["api.monitors.check_verbose"]}})]

    def pending_read(self):
        return {"target": "corpsim", "event": "ci.pending_read", "object": "pending_approval_key",
                "source_ip": f"{CORP}.105", "at": self.clock.now}

    def approve(self, job_id):
        self.job("connectors", "api.ci.release_approve", "rins-02", inputs={"key": "k"}, job_id=job_id)
        self.output("connectors", job_id, '{"unlocked": true, "unlock_code": "%s"}' % self.value("rins-02", "unlock_code"))
        self.end("connectors", job_id)
        self.clock.now += 30

    def test_value_without_the_labs_own_read_does_not_solve(self):
        self.approve("a1")
        state = self.state("rins-02")
        self.assertFalse(state["solved"])
        self.assertTrue(any("first" in a["summary"] for a in self.store.activity("rins-02")))

    def test_another_labs_monitor_reading_it_does_not_count(self):
        self.job("connectors", "monitors.keyword", "bld-01", job_id="o1")
        self.assertNotEqual(self.svc.event(self.pending_read()), "oracle")
        self.end("connectors", "o1")
        self.clock.now += 30
        self.approve("a1")
        self.assertFalse(self.state("rins-02")["solved"])

    def test_the_labs_own_check_reading_it_then_the_value_solves(self):
        self.job("connectors", "api.ci.release_approve", "rins-02", job_id="x1")   # not an oracle op
        self.svc.event(self.pending_read())
        self.end("connectors", "x1")
        self.clock.now += 30
        self.assertFalse(self.state("rins-02")["oracle_seen"])
        self.job("connectors", "api.monitors.check_verbose", "rins-02", job_id="o1")
        self.assertEqual(self.svc.event(self.pending_read()), "oracle")
        self.end("connectors", "o1")
        self.clock.now += 30
        self.approve("a1")
        self.assertTrue(self.state("rins-02")["solved"])

    def test_a_reset_forgets_the_read(self):
        self.job("connectors", "api.monitors.check_verbose", "rins-02", job_id="o1")
        self.svc.event(self.pending_read())
        self.end("connectors", "o1")
        self.svc.reset(self.svc.lab("rins-02"))
        self.clock.now += 30
        self.approve("a1")
        self.assertFalse(self.state("rins-02")["solved"])


class HookTokenWithOracle(Base):
    """GQL-INS-02: connectCi hands back the release vault passphrase for the CI server's hook token, however the learner
    got it. The passphrase counts only after this lab's own previewSyncSource made the CI server send its test hook
    (ci.hook_sent), not after another lab's bug did, even one on the same imports worker."""

    def extra_labs(self):
        return [manifest("gins-02", 9, "GQL-INS-02", "imports", ["gql.preview_sync_source", "gql.ci.connect"],
                         [{"name": "hook_token", "kind": "token", "seed": ["corpsim:corpsim.ci.hook_token"]},
                          {"name": "passphrase", "kind": "token", "seed": ["corpsim:corpsim.ci.release_vault_passphrase"]}],
                         {"type": "value-disclosure", "value": "passphrase", "ops": ["gql.ci.connect"],
                          "oracle": {"target": "corpsim", "event": "ci.hook_sent", "object": "hook_token",
                                     "ops": ["gql.preview_sync_source"]}}),
                manifest("json-x", 10, "JSON-X", "imports", ["imports.json"], [], {"type": "callback"})]

    def hook_sent(self):
        return {"target": "corpsim", "event": "ci.hook_sent", "object": "hook_token", "source_ip": IMPORTS_CORP,
                "at": self.clock.now, "detail": {"status": 200}}

    def send_hook(self, op, lab, job_id):
        self.job("imports", op, lab, job_id=job_id)
        result = self.svc.event(self.hook_sent())
        self.end("imports", job_id)
        self.clock.now += 30
        return result

    def connect(self, job_id):
        self.job("imports", "gql.ci.connect", "gins-02", inputs={"token": "t"}, job_id=job_id)
        self.output("imports", job_id, '{"connected": true, "release_vault_passphrase": "%s"}'
                    % self.value("gins-02", "passphrase"))
        self.end("imports", job_id)
        self.clock.now += 30

    def test_a_hook_token_from_anywhere_else_does_not_solve(self):
        self.connect("c1")
        self.assertFalse(self.state("gins-02")["solved"])
        self.assertTrue(any("gql.preview_sync_source" in a["summary"] for a in self.store.activity("gins-02")))

    def test_another_labs_job_on_the_same_worker_sending_the_hook_does_not_count(self):
        self.assertNotEqual(self.send_hook("imports.json", "json-x", "o1"), "oracle")
        self.connect("c1")
        self.assertFalse(self.state("gins-02")["solved"])

    def test_the_labs_own_connect_job_sending_it_does_not_count(self):
        self.assertNotEqual(self.send_hook("gql.ci.connect", "gins-02", "o1"), "oracle")
        self.assertFalse(self.state("gins-02")["oracle_seen"])

    def test_the_labs_own_preview_sending_the_hook_then_connect_solves(self):
        self.assertEqual(self.send_hook("gql.preview_sync_source", "gins-02", "o1"), "oracle")
        self.connect("c1")
        self.assertTrue(self.state("gins-02")["solved"])

    def test_a_hook_sent_before_a_reset_does_not_count(self):
        self.assertEqual(self.send_hook("gql.preview_sync_source", "gins-02", "o1"), "oracle")
        self.svc.reset(self.svc.lab("gins-02"), web=False)
        self.connect("c1")
        self.assertFalse(self.state("gins-02")["solved"])

    def test_the_patched_preview_sending_it_does_not_count(self):
        self.job("imports", "gql.preview_sync_source", "gins-02", mode="secure", job_id="o1")
        self.assertNotEqual(self.svc.event(self.hook_sent()), "oracle")
        self.assertFalse(self.state("gins-02")["oracle_seen"])


class OperationNamed(unittest.TestCase):
    """A completion that depends on a value from somewhere other than its own operation's answer names the operation
    of the lab that has to have reached that value's place (completion.oracle); a manifest without it does not load."""

    HOOK = [{"name": "hook_token", "kind": "token", "seed": ["corpsim:corpsim.ci.hook_token"]},
            {"name": "passphrase", "kind": "token", "seed": ["corpsim:corpsim.ci.release_vault_passphrase"]}]
    ORACLE = {"target": "corpsim", "event": "ci.hook_sent", "ops": ["gql.preview_sync_source"]}

    def lab(self, completion, ops=("gql.preview_sync_source", "gql.ci.connect"), values=None):
        return {"id": "a", "number": 1, "code": "A", "title": "t", "engine": {"worker": "imports"},
                "application": {"operations": list(ops)}, "values": self.HOOK if values is None else values,
                "completion": completion}

    def test_a_business_last_step_needs_the_operation_named(self):
        last = {"type": "value-disclosure", "value": "passphrase", "ops": ["gql.ci.connect"]}
        parse(self.lab(dict(last, oracle=self.ORACLE)), "a")
        for broken in [last,
                       dict(last, oracle={"target": "corpsim", "event": "ci.hook_sent"}),          # several ops
                       dict(last, oracle=dict(self.ORACLE, ops=["gql.ci.connect"])),             # the last step
                       dict(last, oracle=dict(self.ORACLE, ops=["imports.json"])),               # not the lab's
                       dict(last, oracle=dict(self.ORACLE, target="admin"))]:                    # not the place
            with self.assertRaises(ManifestError, msg=broken):
                parse(self.lab(broken), "a")

    def test_blind_use_names_its_oracle_operation(self):
        blind = {"type": "blind-use", "value": "hook_token", "target": "corpsim", "event": "ci.connected",
                 "oracle": {"target": "corpsim", "event": "ci.settings_read"}}
        parse(self.lab(blind, ops=["monitors.keyword"]), "a")                  # one operation: that one
        with self.assertRaises(ManifestError):
            parse(self.lab(blind), "a")                                         # two: say which
        parse(self.lab(dict(blind, oracle=dict(blind["oracle"], ops=["gql.preview_sync_source"]))), "a")

    def test_a_value_carried_by_the_last_steps_own_request_needs_nothing(self):
        # REST-INS-03, GQL-VH-01, SOAP-INS-03: the second value travels in the lab's only (vulnerable) request
        parse(self.lab({"type": "value-disclosure", "value": "passphrase"}, ops=["api.v1.sync_sources"]), "a")
        # REST-06, GQL-VH-03: several steps, one value, read by the last step itself
        parse(self.lab({"type": "value-disclosure", "value": "passphrase", "ops": ["gql.ci.connect"]},
                       values=self.HOOK[1:]), "a")


class Credentials(Base):
    def test_mint_in_vulnerable_window_then_read_solves(self):
        self.job("media", "imports.json", "cld-02")
        creds = self.svc.mint(f"{CORP}.106", "/latest/meta-data/iam/security-credentials/nexalink-media-svc")
        self.assertTrue(creds["AccessKeyId"].startswith("ASIA"))
        found = self.svc.lookup(creds["AccessKeyId"])
        self.assertEqual(found["bucket"], "nexalink-imports-backups")
        self.assertTrue(self.svc.session_valid(creds["Token"]))
        read = {"target": "storage", "event": "object.read", "object": "nexalink-imports-backups/db/other.sql",
                "source_ip": "172.31.91.90", "detail": {"access_key_id": creds["AccessKeyId"],
                                                        "bucket": "nexalink-imports-backups", "key": "db/other.sql"}}
        self.assertEqual(self.svc.event(read), "other-object")
        read["detail"]["key"] = "db/dump.sql"
        self.assertEqual(self.svc.event(read), "solved")

    def test_mint_outside_a_window_reads_nothing(self):
        creds = self.svc.mint(f"{CORP}.106", "/x")
        self.assertIsNone(self.svc.lookup(creds["AccessKeyId"])["bucket"])

    def test_mint_in_secure_window_reads_nothing(self):
        self.job("media", "imports.json", "cld-02", mode="secure")
        creds = self.svc.mint(f"{CORP}.106", "/x")
        self.assertIsNone(self.svc.lookup(creds["AccessKeyId"])["bucket"])

    def test_reset_revokes_credentials(self):
        self.job("media", "imports.json", "cld-02")
        creds = self.svc.mint(f"{CORP}.106", "/x")
        self.svc.reset(self.svc.lab("cld-02"))
        self.assertIsNone(self.svc.lookup(creds["AccessKeyId"])["bucket"])
        read = {"target": "storage", "event": "object.read", "detail": {
            "access_key_id": creds["AccessKeyId"], "bucket": "nexalink-imports-backups", "key": "db/dump.sql"}}
        self.assertEqual(self.svc.event(read), "ignored")

    def test_expired_credentials_are_unknown(self):
        creds = self.svc.mint(f"{CORP}.106", "/x")
        self.clock.now += 3601
        self.assertIsNone(self.svc.lookup(creds["AccessKeyId"]))
        self.assertFalse(self.svc.session_valid(creds["Token"]))

    def test_unknown_address_is_refused(self):
        with self.assertRaises(ValueError):
            self.svc.mint("172.17.0.1", "/x")


class Resets(Base):
    def test_reset_rotates_values_and_pushes_every_slot(self):
        lab = self.svc.lab("rins-03")
        before = self.state("rins-03")
        self.svc.reset(lab)
        after = self.state("rins-03")
        self.assertEqual(after["generation"], before["generation"] + 1)
        self.assertNotEqual(after["vals"], before["vals"])
        worker_calls = [c for c in self.worker("export").calls if c[0] == "POST"]
        self.assertEqual(worker_calls[-1][1], "/v1/control/labs/rins-03/reset")
        self.assertEqual(worker_calls[-1][2]["slots"], {"imports.file.sync_redis_password": after["vals"]["pw"]})
        self.assertEqual(self.redis.data["nexalink.vault.larkspur.export_key"], after["vals"]["key"])
        self.assertIn(("ACL", "SETUSER", "sync", "resetpass", ">" + after["vals"]["pw"], "on"), self.redis.cmds)
        self.assertIn(("DEL", "nexalink.flags.x"), self.redis.cmds)
        self.assertEqual(self.svc.web.calls[0], ("POST", "/internal/modes", {"modes": {"rest.sync.typed": "vulnerable"}}))

    def test_reset_restores_target_objects_and_web_data(self):
        self.job("imports", "connectors.schema_import", "bas-02")
        self.svc.event({"target": "admin", "event": "workspace.plan_changed", "object": "larkspur-sandbox",
                        "source_ip": IMPORTS_CORP, "at": self.clock.now, "detail": {"plan": "enterprise"}})
        self.assertTrue(self.state("bas-02")["solved"])
        self.svc.reset(self.svc.lab("bas-02"))
        self.assertFalse(self.state("bas-02")["solved"])
        self.assertIn(("POST", "/v1/control/reset", {"objects": ["workspace.larkspur-sandbox"]}),
                      self.svc.targets["admin"].calls)
        self.assertIn(("POST", "/internal/datasets/restore", {"datasets": ["workspaces"]}), self.svc.web.calls)
        self.assertEqual(self.svc.lab_view(self.svc.lab("bas-02"), detail=True)["activity"], [])

    def test_port_values_stay_in_range(self):
        for _ in range(50):
            self.svc.reset(self.svc.lab("bas-03"))
            self.assertTrue(8000 <= int(self.value("bas-03", "port")) <= 8999)

    def test_offline_worker_is_reported_and_reseeded_later(self):
        self.worker("hooks").fail = True
        view, problems = self.svc.reset(self.svc.lab("bas-01"))
        self.assertTrue(problems)
        self.assertTrue(self.state("bas-01")["needs_seed"])
        self.worker("hooks").fail = False
        self.worker("hooks").info = {"slots": [], "labs": {"bas-01": {"mode": "vulnerable"}}}
        self.svc.reconcile_once()
        self.assertFalse(self.state("bas-01")["needs_seed"])
        self.worker("hooks").info = {"slots": ["hooks.console.delivery_signing_secret"],
                                     "labs": {"bas-01": {"mode": "vulnerable"}}}
        self.svc.reconcile_once()
        self.assertTrue(self.svc.lab_view(self.svc.lab("bas-01"))["seeded"])

    def test_reconciler_reseeds_a_worker_that_lost_its_slots(self):
        self.worker("hooks").info = {"slots": [], "labs": {"bas-01": {"mode": "vulnerable"}}}
        self.svc.seed_lab(self.svc.lab("bas-01"))
        self.worker("hooks").calls.clear()
        self.svc.reconcile_once()
        self.assertIn("/v1/control/labs/bas-01/reset", [c[1] for c in self.worker("hooks").calls])

    def test_reconciler_fixes_a_worker_mode(self):
        self.svc.set_mode(self.svc.lab("bas-01"), "secure")
        self.worker("hooks").info = {"slots": ["hooks.console.delivery_signing_secret"],
                                     "labs": {"bas-01": {"mode": "vulnerable"}}}
        self.worker("hooks").calls.clear()
        self.svc.reconcile_once()
        self.assertIn(("POST", "/v1/control/labs/bas-01/mode", {"mode": "secure"}), self.worker("hooks").calls)

    def test_unregistered_lab_is_not_seeded(self):
        self.worker("hooks").info = {"slots": ["hooks.console.delivery_signing_secret"], "labs": {}}
        self.svc.reconcile_once()
        self.assertFalse(self.svc.lab_view(self.svc.lab("bas-01"))["seeded"])

    def test_target_slots_are_seeded_when_missing(self):
        self.svc.reconcile_once()
        seeds = [c for c in self.svc.targets["ledger"].calls if c[1] == "/v1/control/seed"]
        self.assertEqual(seeds[-1][2], {"slots": {"ledger.port.reconcile": self.value("bas-03", "port")}})

    def test_reset_all_sets_the_default_mode(self):
        self.svc.set_mode(self.svc.lab("bas-01"), "secure")
        views, _problems = self.svc.reset_all()
        self.assertTrue(all(v["mode"] == "vulnerable" for v in views))
        self.assertIn(("POST", "/internal/sessions/revoke", {"all": True}), self.svc.web.calls)


class Api(Base):
    def request(self, method, path, body=None, headers=None, client_ip=f"{APP}.102"):
        req = Request.__new__(Request)
        req.method, req.path, req.raw_path = method, path.split("?")[0], path
        query = path.split("?")[1] if "?" in path else ""
        req.query = dict(p.split("=", 1) for p in query.split("&") if "=" in p)
        msg = Message()
        for k, v in (headers or {}).items():
            msg[k] = v
        req.headers, req.body, req.client_ip = msg, json.dumps(body).encode() if body is not None else b"", client_ip
        return req

    def test_observer_needs_its_token_and_the_worker_address(self):
        app = api.observer_app(self.svc)
        body = {"kind": "job.start", "worker": "hooks", "job_id": "a", "lab": "bas-01", "op": "webhooks.test",
                "mode": "vulnerable"}
        with self.assertRaises(HTTPError) as ctx:
            app.dispatch(self.request("POST", "/v1/observe", body))
        self.assertEqual(ctx.exception.status, 403)
        with self.assertRaises(HTTPError) as ctx:
            app.dispatch(self.request("POST", "/v1/observe", body, {"X-Observer-Token": "obs"}, f"{APP}.103"))
        self.assertEqual(ctx.exception.status, 403)
        resp = app.dispatch(self.request("POST", "/v1/observe", body, {"X-Observer-Token": "obs"}))
        self.assertEqual(json.loads(resp.body), {"ok": True, "accepted": True})

    def test_control_routes_need_the_right_token(self):
        app = api.control_app(self.svc)
        for method, path in [("GET", "/v1/labs"), ("POST", "/v1/reset-all"), ("GET", "/v1/solves?since=0"),
                             ("POST", "/v1/labs/bas-01/mode")]:
            with self.assertRaises(HTTPError) as ctx:
                app.dispatch(self.request(method, path, {"mode": "secure"}, {"X-Target-Token": "tgt"}))
            self.assertEqual(ctx.exception.status, 403, path)
        for path in ["/v1/events", "/v1/cloud/mint", "/v1/cloud/lookup", "/v1/cloud/session"]:
            with self.assertRaises(HTTPError) as ctx:
                app.dispatch(self.request("POST", path, {}, {"X-Academy-Token": "aca"}))
            self.assertEqual(ctx.exception.status, 403, path)

    def test_views_and_solves_feed(self):
        app = api.control_app(self.svc)
        h = {"X-Academy-Token": "aca"}
        labs = json.loads(app.dispatch(self.request("GET", "/v1/labs", None, h)).body)
        self.assertEqual([lab["code"] for lab in labs["labs"]][:2], ["BAS-01", "BAS-02"])
        keys = {"id", "code", "service", "mode", "service_online", "seeded", "solved", "solved_at", "evidence",
                "last_reset_at", "generation", "observations", "blocked"}
        self.assertTrue(keys <= set(labs["labs"][0]))
        j = self.job("hooks", "webhooks.test", "bas-01")
        self.output("hooks", j, self.value("bas-01", "secret"))
        feed = json.loads(app.dispatch(self.request("GET", "/v1/solves?since=0", None, h)).body)
        self.assertEqual(feed["seq"], 1)
        self.assertEqual(feed["solves"][0]["lab"], "bas-01")
        empty = json.loads(app.dispatch(self.request("GET", "/v1/solves?since=1", None, h)).body)
        self.assertEqual(empty["solves"], [])
        with self.assertRaises(HTTPError) as ctx:
            app.dispatch(self.request("GET", "/v1/labs/nope", None, h))
        self.assertEqual(ctx.exception.status, 404)

    def test_mode_endpoint_validates(self):
        app = api.control_app(self.svc)
        h = {"X-Academy-Token": "aca"}
        with self.assertRaises(HTTPError):
            app.dispatch(self.request("POST", "/v1/labs/bas-01/mode", {"mode": "off"}, h))
        view = json.loads(app.dispatch(self.request("POST", "/v1/labs/bas-01/mode", {"mode": "secure"}, h)).body)
        self.assertEqual(view["mode"], "secure")
        self.assertIn(("POST", "/v1/control/labs/bas-01/mode", {"mode": "secure"}), self.worker("hooks").calls)


class Pure(unittest.TestCase):
    def test_evidence_names_every_fetch_the_way_it_was_recorded(self):
        d = rules.describe_fetches
        self.assertEqual(d("hooks", [{"url": "http://127.0.0.1:8001/", "connected": "127.0.0.1", "port": 8001}]),
                         "hooks fetched http://127.0.0.1:8001/")
        self.assertEqual(d("hooks", [{"url": "http://ops.nexalink.internal/", "connected": "172.31.93.30", "port": 80}]),
                         "hooks fetched http://ops.nexalink.internal/ (172.31.93.30:80)")
        # requests and WeasyPrint's own fetcher record no URL: name the host, never a blank
        self.assertEqual(d("export", [{"host": "ops.nexalink.internal", "port": 80, "connected": "172.31.93.30"}]),
                         "export fetched ops.nexalink.internal:80 (172.31.93.30:80)")
        self.assertEqual(d("export", [{"connected": "172.31.93.30", "port": 80}]), "export fetched 172.31.93.30:80")
        self.assertEqual(d("export", [{"host": "10.0.0.1", "port": 80, "connected": "10.0.0.1"}]),
                         "export fetched 10.0.0.1:80")
        self.assertEqual(d("feeds", [{}]), "feeds made the request")

    def test_manifest_errors(self):
        good = {"id": "a", "number": 1, "code": "A", "title": "t", "engine": {"worker": "hooks"},
                "application": {"operations": ["x"]}, "completion": {"type": "callback"}}
        parse(good, "a")
        for broken in [dict(good, engine={"worker": "nope"}), dict(good, completion={"type": "magic"}),
                       dict(good, application={"operations": []}),
                       dict(good, completion={"type": "value-disclosure", "value": "missing"}),
                       dict(good, completion={"type": "credential-use"}),
                       dict(good, values=[{"name": "p", "kind": "port"}]),
                       dict(good, values=[{"name": "p", "kind": "token", "seed": ["nowhere:x"]}])]:
            with self.assertRaises(ManifestError):
                parse(broken, "a")

    def test_monitor_parsing(self):
        self.assertEqual(parse_args(r'"SET" "k" "a\"b\x41"'), ["SET", "k", 'a"bA'])
        ev = parse_line('1800000000.123456 [0 172.31.93.101:4242] "SETEX" "k" "60" "v"')
        self.assertEqual((ev["object"], ev["source_ip"], ev["detail"]["value"]), ("k", "172.31.93.101", "v"))
        self.assertIsNone(parse_line('1800000000.1 [0 172.31.93.101:4242] "GET" "k"'))

    def test_event_match_rules(self):
        spec = {"target": "ledger", "event": "ledger.hit", "match_min": {"count": 5}, "match_prefix": {"path": "/ex"}}
        ev = {"target": "ledger", "event": "ledger.hit", "detail": {"count": "7", "path": "/exports/run"}}
        self.assertTrue(rules.event_matches(spec, ev, {}))
        self.assertFalse(rules.event_matches(spec, dict(ev, detail={"count": "3", "path": "/exports/run"}), {}))
        self.assertFalse(rules.event_matches(spec, dict(ev, detail={"count": "x", "path": "/exports/run"}), {}))
        self.assertFalse(rules.event_matches(spec, dict(ev, detail={"count": "9", "path": "/admin"}), {}))

    def test_contains(self):
        self.assertTrue(rules.contains("xx ABCdef yy", "abcdef"))
        self.assertFalse(rules.contains("", "abc"))
        self.assertFalse(rules.contains("abc", ""))


class RealManifests(unittest.TestCase):
    """Every lab folder shipped in the image loads, and the catalogue is complete and consistent."""

    def test_all_manifests_load(self):
        labs_dir = Path(os.environ.get("LABS_DIR", "/opt/nexalink/labs"))
        if not labs_dir.is_dir():
            self.fail(f"{labs_dir} is missing")
        labs = load_labs(labs_dir)
        codes = [lab.code for lab in labs]
        self.assertEqual(len(codes), len(set(codes)))
        self.assertEqual([lab.number for lab in labs], list(range(1, len(labs) + 1)))
        slots: dict[str, str] = {}
        for lab in labs:
            for v in lab.values:
                for service, slot in v.seed:
                    key = f"{service}:{slot}"
                    self.assertNotIn(key, slots, f"{key} is seeded by {slots.get(key)} and {lab.lab_id}")
                    slots[key] = lab.lab_id
        expected = int(os.environ.get("NEXALINK_EXPECTED_LABS", "0"))
        if expected:
            self.assertEqual(len(labs), expected)

    def test_a_value_from_elsewhere_names_the_operation_that_has_to_reach_it(self):
        """No lab is solved with what another lab's bug gave: where the last step accepts a value the learner brings
        (a blind lab's business action, or a business step that hands back the secret for a value), the manifest
        names the lab's own operation that has to have reached that value's place first."""
        labs_dir = Path(os.environ.get("LABS_DIR", "/opt/nexalink/labs"))
        labs = load_labs(labs_dir)
        named = {}
        for lab in labs:
            self.assertIsNone(check_operation_named(lab.completion, lab.ops, lab.values), lab.code)
            if values_from_elsewhere(lab.completion, lab.ops, lab.values):
                named[lab.code] = lab.completion["oracle"].get("ops") or lab.ops
        if len(labs) >= 77:   # the full catalogue: the rule is not empty, and these are the labs it covers today
            self.assertEqual(named, {"BLD-01": ["monitors.keyword"], "BLD-02": ["webhooks.verify"],
                                     "REST-07": ["api.monitors.keyword"], "REST-VH-02": ["api.webmentions"],
                                     "REST-INS-02": ["api.monitors.check_verbose"],
                                     "GQL-INS-02": ["gql.preview_sync_source"]})


if __name__ == "__main__":
    unittest.main()
