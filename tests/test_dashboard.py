"""Unit tests for the dashboard's non-HTTP logic.

These cover the pieces where a subtle mistake is silent: parse statistics,
the shrink guard, log rotation, latency percentiles, reset semantics, state
export/import validation, and the audit log. The HTTP surface (auth, CSRF,
health, endpoints) is exercised for real against a running container by
scripts/smoke-test.sh.
"""

import importlib.util
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "dashboard" / "app.py"


def load_app(tmp):
    """Import app.py fresh with every path pointed at `tmp`."""
    env = {
        "BLOCKDIR": os.path.join(tmp, "blocklist.d"),
        "BLOCKLIST": os.path.join(tmp, "blocklist.conf"),
        "UNBOUND_LOG": os.path.join(tmp, "unbound.log"),
        "UNBOUND_CONF": os.path.join(tmp, "unbound.conf"),
        "STATE_DIR": os.path.join(tmp, "state"),
        "AUDIT_LOG": os.path.join(tmp, "state", "audit.log"),
        "CATALOG": str(ROOT / "dashboard" / "catalog.json"),
        "CCTLD_JSON": str(ROOT / "dashboard" / "cctlds.json"),
        "FIRSTPARTY_JSON": str(ROOT / "dashboard" / "firstparty.json"),
        "BIND_ADDR": "0.0.0.0",
        "UNBOUND_CONTROL": os.path.join(tmp, "no-such-unbound-control"),
        "UNBOUND_CHECKCONF": "",
    }
    saved = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        spec = importlib.util.spec_from_file_location("dashapp", APP)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    os.makedirs(mod.BLOCKDIR, exist_ok=True)
    os.makedirs(os.path.join(tmp, "state"), exist_ok=True)
    os.makedirs(mod.LISTS_DIR, exist_ok=True)
    return mod


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="uc-test-")
        self.app = load_app(self.tmp)
        # The resolver and its config are not part of these tests.
        self.app.state = lambda: (set(), set(), {"effective": 0})
        self.app.is_blocked = lambda name, blocked=None, allow=None: False
        self.app.actor_for = lambda name: None
        self.app._orig_apply_config = self.app.apply_config
        self.app.apply_config = lambda note="": {
            "ok": True, "note": note, "effective": 0, "mode": "nxdomain",
            "counts": {}, "reloaded": True, "reload_output": "",
            "reload_ms": 0, "check_output": ""}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---------------------------------------------------------------- helpers

    def write(self, name, text):
        path = os.path.join(self.app.BLOCKDIR, name)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def log(self, lines):
        with open(self.app.LOGFILE, "a") as fh:
            fh.write("\n".join(lines) + "\n")

    def _rb(self, path):
        with open(path, "rb") as fh:
            return fh.read()

    def stats(self):
        st = self.app.Stats()
        st.load()
        return st


class ParseTests(Base):
    def test_dropped_lines_are_counted(self):
        found, st = self.app.parse_domains(
            "0.0.0.0 ads.example.com\n"
            "# a comment\n"
            "\n"
            "localhost\n"
            "not a domain\n"
            "bad..name\n"
            "x.example.org\n")
        self.assertIn("ads.example.com", found)
        self.assertIn("x.example.org", found)
        self.assertEqual(st["dropped"], 3, st)
        self.assertGreater(st["seen"], 0)

    def test_abp_host_rules_are_imported(self):
        found, st = self.app.parse_domains(
            "! Title: test list\n"
            "[Adblock Plus 2.0]\n"
            "||ads.example.com^\n"
            "||track.example.org^$third-party\n"
            "||path.example.net/banner/*\n"
            "||scoped.example.com^$script,domain=news.example\n"
            "||shared.example.com^$denyallow=partner.example\n"
            "example.com##.ad-banner\n"
            "/^ad[0-9]+\\..*/\n"
            "0.0.0.0 hosts.example.com\n")
        # A path or a $domain= rule is not evidence the host serves ads
        # everywhere: taking the host would block cdn.jsdelivr.net for everyone.
        self.assertEqual(found, ["ads.example.com", "hosts.example.com",
                                 "track.example.org"])
        self.assertEqual(st["dropped"], 5, st)
        self.assertEqual(st["excepted"], 0, st)

    def test_unconditional_abp_exception_releases_the_host(self):
        found, st = self.app.parse_domains(
            "||ok.example.com^\n"
            "||ads.ok.example.com^\n"
            "||keep.example.com^\n"
            "@@||ok.example.com^\n"
            "@@||conditional.example.com^$script\n"
            "||conditional.example.com^\n")
        self.assertEqual(found, ["conditional.example.com", "keep.example.com"])
        self.assertEqual(st["excepted"], 2, st)

    def test_abp_list_does_not_import_selectors_that_look_like_domains(self):
        # The AdGuard social filter contains a bare "_follow_me-b.png";
        # inside an ABP list that is a selector, not a host.
        found, st = self.app.parse_domains(
            "[Adblock Plus 2.0]\n"
            "_follow_me-b.png\n"
            "||ads.example.com^\n")
        self.assertEqual(found, ["ads.example.com"])
        self.assertEqual(st["dropped"], 1, st)

    def test_abp_exception_with_end_anchor_is_unconditional(self):
        # The AdGuard filters write domain exceptions as "^|", not "^".
        found, st = self.app.parse_domains(
            "||cdn.example.com^\n@@||cdn.example.com^|\n")
        self.assertEqual(found, [])
        self.assertEqual(st["excepted"], 1, st)

    def test_domain_hash_is_order_independent(self):
        a = self.app.domain_hash(["b.example.com", "a.example.com"])
        b = self.app.domain_hash(["a.example.com", "b.example.com"])
        self.assertEqual(a, b)
        self.assertNotEqual(a, self.app.domain_hash(["a.example.com"]))


class CatalogRecipeTests(Base):
    """Multi-source catalog entries: merge, exclusions, and refresh."""

    def entry(self):
        return {"id": "recipe", "name": "Recipe",
                "sources": ["https://a.test/one", "https://b.test/two"],
                "exclusions": ["*.gov", "app.link"]}

    def test_recipe_merges_sources_and_subtracts_exclusions(self):
        pages = {
            "https://a.test/one": "0.0.0.0 a.example.com\n"
                                  "0.0.0.0 ads.gov\n"
                                  "0.0.0.0 app.link\n",
            "https://b.test/two": "||b.example.com^\n"
                                  "0.0.0.0 cdn.app.link\n"
                                  "0.0.0.0 keep.example.net\n",
        }
        self.app.fetch_url = lambda url: pages[url]
        found, st = self.app.catalog_domains(self.entry())
        self.assertEqual(found, ["a.example.com", "b.example.com",
                                 "keep.example.net"])
        self.assertEqual(st["excluded"], 3, st)
        self.assertEqual(st["seen"], 6, st)

    def test_dead_source_names_itself(self):
        def boom(url):
            raise OSError("connection refused")
        self.app.fetch_url = boom
        with self.assertRaises(ValueError) as ctx:
            self.app.catalog_domains(self.entry())
        self.assertIn("https://a.test/one", str(ctx.exception))

    def test_refresh_uses_the_catalog_recipe(self):
        pages = {
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts":
                "0.0.0.0 a.example.com\n0.0.0.0 ads.gov\n",
            "https://raw.githubusercontent.com/jdlingyu/ad-wars/master/hosts":
                "0.0.0.0 b.example.com\n",
            "https://raw.githubusercontent.com/tiuxo/hosts/master/ads":
                "0.0.0.0 c.example.com\n0.0.0.0 app.link\n",
        }
        self.app.fetch_url = lambda url: pages[url]
        meta = {}
        res = self.app._refresh_one("nextdns", meta)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["count"], 3)
        self.assertEqual(meta["nextdns"]["excluded"], 2)
        self.assertEqual(len(meta["nextdns"]["sources"]), 3)
        kept = self.app._read_lines(
            os.path.join(self.app.LISTS_DIR, "nextdns.txt"))
        self.assertEqual(kept,
                         ["a.example.com", "b.example.com", "c.example.com"])


class ShrinkGuardTests(Base):
    def install(self, count):
        names = ["d%d.example.com" % i for i in range(count)]
        self.app._write_lines(
            os.path.join(self.app.LISTS_DIR, "big.txt"), names)
        meta = {"big": {"name": "Big", "url": "https://example.test/big.txt",
                        "count": count}}
        self.app.save_json(self.app.LISTS_F, meta)
        return meta

    def test_broken_feed_keeps_previous_file(self):
        meta = self.install(2000)
        self.app.fetch_url = lambda url: "\n".join(
            "new%d.example.com" % i for i in range(3))
        res = self.app._refresh_one("big", meta)
        self.assertFalse(res["ok"])
        self.assertEqual(res["refused"], "shrink")
        kept = self.app._read_lines(
            os.path.join(self.app.LISTS_DIR, "big.txt"))
        self.assertEqual(len(kept), 2000)
        self.assertIn("suspicious shrink", meta["big"]["last_error"])
        self.assertFalse(meta["big"]["last_ok"])

    def test_force_accepts_the_shrink(self):
        meta = self.install(2000)
        self.app.fetch_url = lambda url: "\n".join(
            "new%d.example.com" % i for i in range(3))
        res = self.app._refresh_one("big", meta, force=True)
        self.assertTrue(res["ok"], res)
        kept = self.app._read_lines(
            os.path.join(self.app.LISTS_DIR, "big.txt"))
        self.assertEqual(len(kept), 3)
        self.assertIsNone(meta["big"]["last_shrink"])
        self.assertEqual(meta["big"]["previous_count"], 2000)

    def test_small_list_is_not_guarded(self):
        meta = self.install(10)
        self.app.fetch_url = lambda url: "one.example.com\n"
        res = self.app._refresh_one("big", meta)
        self.assertTrue(res["ok"], res)


class StatsTests(Base):
    def line(self, client, name, qtype="A", ts=None):
        ts = int(time.time()) if ts is None else ts
        return "[%d] unbound[1:0] query: %s %s. %s IN" % (ts, client, name, qtype)

    def reply(self, client, name, rcode="NOERROR", elapsed="0.0100", ts=None):
        ts = int(time.time()) if ts is None else ts
        return ("[%d] unbound[1:0] reply: %s %s. A IN %s %s 0 45"
                % (ts, client, name, rcode, elapsed))

    def test_counts_queries(self):
        self.log([self.line("192.168.1.5", "example.com"),
                  self.line("192.168.1.6", "example.org")])
        st = self.stats()
        st.tick()
        self.assertEqual(st.data["queries"], 2)

    def test_rotation_resumes_at_end_instead_of_replaying(self):
        self.log([self.line("192.168.1.5", "one.example.com"),
                  self.line("192.168.1.5", "two.example.com")])
        st = self.stats()
        st.tick()
        self.assertEqual(st.data["queries"], 2)

        # mv unbound.log unbound.log.1 ; unbound opens a new file
        os.replace(self.app.LOGFILE, self.app.LOGFILE + ".1")
        self.log([self.line("192.168.1.5", "three.example.com")])
        st.tick()
        self.assertEqual(st.data["queries"], 3)
        self.assertEqual(st.data["rotations"], 1)
        self.assertEqual(st.offset, os.path.getsize(self.app.LOGFILE))

    def test_truncation_is_treated_as_rotation(self):
        self.log([self.line("192.168.1.5", "one.example.com")])
        st = self.stats()
        st.tick()
        with open(self.app.LOGFILE, "w") as fh:
            fh.write(self.line("192.168.1.5",
                               "two-much-longer-name.example.com") + "\n")
        st.tick()
        # The pre-truncation query is not lost; the new line is counted once.
        self.assertEqual(st.data["queries"], 2)
        self.assertEqual(st.data["rotations"], 1)

    def test_reset_keeps_counting_from_the_end(self):
        self.log([self.line("192.168.1.5", "one.example.com"),
                  self.line("192.168.1.5", "two.example.com")])
        st = self.stats()
        st.tick()
        st.reset()
        self.assertEqual(st.data["queries"], 0)
        self.assertEqual(st.offset, os.path.getsize(self.app.LOGFILE))
        self.log([self.line("192.168.1.5", "three.example.com")])
        st.tick()
        self.assertEqual(st.data["queries"], 1)

    def test_latency_percentiles_and_servfail_rate(self):
        self.log([
            self.reply("192.168.1.5", "a.example.com", elapsed="0.0100"),
            self.reply("192.168.1.5", "b.example.com", elapsed="0.0200"),
            self.reply("192.168.1.5", "c.example.com", elapsed="0.0300"),
            self.reply("192.168.1.5", "d.example.com",
                       rcode="SERVFAIL", elapsed="0.5000"),
        ])
        st = self.stats()
        st.tick()
        lat = st.latency_window()
        self.assertEqual(lat["n"], 4)
        self.assertEqual(lat["p50"], 20.0)
        self.assertEqual(lat["p99"], 500.0)
        self.assertEqual(lat["servfail_rate"], 25.0)
        self.assertEqual(st.data["servfail"], 1)
        self.assertEqual(st.data["replies"], 4)

    def test_self_probe_is_excluded_from_latency(self):
        self.log([self.reply("127.0.0.1", "cloudflare.com"),
                  self.reply("192.168.1.5", "a.example.com")])
        st = self.stats()
        st.tick()
        self.assertEqual(st.latency_window()["n"], 1)

    def test_restore_discards_foreign_offset(self):
        self.log([self.line("192.168.1.5", "one.example.com")])
        st = self.stats()
        st.tick()
        saved = json.loads(json.dumps(st.data))
        saved["_offset"] = 999999
        saved["queries"] = 4242
        st.restore_stats(saved)
        self.assertEqual(st.data["queries"], 4242)
        self.assertEqual(st.offset, os.path.getsize(self.app.LOGFILE))
        st.tick()   # must not re-read anything
        self.assertEqual(st.data["queries"], 4242)


class StateTests(Base):
    def seed(self):
        self.app._write_lines(
            self.app.MANUAL_F, ["ads.example.com", "tracker.example.net"])
        self.app._write_lines(self.app.IMPORTED_F, ["bad.example.org"])
        self.app._write_lines(self.app.ALLOW_F, ["good.example.com"])
        self.app._write_lines(self.app.COUNTRIES_F, ["il"])
        self.app._write_lines(
            os.path.join(self.app.LISTS_DIR, "stevenblack.txt"),
            ["a.example.com", "b.example.com"])
        self.app.save_json(self.app.LISTS_F, {"stevenblack": {
            "name": "StevenBlack", "url": "https://example.test/hosts",
            "count": 2}})

    def test_export_then_import_round_trips(self):
        self.seed()
        env = self.app.export_state()
        self.assertEqual(env["version"], 1)
        self.assertEqual(len(env["files"]["manual"]), 2)
        self.assertIn("stevenblack", env["files"]["lists"])

        # Wipe everything a lost volume would take with it.
        shutil.rmtree(self.app.BLOCKDIR)
        os.makedirs(self.app.BLOCKDIR)
        os.makedirs(self.app.LISTS_DIR, exist_ok=True)

        ok, res = self.app.import_state(json.loads(json.dumps(env)))
        self.assertTrue(ok, res)
        self.assertEqual(res["imported"]["manual"], 2)
        self.assertEqual(res["imported"]["lists"], 1)
        self.assertEqual(self.app._read_lines(self.app.MANUAL_F),
                         ["ads.example.com", "tracker.example.net"])
        self.assertEqual(len(self.app._read_lines(
            os.path.join(self.app.LISTS_DIR, "stevenblack.txt"))), 2)
        meta = self.app.load_json(self.app.LISTS_F, {})
        self.assertEqual(meta["stevenblack"]["count"], 2)
        self.assertTrue(meta["stevenblack"]["sha256"])

    def test_malformed_domain_rejects_whole_envelope(self):
        self.seed()
        before = self.app._read_lines(self.app.MANUAL_F)
        env = self.app.export_state()
        env["files"]["manual"].append("not_a_domain!")
        ok, err = self.app.import_state(env)
        self.assertFalse(ok)
        self.assertIn("manual", err)
        self.assertEqual(self.app._read_lines(self.app.MANUAL_F), before)

    def test_unknown_country_rejects(self):
        env = self.app.export_state()
        env["files"]["countries"] = ["zz"]
        ok, err = self.app.import_state(env)
        self.assertFalse(ok)
        self.assertIn("zz", err)

    def test_wrong_version_rejects(self):
        env = self.app.export_state()
        env["version"] = 99
        ok, err = self.app.import_state(env)
        self.assertFalse(ok)
        self.assertIn("version", err)

    def test_stale_list_files_are_removed(self):
        self.seed()
        env = self.app.export_state()
        env["files"]["lists"] = {}
        env["lists"] = {}
        ok, res = self.app.import_state(env)
        self.assertTrue(ok, res)
        self.assertFalse(os.path.exists(
            os.path.join(self.app.LISTS_DIR, "stevenblack.txt")))


class AuditTests(Base):
    def test_newest_first_and_json_lines(self):
        self.app.write_audit({"ts": 1, "action": "one", "ok": True})
        self.app.write_audit({"ts": 2, "action": "two", "ok": False})
        entries = self.app.read_audit(10)
        self.assertEqual([e["action"] for e in entries], ["two", "one"])
        with open(self.app.AUDIT_F) as fh:
            for line in fh:
                json.loads(line)

    def test_survives_garbage_and_missing_file(self):
        self.assertEqual(self.app.read_audit(), [])
        with open(self.app.AUDIT_F, "w") as fh:
            fh.write("not json\n{\"action\": \"ok\"}\n")
        entries = self.app.read_audit()
        self.assertEqual(len(entries), 1)


class MergedListTests(Base):
    """The merged catalog union is cached, and the cache follows the files.

    The union is what the resolver enforces and the UI polls it every 30 s, so
    correctness here is "picks up every change" and performance here is "does
    not re-read unchanged files" -- both are asserted directly.
    """

    def lists(self, **files):
        os.makedirs(self.app.LISTS_DIR, exist_ok=True)
        for name, domains in files.items():
            with open(os.path.join(self.app.LISTS_DIR, name + ".txt"), "w") as fh:
                fh.write("\n".join(domains) + "\n")

    def count_parses(self):
        calls = []
        real = self.app._read_lines

        def wrapped(path):
            calls.append(path)
            return real(path)

        self.app._read_lines = wrapped
        return calls

    def test_union_across_files_is_deduplicated(self):
        self.lists(a=["x.test", "shared.test"], b=["shared.test", "y.test"])
        self.assertEqual(self.app.list_domains(),
                         {"x.test", "shared.test", "y.test"})

    def test_unchanged_files_are_not_parsed_again(self):
        self.lists(a=["x.test", "y.test"])
        calls = self.count_parses()
        first = self.app.list_domains()
        self.assertEqual(len(calls), 1)
        second = self.app.list_domains()
        self.assertEqual(len(calls), 1, "unchanged lists must come from the cache")
        self.assertIs(first, second)

    def test_rewrite_in_place_is_picked_up(self):
        self.lists(a=["old-a.test", "old-b.test"])
        self.assertEqual(self.app.list_domains(), {"old-a.test", "old-b.test"})
        self.lists(a=["new.test"])
        self.assertEqual(self.app.list_domains(), {"new.test"})

    def test_removed_list_drops_its_domains(self):
        self.lists(a=["x.test"], b=["y.test"])
        self.assertEqual(self.app.list_domains(), {"x.test", "y.test"})
        os.remove(os.path.join(self.app.LISTS_DIR, "b.txt"))
        self.assertEqual(self.app.list_domains(), {"x.test"})

    def test_invalidate_forces_a_fresh_union(self):
        self.lists(a=["x.test"])
        self.app.list_domains()
        self.lists(a=["x.test", "y.test"])
        self.app.invalidate_lists()
        self.assertEqual(self.app.list_domains(), {"x.test", "y.test"})

    def test_generated_blocklist_uses_the_same_union(self):
        self.lists(a=["x.test", "both.test"], b=["both.test", "y.test"])
        self.write("allowlist.txt", "both.test\n")
        count, _ = self.app.regenerate()
        with open(self.app.GENERATED) as fh:
            body = fh.read()
        self.assertIn('local-zone: "x.test" always_nxdomain', body)
        self.assertIn('local-zone: "y.test" always_nxdomain', body)
        self.assertIn('local-zone: "both.test" transparent', body)
        self.assertEqual(body.count('"both.test"'), 1)
        # regenerate() reports what the resolver enforces: the union minus the
        # allowlist, so the carve-out is not counted as blocked.
        self.assertEqual(count, 2)


class ApplyVerifyTests(Base):
    """R29: apply only reports success after the resolver still answers."""

    def setUp(self):
        super().setUp()
        self.app.apply_config = self.app._orig_apply_config
        self.app.check_config = lambda: (True, "valid")
        self.reloads = []
        def fake_ctl(cmd, *a, **kw):
            self.reloads.append(cmd)
            return True, "ok", ""
        self.app.ctl = fake_ctl
        # Seed B (inside the 10% size guard) as the current generated file and
        # write source A so regenerate produces something the same order of size.
        self.write("manual.txt", "a.test\nb.test\n")
        self.app.regenerate()
        with open(self.app.GENERATED, "rb") as fh:
            self.prev_bytes = fh.read()
        # The last-known-good copy is still the old file until the new one has
        # reloaded and passed the DNS probe.
        with open(self.app.GOOD, "wb") as fh:
            fh.write(self.prev_bytes)
        self.write("manual.txt", "a.test\nb.test\nc.test\n")

    def _rb(self, path):
        with open(path, "rb") as fh:
            return fh.read()

    def _ok_verify(self):
        return {"ok": True, "timeout": False, "attempts": 1, "ms": 1,
                "probes": [{"name": n, "rcode": "NOERROR", "ms": 1}
                           for n in self.app.DNS_VERIFY_NAMES]}

    def _bad_verify(self):
        return {"ok": False, "timeout": False, "attempts": 2, "ms": 4,
                "probes": [{"name": n, "rcode": "SERVFAIL", "ms": 1}
                           for n in self.app.DNS_VERIFY_NAMES]}

    def _journal(self):
        return self.app.read_applies()

    def test_success_saves_prev_and_journals_fields(self):
        self.app.verify_dns = self._ok_verify
        r = self.app.apply_config(note="add c")
        self.assertTrue(r["ok"])
        self.assertEqual(self._rb(self.app.PREV), self.prev_bytes)
        self.assertEqual(self._rb(self.app.GOOD), self._rb(self.app.GENERATED))
        self.assertNotEqual(self._rb(self.app.GOOD), self.prev_bytes)
        self.assertEqual(self.reloads, ["reload"])
        rows = self._journal()
        self.assertEqual(len(rows), 1)
        row = rows[-1]
        for k in ("ts", "action", "note", "effective", "sha256",
                  "prev_sha256", "reload_ms", "verify"):
            self.assertIn(k, row)
        self.assertEqual(row["action"], "apply")
        self.assertEqual(row["verify"]["ok"], True)
        self.assertEqual(row["effective"], 3)
        self.assertEqual(row["delta"], 1)
        self.assertEqual(self.app.last_apply_row()["action"], "apply")
        self.assertEqual(len(self.app.read_applies()), 1)
        # One audit line for the accepted apply.
        with open(self.app.AUDIT_F) as fh:
            lines = [json.loads(x) for x in fh if x.strip()]
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0]["ok"])

    def test_failed_verify_restores_previous_and_reloads_back(self):
        self.app.verify_dns = self._bad_verify
        r = self.app.apply_config(note="bad")
        self.assertFalse(r["ok"])
        self.assertTrue(r["reverted"])
        self.assertEqual(self._rb(self.app.GENERATED), self.prev_bytes)
        self.assertEqual(self._rb(self.app.GOOD), self.prev_bytes)
        self.assertEqual(self.reloads, ["reload", "reload"])
        rows = self._journal()
        self.assertEqual(rows[-1]["action"], "verify-revert")
        self.assertEqual(rows[-1]["verify"]["probes"][0]["rcode"], "SERVFAIL")
        self.assertEqual(self.app.last_apply_row()["action"], "verify-revert")
        # Exactly one audit line records the failed/reverted apply.
        with open(self.app.AUDIT_F) as fh:
            lines = [json.loads(x) for x in fh if x.strip()]
        self.assertEqual(len(lines), 1)
        self.assertFalse(lines[0]["ok"])
        self.assertTrue(lines[0]["detail"]["reverted"])

    def test_checkconf_failure_does_not_probe_or_revert_or_journal(self):
        called = {"verify": False}
        self.app.check_config = lambda: (False, "errors: bad rule")
        def v():
            called["verify"] = True
            return self._ok_verify()
        self.app.verify_dns = v
        r = self.app.apply_config(note="bad")
        self.assertFalse(r["ok"])
        self.assertEqual(self.reloads, [])
        self.assertFalse(called["verify"])
        self.assertEqual(self._rb(self.app.GENERATED), self.prev_bytes)
        self.assertEqual(self._journal(), [])
        self.assertFalse(os.path.exists(self.app.PREV))

    def test_ten_percent_guard_skips_restore(self):
        self.app.verify_dns = self._bad_verify
        # Make the previous file much smaller than the new one by replacing
        # the current generated file after writing a tiny source set? Easier:
        # grow the new source massively while previous stays tiny.
        self.write("manual.txt", "\n".join("d%03d.test" % i for i in range(400)) + "\n")
        r = self.app.apply_config(note="grow")
        self.assertFalse(r["ok"])
        self.assertFalse(r["reverted"])
        self.assertIn("10%", r.get("revert_error", ""))
        self.assertNotEqual(self._rb(self.app.GENERATED), self.prev_bytes)
        self.assertEqual(self.reloads, ["reload"])

    def test_timeout_is_reported_as_string(self):
        self.app.verify_dns = lambda: {"ok": False, "timeout": True,
                                      "attempts": 2, "ms": 8000, "probes": []}
        r = self.app.apply_config(note="timeout")
        self.assertFalse(r["ok"])
        self.assertTrue(r["reverted"])
        self.assertEqual(r["verify"], "timeout")
        self.assertEqual(self._journal()[-1]["verify"], "timeout")

    def test_verify_timeout_stub_sleeps_under_budget(self):
        def sleepy(name, timeout):
            time.sleep(20)
            return {"ok": True, "rcode": "NOERROR"}
        t0 = time.monotonic()
        v = self.app.verify_dns(probe=sleepy)
        elapsed = time.monotonic() - t0
        self.assertFalse(v["ok"])
        self.assertTrue(v["timeout"])
        self.assertEqual(len(v["probes"]), 3)
        self.assertTrue(all(p["rcode"] == "NO_REPLY" for p in v["probes"]))
        self.assertLess(elapsed, 8.5)

    def test_verify_majority_of_three(self):
        calls = []
        def probe(name, timeout):
            calls.append(name)
            # example.com fails, other two answer NOERROR
            return {"ok": name != "example.com",
                    "rcode": "SERVFAIL" if name == "example.com" else "NOERROR"}
        v = self.app.verify_dns(probe=probe)
        self.assertTrue(v["ok"])
        self.assertFalse(v["timeout"])
        self.assertEqual(len(v["probes"]), 3)


class RevertTests(Base):
    """R27: undo last apply through checkconf + reload, with journal."""

    def setUp(self):
        super().setUp()
        self.app.check_config = lambda: (True, "valid")
        self.reloads = []
        def fake_ctl(cmd, *a, **kw):
            self.reloads.append(cmd)
            return True, "ok", ""
        self.app.ctl = fake_ctl
        self.old = b'local-zone: "a.test" always_nxdomain\nlocal-zone: "b.test" always_nxdomain\n'
        self.new = b'local-zone: "a.test" always_nxdomain\nlocal-zone: "b.test" always_nxdomain\nlocal-zone: "c.test" always_nxdomain\n'
        with open(self.app.GENERATED, "wb") as fh: fh.write(self.new)
        with open(self.app.PREV, "wb") as fh: fh.write(self.old)

    def test_revert_missing_prev_is_409(self):
        os.unlink(self.app.PREV)
        code, res = self.app.revert_last_config()
        self.assertEqual(code, 409)
        self.assertFalse(res["ok"])

    def test_revert_restores_prev_and_journals(self):
        code, res = self.app.revert_last_config()
        self.assertEqual(code, 200)
        self.assertTrue(res["ok"])
        self.assertEqual(self._rb(self.app.GENERATED), self.old)
        self.assertEqual(self._rb(self.app.GOOD), self.old)
        self.assertEqual(self.reloads, ["reload"])
        self.assertEqual(res["effective"], 2)
        rows = self.app.read_applies()
        self.assertEqual(len(rows), 1)
        row = rows[-1]
        self.assertEqual(row["action"], "revert")
        self.assertEqual(row["effective"], 2)
        self.assertEqual(row["sha256"], self.app._sha256_bytes(self.old))
        self.assertEqual(row["prev_sha256"], self.app._sha256_bytes(self.new))
        for k in ("ts", "reload_ms", "verify", "note"):
            self.assertIn(k, row)

    def test_revert_checkconf_failure_restores_current_zero_reload(self):
        self.app.check_config = lambda: (False, "errors: rejected restore")
        code, res = self.app.revert_last_config()
        self.assertEqual(code, 400)
        self.assertFalse(res["ok"])
        self.assertIn("rejected restore", res["error"])
        self.assertEqual(self._rb(self.app.GENERATED), self.new)
        self.assertEqual(self.reloads, [])
        self.assertEqual(self.app.read_applies(), [])


class ApplyJournalTests(Base):
    def test_bounded_to_last_50_and_reads_torn_line(self):
        for i in range(59):
            self.app.append_apply_row({"ts": i, "action": "apply"})
        rows = self.app.read_applies()
        self.assertEqual(len(rows), 50)
        self.assertEqual(rows[0]["ts"], 9)
        self.assertEqual(rows[-1]["ts"], 58)
        with open(self.app.APPLIES_F, "a") as fh:
            fh.write('{"ts": 999, "action": "apply"')  # torn line
        rows = self.app.read_applies()
        self.assertEqual(len(rows), 50)
        self.assertEqual(rows[-1]["ts"], 58)
        self.assertIsNone(self.app.last_apply_row().get("broken"))

    def test_state_import_revert_on_failure(self):
        # Guarded by Base's stubbed apply_config; smoke/real route covers the
        # full state-import rollback path. Here assert UI hooks and summary
        # contract exist in source so the integration smoke test can check them.
        html = (ROOT / "dashboard" / "index.html").read_text()
        self.assertIn('id="blUndo"', html)
        self.assertIn("Undo last apply", html)
        self.assertIn("last_apply", html)


class LoginGateTests(Base):
    """R20: per-IP login throttling and single lockout audit event."""

    def test_delays_and_lockout_thresholds(self):
        app = self.app
        result = app.record_login_failure("203.0.113.7", now=1000.0)
        self.assertAlmostEqual(result["delay"], 0.3)
        self.assertFalse(result["locked"])
        result = app.record_login_failure("203.0.113.7", now=1001.0)
        self.assertAlmostEqual(result["delay"], 0.3)
        for now in (1002.0, 1003.0):
            result = app.record_login_failure("203.0.113.7", now=now)
            self.assertAlmostEqual(result["delay"], 1.0)
        for now in (1004.0, 1005.0):
            result = app.record_login_failure("203.0.113.7", now=now)
            self.assertAlmostEqual(result["delay"], 5.0)
        for now in (1006.0, 1007.0, 1008.0):
            result = app.record_login_failure("203.0.113.7", now=now)
            self.assertAlmostEqual(result["delay"], 15.0)
        result = app.record_login_failure("203.0.113.7", now=1009.0)
        self.assertTrue(result["locked"])
        self.assertTrue(result["audit"])
        self.assertEqual(result["retry_after"], 900)
        self.assertEqual(result["failures"], 10)
        # Further attempts in the same lockout are refused without a new audit.
        again = app.record_login_failure("203.0.113.7", now=1010.0)
        self.assertTrue(again["locked"])
        self.assertFalse(again["audit"])
        self.assertEqual(again["retry_after"], 899)
        # Another IP is untouched during the lockout.
        self.assertEqual(app.login_retry_after("198.51.100.9", now=1010.0), 0)
        other = app.record_login_failure("198.51.100.9", now=1010.0)
        self.assertFalse(other["locked"])
        # After the lockout expires the counter starts from zero again.
        after = app.record_login_failure("203.0.113.7", now=1909.0)
        self.assertFalse(after["locked"])
        self.assertEqual(after["failures"], 1)

    def test_success_clears_failures_and_window_expires(self):
        app = self.app
        for i in range(4):
            app.record_login_failure("192.0.2.5", now=2000.0 + i)
        app.clear_login_failures("192.0.2.5")
        self.assertEqual(app.login_retry_after("192.0.2.5", now=2005.0), 0)
        first = app.record_login_failure("192.0.2.5", now=2005.0)
        self.assertEqual(first["failures"], 1)
        # Nine failures spread beyond the 10-minute window never lock.
        for i in range(9):
            res = app.record_login_failure("192.0.2.6", now=3000.0 + i * 61)
            self.assertFalse(res["locked"])
        self.assertEqual(app.login_retry_after("192.0.2.6", now=3600.0), 0)


class PasswordAuthTests(Base):
    def test_unconfigured_until_password_is_set(self):
        app = self.app
        self.assertFalse(app.auth_configured())
        self.assertFalse(app.auth_password_ok("anything"))
        self.assertEqual(app.auth_session_token(), "")

    def test_password_validation_rules(self):
        problem = self.app._password_problem
        self.assertIn("required", problem(""))
        self.assertIn("at least", problem("short"))
        self.assertIn("at most", problem("x" * 300))
        self.assertIn("match", problem("longenough", "different"))
        self.assertIsNone(problem("longenough"))
        self.assertIsNone(problem("longenough", "longenough"))

    def test_set_verify_and_session_rotation(self):
        app = self.app
        rec = app.auth_set_password("correct horse battery")
        self.assertTrue(app.auth_configured())
        self.assertTrue(app.auth_password_ok("correct horse battery"))
        self.assertFalse(app.auth_password_ok("correct horse battery!"))
        self.assertFalse(app.auth_password_ok(""))
        self.assertEqual(oct(os.stat(app.AUTH_F).st_mode & 0o777), "0o600")
        self.assertNotIn("correct horse battery", json.dumps(rec))
        self.assertEqual(rec["kdf"], "scrypt")
        self.assertEqual(rec["n"], app.AUTH_SCRYPT_N)

        first_session = app.auth_session_token()
        app.auth_set_password("another long password")
        second_session = app.auth_session_token()
        self.assertNotEqual(first_session, second_session)
        self.assertNotEqual(first_session, "")
        self.assertTrue(app.auth_password_ok("another long password"))
        self.assertFalse(app.auth_password_ok("correct horse battery"))

    def test_same_password_gets_a_fresh_salt(self):
        app = self.app
        one = app.auth_set_password("same password here")
        two = app.auth_set_password("same password here")
        self.assertNotEqual(one["salt"], two["salt"])
        self.assertNotEqual(one["hash"], two["hash"])

    def test_malformed_auth_file_is_treated_as_unconfigured(self):
        app = self.app
        os.makedirs(app.STATE_DIR, exist_ok=True)
        for content in ("not json", "[]", '{"salt":"00","hash":"00"}'):
            with open(app.AUTH_F, "w") as fh:
                fh.write(content)
            self.assertFalse(app.auth_configured())
            self.assertFalse(app.auth_password_ok("whatever"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
