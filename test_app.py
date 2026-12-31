#!/usr/bin/env python3
"""Tests for Na Scam? (fake-alert forensics: match, diff, next ask,
family warning). It must never declare a message safe.
Run: python3 -m unittest -v  (stdlib only, no network)

Pinecone is tested with a fake gateway object — no real connector, no key.
"""
import json
import os
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

# Isolate the store before importing app.
_tmp = tempfile.mkdtemp(prefix="nascam-test-")
os.environ["DATA_FILE"] = str(Path(_tmp) / "scripts.json")
os.environ["SEED_DEMO"] = "0"
os.environ.pop("PINECONE_CONNECTION_ID", None)

import app  # noqa: E402

SCAM = ("Dear customer, your account will be blocked today. Verify your "
        "BVN now using this link to remove the restriction")
SUSPICIOUS = ("My cousin texted from a new number asking for airtime "
              "because his phone died")
NO_MATCH = ("Reminder: your electricity bill is due on Friday, pay through "
         "your usual banking app")


class LocalModeTest(unittest.TestCase):
    def setUp(self):
        app.reset_store(seed=False)

    def test_seed_adds_labelled_script_templates(self):
        added = app.seed_demo()
        self.assertEqual(len(added), len(app.SEEDED_SCRIPTS))
        scripts = app.list_scripts()
        self.assertEqual(len(scripts), len(app.SEEDED_SCRIPTS))
        # Every seeded script is labelled a template with a category, so
        # it is never passed off as a real victim's message.
        for script in scripts:
            self.assertTrue(script["seed"])
            self.assertTrue(script["category"])
        categories = " ".join(i["category"] for i in scripts)
        for kind in ("Fake bank", "POS reversal", "Job fee",
                     "Crypto doubling", "Family emergency"):
            self.assertIn(kind, categories)
        # Seeding twice does not duplicate.
        self.assertEqual(app.seed_demo(), [])
        self.assertEqual(len(app.list_scripts()), len(app.SEEDED_SCRIPTS))

    def test_reworded_scam_is_stamped_scam_match_with_original(self):
        app.seed_demo()
        r = app.check_message(SCAM, channel="WhatsApp")
        self.assertEqual((r["verdict"], r["stamp"]), ("scam", "SCAM MATCH"))
        self.assertEqual(r["channel"], "WhatsApp")
        self.assertEqual(r["mode"], "local")
        self.assertGreaterEqual(r["matches"][0]["percent"], 60)
        self.assertIn("BVN", r["matches"][0]["text"])
        self.assertIn("BVN phishing", r["matches"][0]["category"])
        self.assertTrue(r["matches"][0]["created_at"])
        # The receipt admits the original is a seeded template.
        self.assertTrue(r["matches"][0]["seed"])

    def test_every_seeded_script_catches_its_rewording(self):
        app.seed_demo()
        for text in [
            # Fake transfer alert
            "Credit Alert: 180,000 naira has entered your account. "
            "Please refund the extra money, I sent it by mistake",
            # POS reversal
            "Hello, I transferred money to your POS by mistake and my "
            "bank debited me. Reverse it to this number please",
            # Job fee
            "You have been shortlisted for the job. Pay the training "
            "fee and ID card fee today, no interview needed",
            # Crypto doubling
            "Invest your USDT with us and get double your crypto in "
            "one hour, guaranteed profit",
            # Family emergency
            "Mummy it is me, my phone was stolen and I am in hospital "
            "after an accident. This is my new number, send money "
            "urgently",
        ]:
            r = app.check_message(text)
            self.assertEqual((r["verdict"], r["stamp"]),
                             ("scam", "SCAM MATCH"), text)

    def test_suspicious_and_no_match_stamps(self):
        app.seed_demo()
        r = app.check_message(SUSPICIOUS)
        self.assertEqual((r["verdict"], r["stamp"]),
                         ("suspicious", "SUSPICIOUS"))
        r = app.check_message(NO_MATCH)
        # Never a safe verdict: no match means still verify.
        self.assertEqual((r["verdict"], r["stamp"]),
                         ("no_match", "NO MATCH FOUND"))
        self.assertTrue(r["still_verify"])
        self.assertIsNone(r["forensics"])
        self.assertIn("Still verify", r["predicted_next_ask"])
        self.assertIn("does NOT mean it is safe", r["family_warning"])
        self.assertLess(r["matches"][0]["percent"], 30)

    def test_exact_script_scores_100(self):
        app.seed_demo()
        r = app.check_message(app.SEEDED_SCRIPTS[1]["text"])
        self.assertEqual(r["matches"][0]["percent"], 100)
        self.assertEqual(r["stamp"], "SCAM MATCH")

    def test_empty_memory_is_no_match_still_verify(self):
        r = app.check_message(SCAM)
        self.assertEqual((r["verdict"], r["stamp"]),
                         ("no_match", "NO MATCH FOUND"))
        self.assertTrue(r["still_verify"])
        self.assertEqual(r["matches"], [])

    def test_own_script_carries_category_and_is_not_seeded(self):
        script, mode, warning = app.add_script(
            "Your parcel is held at customs, pay the clearance fee by "
            "transfer to release it today",
            category="Fake delivery fee")
        self.assertEqual((mode, warning), ("local", None))
        self.assertEqual(script["category"], "Fake delivery fee")
        self.assertFalse(script["seed"])
        r = app.check_message(
            "Pay a customs clearance fee by transfer today or your "
            "parcel will not be released")
        self.assertEqual(r["stamp"], "SCAM MATCH")
        self.assertEqual(r["matches"][0]["category"], "Fake delivery fee")
        self.assertFalse(r["matches"][0]["seed"])

    def test_add_then_delete(self):
        script, _mode, _warn = app.add_script("A script nobody should trust")
        self.assertTrue(app.delete_script(script["id"]))
        self.assertFalse(app.delete_script(script["id"]))
        self.assertEqual(app.list_scripts(), [])

    def test_embedding_is_deterministic_and_normalised(self):
        a, b = app.local_embed(SCAM), app.local_embed(SCAM)
        self.assertEqual(a, b)
        self.assertEqual(len(a), app.LOCAL_DIM)
        self.assertAlmostEqual(app.cosine(a, a), 1.0, places=6)

    def test_evidence_labels_local_fallback_honestly(self):
        ev = app.evidence()
        self.assertEqual(ev["app"], "na-scam")
        self.assertEqual(ev["verdict_stamps"],
                         {"scam": "SCAM MATCH", "suspicious": "SUSPICIOUS",
                          "no_match": "NO MATCH FOUND"})
        self.assertEqual(ev["configured_mode"], "local-demo-seed")
        self.assertIn("LOCAL FALLBACK", ev["embedding"])
        self.assertFalse(ev["pinecone_connection_id_set"])
        # Scam scripts live in their own Pinecone namespace.
        self.assertEqual(app.PINECONE_NAMESPACE, "scam-scripts")



class ForensicsTest(unittest.TestCase):
    """Fake-alert forensics: original, diff, next ask, family warning.
    All local computation, so the live diff demo works in fallback mode."""

    def setUp(self):
        app.reset_store(seed=False)
        app.seed_demo()

    def test_forensics_shows_original_diff_next_ask_and_warning(self):
        r = app.check_message(SCAM, channel="WhatsApp")
        f = r["forensics"]
        self.assertIsNotNone(f)
        self.assertIn("BVN", f["original_script"])
        self.assertIn("BVN phishing", f["category"])
        self.assertTrue(f["seed"])  # seeded template, labelled
        d = f["diff"]
        # Kept word for word, despite reordering.
        self.assertTrue(any("Verify your BVN" in k for k in d["kept"]))
        self.assertTrue(any("this link" in k for k in d["kept"]))
        # Added by the scammer, dropped from the original, reworded.
        self.assertTrue(any("Dear customer" in a for a in d["added"]))
        self.assertTrue(any("URGENT" in x for x in d["removed"]))
        self.assertTrue(any(c["original"].startswith("restricted")
                            and c["incoming"] == "restriction"
                            for c in d["changed"]))
        # Highlight segments carry every kind for the UI.
        kinds_in = {seg["kind"] for seg in d["segments_incoming"]}
        kinds_orig = {seg["kind"] for seg in d["segments_original"]}
        self.assertTrue({"kept", "added", "changed"} <= kinds_in)
        self.assertTrue({"kept", "removed", "changed"} <= kinds_orig)
        # Predicted next ask names the OTP/link trap for this family.
        self.assertIn("OTP", f["predicted_next_ask"])
        self.assertEqual(r["predicted_next_ask"], f["predicted_next_ask"])
        # Forwardable warning: stamp, category, next ask, safe action.
        w = f["family_warning"]
        self.assertEqual(r["family_warning"], w)
        for bit in ("WARNING", "SCAM MATCH", "BVN phishing", "WhatsApp",
                    "Do not click", "number on your card", "forward"):
            self.assertIn(bit, w)

    def test_fake_alert_diff_and_next_ask(self):
        r = app.check_message(
            "Credit Alert: 180,000 naira has entered your account. "
            "Please refund the extra money, I sent it by mistake")
        self.assertEqual(r["stamp"], "SCAM MATCH")
        d = r["forensics"]["diff"]
        self.assertTrue(any(c["original"] == "excess"
                            and c["incoming"] == "extra"
                            for c in d["changed"]))
        self.assertTrue(any("180,000" in a for a in d["added"]))
        self.assertIn("refund the 'excess'", r["predicted_next_ask"])
        self.assertIn("bank app", r["predicted_next_ask"])

    def test_exact_match_diff_is_empty(self):
        r = app.check_message(app.SEEDED_SCRIPTS[1]["text"])
        d = r["forensics"]["diff"]
        self.assertEqual((d["added"], d["removed"], d["changed"]),
                         ([], [], []))
        self.assertIn("Word for word", d["summary"])

    def test_every_seeded_family_has_a_next_ask(self):
        for script in app.SEEDED_SCRIPTS:
            ask = app.predicted_next_ask(script["category"], script["text"])
            self.assertGreater(len(ask), 40, script["category"])

    def test_family_warning_redacts_link_and_number(self):
        r = app.check_message(
            SCAM + " go to https://evil.example/verify or call "
                   "0803 123 4567 now")
        w = r["family_warning"]
        self.assertNotIn("evil.example", w)
        self.assertNotIn("0803", w)
        self.assertIn("[link removed]", w)

    def test_no_safe_verdict_anywhere(self):
        for text in (SCAM, SUSPICIOUS, NO_MATCH):
            r = app.check_message(text)
            blob = json.dumps(r).upper()
            self.assertNotIn("LOOKS " + "CLEAN", blob)
            self.assertIn(r["stamp"],
                          ("SCAM MATCH", "SUSPICIOUS", "NO MATCH FOUND"))
        self.assertNotIn("LOOKS " + "CLEAN",
                         json.dumps(app.evidence()).upper())


class FakeGateway:
    """Stands in for PineconeGateway; records calls, returns canned data."""
    instances = []

    def __init__(self):
        self.calls = []
        FakeGateway.instances.append(self)

    def embed(self, texts, input_type="passage"):
        self.calls.append(("embed", texts, input_type))
        return [[1.0] + [0.0] * (app.PINECONE_EMBED_DIM - 1) for _ in texts]

    def upsert(self, script_id, vector, metadata):
        self.calls.append(("upsert", script_id, len(vector), metadata))
        return {"upsertedCount": 1}

    def query(self, vector, top_k=3):
        self.calls.append(("query", len(vector), top_k))
        return [{
            "id": "abc123", "score": 0.92,
            "metadata": {"text": app.SEEDED_SCRIPTS[1]["text"],
                         "created_at": "2026-10-18T09:00:00+00:00",
                         "category": app.SEEDED_SCRIPTS[1]["category"],
                         "seed": True},
        }]


class BrokenGateway(FakeGateway):
    def embed(self, texts, input_type="passage"):
        raise app.PineconeError("embed: HTTP 502 gateway down")


class PineconeModeTest(unittest.TestCase):
    def setUp(self):
        app.reset_store(seed=False)
        app.seed_demo()
        self._orig_gw = app.PineconeGateway
        self._orig_conn = app.PINECONE_CONNECTION_ID
        app.PINECONE_CONNECTION_ID = "test-connection"
        FakeGateway.instances = []

    def tearDown(self):
        app.PineconeGateway = self._orig_gw
        app.PINECONE_CONNECTION_ID = self._orig_conn

    def test_check_uses_pinecone_and_92_percent_is_scam_match(self):
        app.PineconeGateway = FakeGateway
        r = app.check_message(SCAM, channel="SMS")
        self.assertEqual(r["mode"], "pinecone")
        self.assertEqual((r["verdict"], r["stamp"]), ("scam", "SCAM MATCH"))
        self.assertEqual(r["matches"][0]["percent"], 92)
        self.assertIn("BVN", r["matches"][0]["text"])
        self.assertTrue(r["matches"][0]["seed"])
        self.assertIn("BVN phishing", r["matches"][0]["category"])
        calls = [c[0] for c in FakeGateway.instances[-1].calls]
        self.assertEqual(calls, ["embed", "query"])

    def test_add_upserts_to_pinecone_with_metadata(self):
        app.PineconeGateway = FakeGateway
        script, mode, warning = app.add_script(
            "A brand new scam script", category="Fake delivery fee")
        self.assertEqual((mode, warning), ("pinecone", None))
        upserts = [c for c in FakeGateway.instances[-1].calls
                   if c[0] == "upsert"]
        self.assertEqual(len(upserts), 1)
        self.assertEqual(upserts[0][2], app.PINECONE_EMBED_DIM)
        self.assertEqual(upserts[0][3]["text"], "A brand new scam script")
        self.assertTrue(upserts[0][3]["created_at"])
        self.assertEqual(upserts[0][3]["category"], "Fake delivery fee")
        self.assertFalse(upserts[0][3]["seed"])

    def test_pinecone_failure_falls_back_loudly_not_silently(self):
        app.PineconeGateway = BrokenGateway
        r = app.check_message(SCAM)
        self.assertEqual(r["mode"], "local")
        self.assertEqual(r["stamp"], "SCAM MATCH")  # local memory catches it
        self.assertIn("Pinecone check failed", r["warning"])

    def test_gateway_url_shape(self):
        gw = self._orig_gw()
        self.assertTrue(gw.base.endswith("/pinecone/test-connection"))
        self.assertTrue(gw.base.startswith(app.GATEWAY_BASE))


class HttpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.reset_store(seed=True)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def _req(self, method, path, payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data, method=method,
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read() or b"{}")

    def test_homepage_and_health(self):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/",
                                    timeout=5) as r:
            html = r.read().decode()
        self.assertIn("Na Scam?", html)
        self.assertIn("SCAM MATCH", html)
        self.assertIn("SUSPICIOUS", html)
        self.assertIn("NO MATCH FOUND", html)
        self.assertIn("STILL VERIFY", html.upper())
        self.assertIn("Copy family warning", html)
        self.assertIn("What the scammer changed", html)
        self.assertIn("What they will likely ask next", html)
        self.assertNotIn("LOOKS " + "CLEAN", html)
        self.assertIn("SEEDED TEMPLATE", html)
        # The safety line ships in the UI, not just the README.
        self.assertIn("not proof", html)
        status, health = self._req("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(health["ok"])
        self.assertEqual(health["app"], "na-scam")

    def test_add_then_scam_check_over_http(self):
        status, added = self._req(
            "POST", "/api/scripts",
            {"text": "Your parcel is held, pay the clearance fee by transfer",
             "category": "Fake delivery fee"})
        self.assertEqual(status, 201)
        self.assertEqual(added["script"]["category"], "Fake delivery fee")
        self.assertFalse(added["script"]["seed"])
        status, r = self._req("POST", "/api/check",
                              {"text": SCAM, "channel": "WhatsApp"})
        self.assertEqual(status, 200)
        self.assertEqual((r["verdict"], r["stamp"]), ("scam", "SCAM MATCH"))
        self.assertTrue(r["matches"][0]["seed"])
        self.assertIn("diff", r["forensics"])
        self.assertIn("predicted_next_ask", r)
        self.assertIn("family_warning", r)
        status, ev = self._req("GET", "/api/evidence")
        self.assertIn("last_pinecone_call", ev)
        self.assertIn("configured_mode", ev)

    def test_validation(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._req("POST", "/api/check", {"text": "  "})
        self.assertEqual(ctx.exception.code, 400)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._req("POST", "/api/scripts", {"text": "x" * 1001})
        self.assertEqual(ctx.exception.code, 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)
