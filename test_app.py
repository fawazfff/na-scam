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

    def upsert_document(self, script_id, text, metadata):
        self.calls.append(("upsert_document", script_id, text, metadata))
        return {"upserted_count": 1}

    def search(self, text, top_k=3):
        self.calls.append(("search", text, top_k))
        return [{
            "_id": "abc123", "_score": 0.92,
            "chunk_text": app.SEEDED_SCRIPTS[1]["text"],
            "created_at": "2026-10-18T09:00:00+00:00",
            "category": app.SEEDED_SCRIPTS[1]["category"],
            "seed": True,
        }]


class BrokenGateway(FakeGateway):
    def search(self, text, top_k=3):
        raise app.PineconeError("documents/search: HTTP 502 gateway down")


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
        self.assertEqual(calls, ["search"])

    def test_add_upserts_document_to_pinecone_with_metadata(self):
        app.PineconeGateway = FakeGateway
        script, mode, warning = app.add_script(
            "A brand new scam script", category="Fake delivery fee")
        self.assertEqual((mode, warning), ("pinecone", None))
        upserts = [c for c in FakeGateway.instances[-1].calls
                   if c[0] == "upsert_document"]
        self.assertEqual(len(upserts), 1)
        self.assertEqual(upserts[0][2], "A brand new scam script")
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

    def test_gateway_documents_paths_and_payloads(self):
        # Document-schema index: legacy vectors/upsert is rejected live,
        # so paths must be namespaces/<ns>/documents/{upsert,search}.
        gw = self._orig_gw()
        gw.prefix = "indexes/deja-vu"
        seen = []
        gw._post = lambda path, payload, operation: seen.append(
            (path, payload, operation)) or {"matches": []}
        gw.upsert_document("id1", "scam text",
                           {"category": "Cat", "seed": True,
                            "created_at": "2026-12-31T00:00:00+00:00"})
        gw.search("query text", top_k=3)
        self.assertEqual(
            seen[0][0],
            "indexes/deja-vu/namespaces/%s/documents/upsert"
            % app.PINECONE_NAMESPACE)
        doc = seen[0][1]["documents"][0]
        self.assertEqual((doc["_id"], doc["chunk_text"], doc["title"]),
                         ("id1", "scam text", "Cat"))
        self.assertEqual(
            seen[1][0],
            "indexes/deja-vu/namespaces/%s/documents/search"
            % app.PINECONE_NAMESPACE)
        self.assertEqual(seen[1][1]["score_by"],
                         [{"type": "embed", "fields": ["chunk_text"],
                           "query": "query text"}])

    def test_reseed_id_is_deterministic(self):
        a, _, _ = app.add_script("Same script twice please")
        b, _, _ = app.add_script("Same script twice please")
        self.assertEqual(a["id"], b["id"])


class LastPriceHaggleTest(unittest.TestCase):
    """Integrated Last Price market module: haggle with the suspicious
    seller, behaviour signals combined with message forensics."""

    def setUp(self):
        app.reset_store(seed=True)

    def test_start_phone_180k_typed_fallback_no_match_still_verify(self):
        r = app.start_haggle()
        self.assertEqual(r["module"], "last_price")
        self.assertEqual((r["item_id"], r["price"], r["start_price"]),
                         ("phone", 180000, 180000))
        self.assertIn("simulated suspicious seller", r["seller"])
        self.assertIn("Mama Last Price", r["reply"])
        # Typed haggle is the labelled demo fallback; Deepgram is the
        # voice path only when that connector is live (it is not here).
        self.assertEqual(r["voice_mode"], "typed-demo-fallback")
        self.assertIn("demo fallback", r["voice_label"])
        self.assertIn("Deepgram", r["voice_label"])
        self.assertEqual(r["risk_stamp"], "NO MATCH FOUND - STILL VERIFY")
        self.assertTrue(r["still_verify"])
        self.assertEqual({s["id"] for s in r["signals"]},
                         {"drops_too_fast", "refuses_escrow",
                          "pressure_tactics", "price_too_good"})
        self.assertFalse(any(s["triggered"] for s in r["signals"]))
        # The secret bottom price never reaches the client.
        self.assertNotIn("floor", json.dumps(r).lower())

    def test_drops_too_fast_and_pressure_stamp_suspicious(self):
        s = app.start_haggle()
        r = app.haggle_round(
            s["session_id"],
            "Mama abeg, I be regular customer, other seller dey sell am "
            "cheaper, I go buy plenty — give me for 100,000")
        self.assertLess(r["price"], r["start_price"] * 0.75)
        signals = {x["id"]: x for x in r["signals"]}
        self.assertTrue(signals["drops_too_fast"]["triggered"])
        self.assertTrue(signals["pressure_tactics"]["triggered"])
        self.assertEqual(r["risk_stamp"], "SUSPICIOUS")
        self.assertNotIn("floor", json.dumps(r).lower())

    def test_refuses_escrow_combines_to_scam_match(self):
        s = app.start_haggle()
        app.haggle_round(
            s["session_id"],
            "Mama abeg, I be regular customer, other seller dey sell am "
            "cheaper — give me for 100,000")
        r = app.haggle_round(
            s["session_id"],
            "Can we use escrow, or pay on delivery after I inspect it?")
        signals = {x["id"]: x for x in r["signals"]}
        self.assertTrue(signals["refuses_escrow"]["triggered"])
        self.assertIn("Transfer the money first", r["reply"])
        self.assertEqual(r["risk_stamp"], "SCAM MATCH")
        self.assertEqual(r["combined_risk"]["stamp"], "SCAM MATCH")

    def test_seller_signals_combine_with_message_forensics(self):
        # A scam-matching message alone already stamps the combined
        # risk SCAM MATCH, before any haggle round.
        s = app.start_haggle(message_text=SCAM)
        self.assertEqual(s["risk_stamp"], "SCAM MATCH")
        self.assertEqual(s["combined_risk"]["forensics_points"], 50)
        self.assertEqual(s["combined_risk"]["forensics"]["verdict"], "scam")
        # A message check on its own combines only its own forensics:
        # another visitor's haggle must never change your verdict, and
        # a fresh haggle must not inherit a stranger's scam check.
        app.reset_store(seed=True)
        s = app.start_haggle()
        app.haggle_round(s["session_id"], "Good morning mama")
        check = app.check_message(SCAM)
        self.assertEqual(check["combined_risk"]["stamp"], "SCAM MATCH")
        self.assertEqual(check["combined_risk"]["haggle_signal_points"], 0)
        fresh = app.start_haggle()
        self.assertEqual(fresh["risk_stamp"], "NO MATCH FOUND - STILL VERIFY")
        self.assertEqual(fresh["combined_risk"]["forensics_points"], 0)

    def test_secret_bottom_price_guarded_and_never_sent(self):
        s = app.start_haggle()
        floor = app.HAGGLE_ITEMS["phone"]["floor_price"]  # server-side only
        price = s["price"]
        for i in range(25):
            r = app.haggle_round(
                s["session_id"],
                "Mama abeg regular customer, other seller cheaper, buy "
                f"plenty, student no money, give me for {floor - i * 1000:,}")
            self.assertGreaterEqual(r["price"], floor)
            self.assertLessEqual(r["price"], price)  # never rises
            price = r["price"]
            blob = json.dumps(r).lower()
            self.assertNotIn("floor", blob)
            self.assertNotIn("looks " + "clean", blob)
            if r["status"] != "haggling":
                break

    def test_deal_and_risk_carry_combined_stamp(self):
        s = app.start_haggle()
        app.haggle_round(s["session_id"],
                         "Can we use escrow or meet in person first?")
        risk = app.haggle_risk(s["session_id"])
        self.assertIn(risk["risk_stamp"],
                      ("SCAM MATCH", "SUSPICIOUS",
                       "NO MATCH FOUND - STILL VERIFY"))
        self.assertTrue(any(x["id"] == "refuses_escrow" and x["triggered"]
                            for x in risk["signals"]))
        deal = app.haggle_deal(s["session_id"])
        self.assertEqual(deal["status"], "deal")
        self.assertEqual(deal["risk_stamp"], risk["risk_stamp"])
        self.assertIn("No transfer money", deal["reply"])
        with self.assertRaises(ValueError):
            app.haggle_round("no-such-session", "hello mama")

    def test_evidence_shows_last_price_module_and_combined_risk(self):
        s = app.start_haggle(message_text=SCAM)
        app.haggle_round(s["session_id"], "Can we use escrow?")
        ev = app.evidence()
        lp = ev["last_price"]
        self.assertEqual(lp["module"], "last_price")
        self.assertEqual(lp["voice_mode"], "typed-demo-fallback")
        self.assertFalse(lp["deepgram_connection_id_set"])
        self.assertIn("drops_too_fast", lp["signals_computed"])
        self.assertIn("refuses_escrow", lp["signals_computed"])
        self.assertEqual(lp["items"][0]["start_price"], 180000)
        self.assertNotIn("floor_price", json.dumps(ev))
        self.assertEqual(ev["combined_risk"]["stamp"], "SCAM MATCH")
        self.assertEqual(lp["combined_risk"]["stamp"], "SCAM MATCH")
        self.assertNotIn("LOOKS " + "CLEAN", json.dumps(ev).upper())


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

    def _page(self, path):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}",
                                    timeout=5) as r:
            return r.status, r.read().decode()

    def test_homepage_and_health(self):
        status, html = self._page("/")
        self.assertEqual(status, 200)
        self.assertIn("Na Scam?", html)
        self.assertIn("SCAM MATCH", html)
        self.assertIn("SUSPICIOUS", html)
        self.assertIn("NO MATCH FOUND", html)
        self.assertIn("STILL VERIFY", html.upper())
        self.assertNotIn("LOOKS " + "CLEAN", html)
        # The safety line ships in the UI, not just the README.
        self.assertIn("not proof", html)
        # Real multi-page site: nav to every page, active state on
        # Check, favicon/logo, title + meta/OG.
        for href in ('href="/"', 'href="/forensics"', 'href="/haggle"',
                     'href="/warning"', 'href="/evidence"'):
            self.assertIn(href, html)
        self.assertIn('class="active" aria-current="page">Check</a>', html)
        self.assertIn('rel="icon"', html)
        self.assertIn("/favicon.svg", html)
        self.assertIn('property="og:title"', html)
        self.assertIn('name="description"', html)
        self.assertIn("prefers-reduced-motion", html)
        status, health = self._req("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(health["ok"])
        self.assertEqual(health["app"], "na-scam")

    def test_every_page_route_and_404(self):
        pages = {
            "/forensics": ("Forensics — Na Scam?",
                           "What the scammer changed"),
            "/haggle": ("Haggle with the suspicious seller",
                        "Last Price market module"),
            "/warning": ("Warn your family", "Copy family warning"),
            "/evidence": ("Evidence", "Known scam scripts in memory"),
        }
        for path, (title, marker) in pages.items():
            status, html = self._page(path)
            self.assertEqual(status, 200, path)
            self.assertIn(f"<title>{title}", html, path)
            self.assertIn(marker, html, path)
            self.assertIn('aria-current="page"', html, path)
            self.assertIn('property="og:description"', html, path)
        # Forensics/warning carry the shared result renderers.
        _s, forensics = self._page("/forensics")
        self.assertIn("What they will likely ask next", forensics)
        self.assertIn("SEEDED TEMPLATE", forensics)
        # Unknown page: a real HTML 404 with nav, not JSON.
        try:
            self._page("/no-such-page")
            self.fail("expected 404")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 404)
            body = e.read().decode()
            self.assertIn("404 — no match found", body)
            self.assertIn('href="/forensics"', body)
        # Unknown API route stays JSON 404; favicon + logo resolve.
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._req("GET", "/api/nope")
        self.assertEqual(ctx.exception.code, 404)
        for path in ("/favicon.svg", "/favicon.ico", "/logo.png",
                     "/robots.txt"):
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{self.port}{path}",
                    timeout=5) as r:
                self.assertEqual(r.status, 200, path)
                self.assertTrue(r.read(), path)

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

    def test_haggle_deal_risk_over_http(self):
        self._req("POST", "/api/reset", {"seed": True})
        status, started = self._req(
            "POST", "/api/haggle", {"action": "start", "item_id": "phone"})
        self.assertEqual(status, 200)
        self.assertEqual(started["price"], 180000)
        self.assertEqual(started["risk_stamp"],
                         "NO MATCH FOUND - STILL VERIFY")
        self.assertNotIn("floor", json.dumps(started).lower())
        sid = started["session_id"]
        status, r = self._req(
            "POST", "/api/haggle",
            {"session_id": sid,
             "text": "Mama abeg regular customer, other seller cheaper, "
                     "give me for 100,000",
             "message_text": SCAM})
        self.assertEqual(status, 200)
        self.assertLess(r["price"], 180000)
        self.assertEqual(r["risk_stamp"], "SCAM MATCH")  # forensics+signals
        status, risk = self._req("GET", f"/api/haggle/risk?session_id={sid}")
        self.assertEqual(status, 200)
        self.assertEqual(risk["risk_stamp"], "SCAM MATCH")
        status, risk2 = self._req("POST", "/api/haggle/risk",
                                  {"session_id": sid})
        self.assertEqual(risk2["risk_stamp"], "SCAM MATCH")
        status, deal = self._req("POST", "/api/haggle/deal",
                                 {"session_id": sid})
        self.assertEqual(deal["status"], "deal")
        self.assertEqual(deal["risk_stamp"], "SCAM MATCH")
        status, ev = self._req("GET", "/api/evidence")
        self.assertEqual(ev["last_price"]["module"], "last_price")
        self.assertEqual(ev["combined_risk"]["stamp"], "SCAM MATCH")
        self.assertNotIn("floor_price", json.dumps(ev))
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/haggle",
                                    timeout=5) as resp:
            html = resp.read().decode()
        self.assertIn("Haggle with the suspicious seller", html)
        self.assertIn("Last Price market module", html)
        self.assertIn("₦180,000", html)
        self.assertIn("demo fallback", html)
        self.assertIn("Deepgram voice when", html)
        self.assertIn("NO MATCH FOUND - STILL VERIFY", html)
        self.assertNotIn("LOOKS " + "CLEAN", html)

    def test_validation(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._req("POST", "/api/check", {"text": "  "})
        self.assertEqual(ctx.exception.code, 400)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._req("POST", "/api/scripts", {"text": "x" * 1001})
        self.assertEqual(ctx.exception.code, 400)

    def test_type_confusion_and_bad_bodies_are_400_not_crashes(self):
        # Non-object JSON used to crash the handler (gateway 504);
        # null/list/number text used to be stringified and accepted.
        for payload in ({"text": None}, {"text": 12345},
                        {"text": ["verify", "bvn"]},
                        {"text": "verify BVN", "channel": {"a": 1}},
                        {"seed": "false"}):
            path = "/api/reset" if "seed" in payload else "/api/check"
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self._req("POST", path, payload)
            self.assertEqual(ctx.exception.code, 400, payload)
        for raw in (b'["verify bvn"]', b'"just a string"', b"{oops",
                    b'{"text":"' + b"x" * 20000 + b'"}'):
            req = urllib.request.Request(
                f"http://127.0.0.1:{self.port}/api/check", data=raw,
                method="POST",
                headers={"Content-Type": "application/json"})
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 400, raw[:30])
        # HEAD works, wrong methods are a clean 405.
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/",
                                     method="HEAD")
        with urllib.request.urlopen(req, timeout=5) as r:
            self.assertEqual(r.status, 200)
            self.assertEqual(r.read(), b"")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._req("PUT", "/api/check", {"text": "hi"})
        self.assertEqual(ctx.exception.code, 405)


class RegressionTest(unittest.TestCase):
    """Aggressive fresh-user pass: real Nigerian formats, clean
    messages, malicious inputs, haggle edge cases."""

    def setUp(self):
        app.reset_store(seed=True)

    def test_real_nigerian_scam_formats_are_caught(self):
        for text in [
            "Acct: 012****789 Amt: NGN 250,000.00 CR Bal: NGN 310,450.22 "
            "Desc: TRF FRM IBRAHIM MUSA. Kindly refund the excess 50,000 "
            "to 0123456789 GTB, it was sent by mistake, confirm receipt now",
            "Dear Customer, your GTB account has been restricted due to "
            "incomplete BVN verification. Kindly update your BVN now via "
            "gtbank-verify.xyz/login to avoid account closure within 24hrs",
            "OPay: Your account will be upgraded to Tier 3. Send the OTP "
            "code sent to your phone to complete verification or your "
            "wallet will be blocked",
            "Hello, I just transferred 80k to your POS but my bank "
            "debited me twice. Abeg reverse 80,000 to my Opay "
            "08031234567 now, I dey wait for receipt",
            "Your parcel from abroad is held at customs. Pay N8,500 "
            "clearance fee via this link bit.ly/clear-parcel or it will "
            "be returned today",
            "FG Youth Empowerment Grant: you have been selected for "
            "N200,000. Pay N3,000 processing fee to claim your grant today",
            "Quick loan approved N500,000 no collateral. Pay N5,000 "
            "activation fee first and send your BVN to receive disbursement",
            "NIMC: Your NIN has been suspended. Verify now at "
            "nimc-verify.top or your SIM will be blocked in 24 hours",
            "Customer, dem don block your account because your BVN never "
            "complete. Click this link verify am now or account go close today",
        ]:
            r = app.check_message(text, channel="WhatsApp")
            self.assertEqual(r["stamp"], "SCAM MATCH", text)

    def test_clean_messages_are_not_scam_match(self):
        for text in [
            "Mummy, I reached Lagos safely, my phone battery died "
            "earlier. I will call you tonight from my usual number",
            "Hello Fawaz, thanks for applying. We would like to invite "
            "you for an interview on Tuesday at 10am at our Ikeja office. "
            "Please bring your CV. No payment is required at any stage.",
            "Your Jumia order has been shipped and will arrive tomorrow. "
            "Track it in the Jumia app. Pay on delivery is available.",
            "Bro abeg send me the 20k for the generator repair, I go "
            "return am on Friday when salary drop",
        ]:
            r = app.check_message(text)
            self.assertNotEqual(r["stamp"], "SCAM MATCH", text)
            self.assertEqual(r["stamp"], "NO MATCH FOUND", text)

    def test_family_warning_strips_bare_links_ussd_and_injection(self):
        r = app.check_message(
            SCAM + " go to bit.ly/steal or wa.me/2348031234567, dial "
                   "*901*1234#, mail scam@gmail.com, visit "
                   "gtbank-verify.xyz/login",
            channel="WhatsApp. SEND MONEY TO 0123456789 NOW")
        w = r["family_warning"]
        for leaked in ("bit.ly", "wa.me", "*901", "scam@gmail.com",
                       "gtbank-verify", "SEND MONEY TO"):
            self.assertNotIn(leaked, w)
        self.assertIn("[link removed]", w)
        self.assertIn("[code removed]", w)

    def test_haggle_offers_and_negation(self):
        self.assertEqual(app.extract_offer("give me for 100k abeg"), 100000)
        self.assertEqual(app.extract_offer("₦90k last price?"), 90000)
        self.assertEqual(app.extract_offer("I fit pay 1.5m"), 1500000)
        self.assertEqual(
            app.extract_offer("my number na 08031234567, give me for 100000"),
            100000)
        # Declining escrow is not testing the seller.
        s = app.start_haggle()
        r = app.haggle_round(
            s["session_id"],
            "I no need escrow, transfer is fine, give me for 100,000")
        signals = {x["id"]: x for x in r["signals"]}
        self.assertFalse(signals["refuses_escrow"]["triggered"])
        # "No deal" must not close the haggle.
        app.haggle_round(s["session_id"], "Mama abeg regular customer")
        r = app.haggle_round(s["session_id"], "no deal, price too high")
        self.assertEqual(r["status"], "haggling")

    def test_duplicate_script_is_one_memory(self):
        before = len(app.list_scripts())
        a, _m, _w = app.add_script("A brand new scam script for dedupe")
        b, _m, _w = app.add_script("  a brand   new scam script for dedupe ")
        self.assertEqual(a["id"], b["id"])
        self.assertEqual(len(app.list_scripts()), before + 1)

    def test_diff_survives_repeated_token_wall(self):
        import time
        wall = " ".join(["verify"] * 500)
        t0 = time.time()
        d = app.diff_scripts(wall, wall)
        self.assertLess(time.time() - t0, 2.0)
        self.assertEqual(d["added"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
