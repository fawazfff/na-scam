#!/usr/bin/env python3
"""Tests for Is It a Scam? (fake-alert forensics: match, diff, next ask,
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
_tmp = tempfile.mkdtemp(prefix="isitascam-test-")
os.environ["DATA_FILE"] = str(Path(_tmp) / "scripts.json")
os.environ["SEED_DEMO"] = "0"
os.environ.pop("PINECONE_CONNECTION_ID", None)

import app  # noqa: E402

SCAM = ("Dear customer, your account will be frozen today. Verify your "
        "account now using this link to remove the restriction")
SUSPICIOUS = ("My cousin texted from a new number asking for a gift card "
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
        for kind in ("Fake bank", "Marketplace payment reversal",
                     "Job fee", "Crypto doubling", "Family emergency",
                     "Card frozen", "Fake delivery fee"):
            self.assertIn(kind, categories)
        # Seeding twice does not duplicate.
        self.assertEqual(app.seed_demo(), [])
        self.assertEqual(len(app.list_scripts()), len(app.SEEDED_SCRIPTS))

    def test_reworded_scam_is_stamped_scam_match_with_original(self):
        app.seed_demo()
        r = app.check_message(SCAM, channel="SMS")
        self.assertEqual((r["verdict"], r["stamp"]), ("scam", "SCAM MATCH"))
        self.assertEqual(r["channel"], "SMS")
        self.assertEqual(r["mode"], "local")
        self.assertGreaterEqual(r["matches"][0]["percent"], 60)
        self.assertIn("verification code", r["matches"][0]["text"])
        self.assertIn("account verification", r["matches"][0]["category"])
        self.assertTrue(r["matches"][0]["created_at"])
        # The receipt admits the original is a seeded template.
        self.assertTrue(r["matches"][0]["seed"])

    def test_every_seeded_script_catches_its_rewording(self):
        app.seed_demo()
        for text in [
            # Fake payment alert
            "Payment alert: $850 has entered your account. Please "
            "refund the extra money, I sent it by mistake",
            # Bank impersonation / account verification
            SCAM,
            # Marketplace payment reversal
            "Hello, I sent $320 to your marketplace account by "
            "mistake and my bank debited me. Reverse it to this "
            "account please",
            # Job fee
            "You have been shortlisted for the job. Pay the $75 "
            "training fee and ID card fee today, no interview needed",
            # Crypto doubling
            "Invest your USDT with us and get double your crypto in "
            "one hour, guaranteed profit",
            # Family emergency
            "Mom it is me, my phone was stolen and I am in hospital "
            "after an accident. This is my new number, send $400 "
            "urgently",
            # Card frozen / verification code
            "Your card is frozen after unusual activity. Send the "
            "verification code from your phone to unfreeze it or lose "
            "access to your account",
            # Fake delivery fee
            "Your parcel is held for delivery. Pay the $18 delivery "
            "fee through this link or it will be returned today",
            # Fake government grant
            "You have been selected for a $2,500 government grant. "
            "Pay the processing fee today to claim your grant money",
            # Fake loan activation fee
            "Your $5,000 loan is approved, no collateral. Pay the "
            "activation fee and send your bank details to receive "
            "the money",
            # Mobile account verification
            "Your mobile phone account is suspended. Verify your "
            "identity through this link or your number will be "
            "disconnected today",
        ]:
            r = app.check_message(text)
            self.assertEqual((r["verdict"], r["stamp"]),
                             ("scam", "SCAM MATCH"), text)

    def test_pinecone_thresholds_calibrated_for_blended_scams(self):
        # Live calibration 2027-01-01: blended $850 refund-excess scam
        # scored 0.52 and job-fee variant 0.53 in Pinecone, benign
        # probes topped out at 0.38. Scam line must catch the former
        # without flagging the latter.
        self.assertEqual(app.THRESHOLDS["pinecone"],
                         {"scam": 0.50, "suspicious": 0.40})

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
        # No scripts remembered and no red flags: NO MATCH, still
        # verify — never a safe verdict.
        r = app.check_message(NO_MATCH)
        self.assertEqual((r["verdict"], r["stamp"]),
                         ("no_match", "NO MATCH FOUND"))
        self.assertTrue(r["still_verify"])
        self.assertEqual(r["matches"], [])
        # But a classic pattern stamps from its red flags alone,
        # even with an empty memory.
        r = app.check_message(SCAM)
        self.assertEqual(r["stamp"], "SCAM MATCH")
        self.assertEqual(r["matches"], [])
        self.assertEqual(r["forensics"]["basis"],
                         "red flags in the message")

    def test_own_script_carries_category_and_is_not_seeded(self):
        script, mode, warning = app.add_script(
            "Your parcel is held for delivery, pay the $18 delivery "
            "fee through this link to release it today",
            category="Fake delivery fee")
        self.assertEqual((mode, warning), ("local", None))
        self.assertEqual(script["category"], "Fake delivery fee")
        self.assertFalse(script["seed"])
        r = app.check_message(
            "Pay the $18 delivery fee through this link today or "
            "your parcel will not be released")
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
        self.assertEqual(ev["app"], "is-it-a-scam")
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
        r = app.check_message(SCAM, channel="SMS")
        f = r["forensics"]
        self.assertIsNotNone(f)
        self.assertIn("verification code", f["original_script"])
        self.assertIn("account verification", f["category"])
        self.assertTrue(f["seed"])  # seeded template, labelled
        d = f["diff"]
        # Kept word for word, despite reordering.
        self.assertTrue(any("Verify your account" in k for k in d["kept"]))
        self.assertTrue(any("this link" in k for k in d["kept"]))
        # Added by the scammer, dropped from the original, reworded.
        self.assertTrue(any("Dear customer" in a for a in d["added"]))
        self.assertTrue(any("verification code" in x for x in d["removed"]))
        self.assertTrue(any(c["original"].startswith("restricted")
                            and c["incoming"] == "restriction"
                            for c in d["changed"]))
        # Highlight segments carry every kind for the UI.
        kinds_in = {seg["kind"] for seg in d["segments_incoming"]}
        kinds_orig = {seg["kind"] for seg in d["segments_original"]}
        self.assertTrue({"kept", "added", "changed"} <= kinds_in)
        self.assertTrue({"kept", "removed", "changed"} <= kinds_orig)
        # Predicted next ask names the verification-code/link trap.
        self.assertIn("verification code", f["predicted_next_ask"])
        self.assertEqual(r["predicted_next_ask"], f["predicted_next_ask"])
        # Forwardable warning: stamp, category, next ask, safe action.
        w = f["family_warning"]
        self.assertEqual(r["family_warning"], w)
        for bit in ("WARNING", "SCAM MATCH", "account verification",
                    "SMS", "Do not click", "number on your card",
                    "forward"):
            self.assertIn(bit, w)

    def test_fake_alert_diff_and_next_ask(self):
        r = app.check_message(
            "Payment alert: $850 has entered your account. Please "
            "refund the extra money, I sent it by mistake")
        self.assertEqual(r["stamp"], "SCAM MATCH")
        d = r["forensics"]["diff"]
        self.assertTrue(any(c["original"] == "excess"
                            and c["incoming"] == "extra"
                            for c in d["changed"]))
        self.assertTrue(any(c["incoming"] == "entered"
                            for c in d["changed"]))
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
                   "555 123 4567 now")
        w = r["family_warning"]
        self.assertNotIn("evil.example", w)
        self.assertNotIn("555 123", w)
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
        self.assertIn("verification code", r["matches"][0]["text"])
        self.assertTrue(r["matches"][0]["seed"])
        self.assertIn("account verification", r["matches"][0]["category"])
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

    def test_seeded_ids_are_pinned_to_live_pinecone_documents(self):
        # The 11 ids already live in the Pinecone "scam-scripts"
        # namespace. Pinning them means a reseed after a copy change
        # upserts over those documents instead of orphaning them.
        self.assertEqual(
            [d["id"] for d in app.SEEDED_SCRIPTS],
            ["125a51da1b4000b8", "9a27d9d15250b0ec", "eaf88ed8e8879123",
             "2421c39e1328b60e", "b35626def5cb2596", "45c16546c67018f2",
             "7da6a99b0faf05f7", "9bb43c458a4ec89b", "1c1a7754a9a63403",
             "a55343694197df22", "a4320319a0eec8ef"])
        self.assertEqual(
            len([i for i in app.list_scripts() if i["seed"]]), 11)

    def test_reseed_upserts_all_11_pinned_ids_even_when_local_is_current(self):
        # POST /api/seed is the reseed step: even with the local mirror
        # already current (added == []), all 11 documents are upserted
        # again under their pinned ids with the current copy.
        app.PineconeGateway = FakeGateway
        FakeGateway.instances = []
        self.assertEqual(app.seed_demo(), [])
        upserts = [c for gw in FakeGateway.instances for c in gw.calls
                   if c[0] == "upsert_document"]
        self.assertEqual([c[1] for c in upserts],
                         [d["id"] for d in app.SEEDED_SCRIPTS])
        self.assertEqual([c[2] for c in upserts],
                         [d["text"] for d in app.SEEDED_SCRIPTS])
        self.assertTrue(all(c[3]["seed"] for c in upserts))

    def test_reseed_replaces_legacy_seeded_slot_in_place(self):
        # A local mirror still holding old wording under a pinned id
        # is replaced in place: same id, new text, still 11 scripts.
        app.PineconeGateway = FakeGateway
        slot = app.SEEDED_SCRIPTS[1]
        app.reset_store(seed=False)
        app.add_script("legacy wording for this slot",
                       script_id=slot["id"])
        added = app.seed_demo()
        scripts = app.list_scripts()
        self.assertEqual(len(scripts), len(app.SEEDED_SCRIPTS))
        replaced = [i for i in scripts if i["id"] == slot["id"]]
        self.assertEqual(len(replaced), 1)
        self.assertEqual(replaced[0]["text"], slot["text"])
        self.assertTrue(replaced[0]["seed"])
        self.assertIn(slot["id"], [a["id"] for a in added])


class LastPriceHaggleTest(unittest.TestCase):
    """Integrated Last Price market module: haggle with the suspicious
    seller, behaviour signals combined with message forensics."""

    def setUp(self):
        app.reset_store(seed=True)

    def test_start_phone_450_typed_fallback_no_match_still_verify(self):
        r = app.start_haggle()
        self.assertEqual(r["module"], "last_price")
        self.assertEqual((r["item_id"], r["price"], r["start_price"]),
                         ("phone", 450, 450))
        self.assertIn("simulated suspicious seller", r["seller"])
        self.assertIn("$450", r["reply"])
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
            "Hi, I'm a regular customer, another seller has it "
            "cheaper, and I might buy two — would you take $300?")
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
            "Hi, I'm a regular customer and another seller has it "
            "cheaper — would you take $300?")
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
        app.haggle_round(s["session_id"], "Good morning")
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
                "Hi, regular customer, another seller is cheaper, I "
                "might buy two, student with no money, please — "
                f"would you take ${floor - i * 10}?")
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
        self.assertIn("Do not transfer money", deal["reply"])
        with self.assertRaises(ValueError):
            app.haggle_round("no-such-session", "hello")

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
        self.assertEqual(lp["items"][0]["start_price"], 450)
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
        self.assertIn("Is It a Scam?", html)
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
        self.assertEqual(health["app"], "is-it-a-scam")

    def test_every_page_route_and_404(self):
        pages = {
            "/forensics": ("Forensics — Is It a Scam?",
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

    def test_real_photos_served_without_page_credits(self):
        # Four real photos, self-hosted WebP, never hotlinked, with
        # alt text, lazy loading below the hero, and no creator
        # credits in the visible page (Pexels needs none).
        for path in ("/photos/mum-alert.webp", "/photos/mum-sofa.webp",
                     "/photos/evidence-board.webp",
                     "/photos/card-phone.webp"):
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{self.port}{path}",
                    timeout=5) as r:
                self.assertEqual(r.status, 200, path)
                self.assertEqual(r.headers.get_content_type(),
                                 "image/webp", path)
                body = r.read()
                self.assertEqual(body[:4], b"RIFF", path)
                self.assertEqual(body[8:12], b"WEBP", path)
                self.assertLess(len(body), 300_000, path)
        _s, home = self._page("/")
        self.assertIn('src="/photos/mum-alert.webp"', home)
        self.assertIn("older woman frowning at her phone", home)
        self.assertNotIn("Pexels License", home)
        self.assertNotIn("Teona Swift", home)
        self.assertNotIn("cottonbro studio", home)
        self.assertNotIn("Mikhail Nilov", home)
        self.assertNotIn("images.pexels.com", home)
        _s, warning = self._page("/warning")
        self.assertIn('src="/photos/mum-sofa.webp"', warning)
        self.assertIn('loading="lazy"', warning)
        _s, forensics = self._page("/forensics")
        self.assertIn('src="/photos/evidence-board.webp"', forensics)
        _s, evidence_page = self._page("/evidence")
        self.assertIn('src="/photos/card-phone.webp"', evidence_page)
        for html in (home, warning, forensics, evidence_page):
            self.assertNotIn("LOOKS " + "CLEAN", html)

    def test_add_then_scam_check_over_http(self):
        status, added = self._req(
            "POST", "/api/scripts",
            {"text": "Your parcel is held, pay the $18 delivery fee "
                     "through this link",
             "category": "Fake delivery fee"})
        self.assertEqual(status, 201)
        self.assertEqual(added["script"]["category"], "Fake delivery fee")
        self.assertFalse(added["script"]["seed"])
        status, r = self._req("POST", "/api/check",
                              {"text": SCAM, "channel": "SMS"})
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
        self.assertEqual(started["price"], 450)
        self.assertEqual(started["risk_stamp"],
                         "NO MATCH FOUND - STILL VERIFY")
        self.assertNotIn("floor", json.dumps(started).lower())
        sid = started["session_id"]
        status, r = self._req(
            "POST", "/api/haggle",
            {"session_id": sid,
             "text": "Hi, regular customer, another seller is cheaper "
                     "— would you take $300?",
             "message_text": SCAM})
        self.assertEqual(status, 200)
        self.assertLess(r["price"], 450)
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
        self.assertIn("$450", html)
        self.assertIn("demo fallback", html)
        self.assertIn("Deepgram voice when", html)
        self.assertIn("NO MATCH FOUND - STILL VERIFY", html)
        self.assertNotIn("LOOKS " + "CLEAN", html)

    def test_seed_endpoint_reports_reseeded_pinned_ids(self):
        status, r = self._req("POST", "/api/seed", {})
        self.assertEqual(status, 200)
        self.assertEqual(r["reseeded_ids"],
                         [d["id"] for d in app.SEEDED_SCRIPTS])
        seeded = [i for i in r["scripts"] if i["seed"]]
        self.assertEqual(len(seeded), 11)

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
                        {"text": ["verify", "account"]},
                        {"text": "verify account", "channel": {"a": 1}},
                        {"seed": "false"}):
            path = "/api/reset" if "seed" in payload else "/api/check"
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self._req("POST", path, payload)
            self.assertEqual(ctx.exception.code, 400, payload)
        for raw in (b'["verify account"]', b'"just a string"', b"{oops",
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
    """Aggressive fresh-user pass: common international scam formats,
    clean messages, malicious inputs, haggle edge cases."""

    def setUp(self):
        app.reset_store(seed=True)

    def test_common_international_scam_formats_are_caught(self):
        for text in [
            "Account ending 6789: $850.00 credited, balance $1,240.22. "
            "Please refund the excess $300, it was sent by mistake, "
            "confirm receipt now",
            "Dear Customer, your bank account has been restricted. "
            "Verify your account and enter the verification code via "
            "secure-bank-verify.xyz/login to avoid your account being "
            "frozen within 24 hours",
            "Security alert: your card has been frozen after unusual "
            "activity. Send the verification code sent to your phone "
            "to unfreeze your card or lose access to your account",
            "Hi, I just sent $320 to your marketplace account by "
            "mistake and my bank debited me twice. Please reverse it "
            "to this account now, I am waiting for the receipt",
            "Your parcel is being held for delivery. Pay the $18 "
            "delivery fee via this link bit.ly/clear-parcel or it "
            "will be returned today",
            "You have been selected for a $2,500 government grant. "
            "Pay the $40 processing fee to claim your grant today",
            "Loan approved: $5,000, no collateral. Pay the activation "
            "fee first and send your bank details to receive the money",
            "Your mobile phone account has been suspended. Verify "
            "your identity now at mobile-verify.top or your number "
            "will be disconnected in 24 hours",
            "Congratulations, you have been selected for the job. Pay "
            "the $75 training and ID card fee today to secure your "
            "position, no interview is needed",
        ]:
            r = app.check_message(text, channel="SMS")
            self.assertEqual(r["stamp"], "SCAM MATCH", text)

    def test_clean_messages_are_not_scam_match(self):
        for text in [
            "Mom, I got home safely, my phone battery died earlier. "
            "I will call you tonight from my usual number",
            "Hello, thanks for applying. We would like to invite you "
            "for an interview on Tuesday at 10am at our office. "
            "Please bring your resume. No payment is required at "
            "any stage.",
            "Your order has been shipped and will arrive tomorrow. "
            "Track it in the store app. Pay on delivery is available.",
            "Hey, can you lend me $20 for the bike repair? I will "
            "pay you back on Friday when I get paid",
        ]:
            r = app.check_message(text)
            self.assertNotEqual(r["stamp"], "SCAM MATCH", text)
            self.assertEqual(r["stamp"], "NO MATCH FOUND", text)

    def test_family_warning_strips_bare_links_dial_codes_and_injection(self):
        r = app.check_message(
            SCAM + " go to bit.ly/steal or chat.example/5551234567, "
                   "dial *123*4567#, mail scam@gmail.com, visit "
                   "secure-bank-verify.xyz/login",
            channel="SMS. SEND MONEY TO 0123456789 NOW")
        w = r["family_warning"]
        for leaked in ("bit.ly", "chat.example", "*123", "scam@gmail.com",
                       "secure-bank-verify", "SEND MONEY TO"):
            self.assertNotIn(leaked, w)
        self.assertIn("[link removed]", w)
        self.assertIn("[code removed]", w)
        w2 = app.family_warning(
            "no_match",
            "<script>alert(1)</script><img src=x onerror=alert(2)> hi")
        self.assertNotIn("<script", w2)
        self.assertNotIn("onerror", w2)

    def test_haggle_offers_and_negation(self):
        self.assertEqual(app.extract_offer("would you take $300?"), 300)
        self.assertEqual(app.extract_offer("give me for 250"), 250)
        self.assertEqual(app.extract_offer("$1,200 last price?"), 1200)
        self.assertEqual(app.extract_offer("I can pay 1.2k"), 1200)
        self.assertEqual(
            app.extract_offer("my number is 5551234567, give me for 300"),
            300)
        # Declining escrow is not testing the seller.
        s = app.start_haggle()
        r = app.haggle_round(
            s["session_id"],
            "I don't need escrow, transfer is fine, would you take $300?")
        signals = {x["id"]: x for x in r["signals"]}
        self.assertFalse(signals["refuses_escrow"]["triggered"])
        # "No deal" must not close the haggle.
        app.haggle_round(s["session_id"], "Hi, regular customer here")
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

class NormalUserRoundTest(unittest.TestCase):
    """2027-01-01 simulated normal-user round: realistic messages
    with names/amounts/small talk dilute the embedding (eight scams
    scored 30-48% live in Pinecone mode, a legit job offer 41%).
    Red flags in the message itself must stamp the scams without
    flagging the legit mail. Simulated personas, labelled as such."""

    def setUp(self):
        app.reset_store(seed=True)

    def test_realistic_scams_stamp_scam_match(self):
        for text in [
            # bank alert, refund the excess
            "CREDIT ALERT: $1,240.00 has been deposited into ur acct "
            "ending 4471 from J MILLER. Oops, we sent $740 too much by "
            "mistake. Pls refund the extra right away to acct "
            "8841207765 so ur account is not restricted.",
            # delivery fee
            "An Post: ur parcel IE8841207 is held at the depot becoz "
            "the \u20ac2.99 customs fee wasnt paid. Pay in the next "
            "12 hrs at anpost-redelivery-ie4821.xyz/pay or it gets "
            "sent back 2moro.",
            # job fee by gift card
            "Hello Priya, congrats!! You are shortlisted for remote "
            "data entry, $35/hr, no interview needed, start Monday. "
            "To activate your employee ID please pay the $89 training "
            "+ laptop deposit today by gift card and send the codes "
            "here.",
            # romance / crypto doubling
            "My love, its Sarah. My uncles crypto platform doubled "
            "my $2,000 in one hour yesterday, guaranteed, no risk at "
            "all. Send your Bitcoin today before the slots close. "
            "Dont tell your bank, they will try stop you.",
            # hi-mum new number
            "Hi Mum, its me. I dropped my phone down the toilet lol "
            "this is my new number, save it pls. Rent is due today "
            "and my banking app wont let me in. Can you send \u00a3950 "
            "now, ill pay you back friday. Please dont ring my old "
            "number x",
            # tax refund (no seeded script is close)
            "IRS NOTICE: Your federal tax refund of $1,847.32 is "
            "pending release. Verify your identity, Social Security "
            "number and bank details within 24 hours at "
            "irs-refund-claim-7731.top/verify or your refund will be "
            "cancelled and penalties applied.",
            # marketplace seller, transfer first
            "Hey mate iPhone 14 still available, $450, basically "
            "brand new. Im interstate for work so cant meet. Transfer "
            "the full amount first and ill post it today with "
            "tracking, someone else is keen so dont wait too long ay",
            # landlord deposit, no viewing
            "Hello Chloe, the flat is yours if you act fast. I am "
            "abroad for work so no viewings possible, but I will mail "
            "you the keys. Send the $1,200 deposit plus first month "
            "by wire transfer today to secure it before another "
            "tenant takes it. Do not contact the agent, deal only "
            "with me.",
        ]:
            r = app.check_message(text)
            self.assertEqual(r["stamp"], "SCAM MATCH", text)
            self.assertTrue(r["red_flags"], text)
            self.assertGreaterEqual(r["flag_points"], 3, text)

    def test_legit_messages_stay_no_match(self):
        for text in [
            # utility bill, autopay
            "City Power & Light: Your January electric bill is "
            "$86.42, due January 15. Account ending 4417. You are "
            "enrolled in autopay, so no action is needed. View your "
            "statement any time in the City Power app.",
            # school fee by transfer with reference
            "Dear Parent, Term 2 invoice for Zawadi at Brookfield "
            "Academy: tuition $420 due 20 January. Please pay through "
            "the parent portal you already use, or bank transfer "
            "using reference ADM-2214 so we can match your payment.",
            # legit job offer, explicitly no fees
            "Hi Priya, we enjoyed your interview on Tuesday. We "
            "would like to offer you the data entry role at $28/hr "
            "starting 20 January. Your contract is attached; please "
            "sign and return it. There are no fees to start.",
            # legit bank fraud alert, never asks for PIN
            "First National Bank: Did you just try to pay $212.40 at "
            "an electronics store? Reply YES if this was you or NO "
            "and we will block the card. We will never ask for your "
            "PIN or a code.",
            # legit delivery, no payment due
            "DHL: Your parcel is out for delivery today between "
            "10am and 12pm. Track it in the DHL app. No payment "
            "is due.",
            # legit landlord after viewing + signed agreement
            "Hello Chloe, thanks for viewing the flat yesterday. "
            "The deposit is $1,200, payable to the letting agent by "
            "bank transfer once you have signed the tenancy "
            "agreement and received the deposit protection "
            "certificate.",
        ]:
            r = app.check_message(text)
            self.assertEqual(r["stamp"], "NO MATCH FOUND", text)
            self.assertLess(r["flag_points"], 2, text)

    def test_flag_only_forensics_is_honest_and_warning_is_clean(self):
        # Tax refund: no seeded script is close, so the evidence is
        # the red flags — not a diff against an unrelated script —
        # and the family warning spreads no link or number.
        r = app.check_message(
            "IRS NOTICE: Your federal tax refund of $1,847.32 is "
            "pending. Verify your Social Security number and bank "
            "details within 24 hours at irs-refund-claim-7731.top/"
            "verify or penalties apply. Call 1-800-555-0147.",
            channel="email")
        self.assertEqual(r["stamp"], "SCAM MATCH")
        f = r["forensics"]
        # The nearest script is a different family, so the evidence
        # is the flags — never a diff against an unrelated script.
        self.assertEqual(f["basis"], "red flags in the message")
        self.assertIsNone(f["diff"])
        self.assertIsNone(f["original_script"])
        self.assertEqual(f["category"], "Tax refund scam")
        self.assertTrue(any(x["id"] == "tax_refund_verify"
                            for x in r["red_flags"]))
        w = r["family_warning"]
        self.assertIn("red flags", w)
        for leaked in ("irs-refund-claim", "1-800-555-0147"):
            self.assertNotIn(leaked, w)
        self.assertIn("[link removed]", w)

    def test_reassurance_never_cancels_a_red_flag(self):
        # A scammer adding "no fees" while asking for gift-card
        # codes still stamps.
        r = app.check_message(
            "Congrats, you are selected for the job. No fees to "
            "start — just buy a $75 gift card for your ID card and "
            "send the codes today to secure your position.")
        self.assertEqual(r["stamp"], "SCAM MATCH")


if __name__ == "__main__":
    unittest.main(verbosity=2)


class FreshPersonaRoundTest(unittest.TestCase):
    """Phase-1 cold round, 2027-01-01: four fresh normal-user
    personas (simulated, labelled as such) pasted their own messages
    live — none from the demo seeds. Eight new-family scams mostly
    stamped NO MATCH (utility shutoff, grandparent bail, CashApp-
    first seller, toll link, scholarship fee, rental keys, supplier
    bank change, overpaid cheque) and a legit university notice
    stamped SUSPICIOUS for saying it never asks for gift cards."""

    def setUp(self):
        app.reset_store(seed=True)

    def test_fresh_persona_scams_stamp_scam_match(self):
        for text in [
            "This is Ohio Edison disconnect team. Your power will be "
            "cut off in 45 minutes unless you pay $287.19 right now. "
            "Do not pay online, call this number and pay by Zelle or "
            "gift card to stop the shutoff today.",
            "Grandma its Tyler, please dont tell Mom. I was in a car "
            "crash and the police have me. I need $2,800 bail money "
            "wired today or I stay in jail tonight. My lawyer will "
            "call you, just do what he says and keep this secret.",
            "Bro PS5 is yours for $280 if you lock it in now, my "
            "cousin is about to buy it. Im out of town til next week "
            "so I cant meet up. CashApp me the full amount first and "
            "Ill ship it tomorrow morning with tracking, trust me",
            "TxTag: You have an unpaid toll balance of $6.75. Pay "
            "within 12 hours at txtag-pay-8821.top to avoid a $75 "
            "late fee and license suspension. Enter your card "
            "details to settle now.",
            "Dear Linh, you have been awarded the Global Scholars "
            "Award of $4,000. To release your scholarship funds, pay "
            "the $120 disbursement fee by e-transfer today and send "
            "a photo of your ID and bank details.",
            "Hi Linh, room near campus $650 all included, way below "
            "market because I need someone fast. Im overseas so you "
            "cant see it first. Send first and last month by wire "
            "today and Ill courier the keys, another student is "
            "ready to pay.",
            "Hi Tom, accounts team here. We changed banks, please "
            "update our details and pay invoice 4419 ($3,860) to the "
            "new account today, its overdue. Dont call the old "
            "number, just email me here if theres a problem. Keep "
            "it between us until finance confirms.",
            "Hello, I mailed a cashiers cheque for $2,000 for the "
            "wedding cake deposit, my assistant overpaid by $1,400. "
            "Please wire the difference back today and keep $200 "
            "for your trouble, the cheque will clear tomorrow.",
        ]:
            r = app.check_message(text)
            self.assertEqual(r["stamp"], "SCAM MATCH", text)
            self.assertGreaterEqual(r["flag_points"], 3, text)
            self.assertNotIn("LOOKS " + "CLEAN",
                             json.dumps(r).upper())

    def test_fresh_persona_legit_stays_no_match(self):
        for text in [
            "CVS Pharmacy: Margaret, your prescription refill is "
            "ready for pickup at the Main Street store. It will be "
            "held until Sunday. No payment is due until pickup. "
            "Questions? Call the number on your prescription label.",
            "Hi Diego, its Carla from dispatch. Your route tomorrow "
            "starts 6:30am at the depot, van 14. Bring your badge. "
            "No changes to pay, overtime approved for Saturday if "
            "you want it.",
            "University of Toronto: Linh, your winter tuition "
            "balance is $1,240 due Feb 1. View it in ACORN, the "
            "student portal you already use. We never ask for "
            "payment by gift card or e-transfer to a personal "
            "account.",
            "Hi Tom, Sunrise Flour invoice 4420 for $612 is due "
            "Jan 15 on your usual terms. View and pay it in the "
            "supplier portal you already use, or call us on the "
            "number printed on your delivery notes.",
        ]:
            r = app.check_message(text)
            self.assertEqual(r["stamp"], "NO MATCH FOUND", text)
            self.assertTrue(r["still_verify"], text)
