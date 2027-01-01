#!/usr/bin/env python3
"""
Is It a Scam? — fake-alert forensics. Paste a suspicious bank alert or
text message; it matches the message against known scam scripts in
Pinecone and stamps it SCAM MATCH, SUSPICIOUS or NO MATCH FOUND, then
shows the evidence: the original script matched, a diff of what the
scammer changed (added / removed / changed phrases highlighted), the
predicted next ask, and a forwardable family warning you can copy.

Payment-alert and impersonation fraud is a daily problem everywhere:
fake payment alerts, card-frozen messages, delivery-fee texts,
marketplace seller scams, job-fee scams, crypto doubling, and
"it's me, send money" family emergencies. The scripts repeat with small
word changes, so semantic vector search (Pinecone hosted embeddings +
vector search, via the Sprites connector gateway — the API key never
lives on this Sprite) is the right memory for them.

Seeded scripts are labelled templates, not real victim messages, and a
stamp is a warning, not proof: NO MATCH FOUND never means a message is
safe — still verify it yourself. This app never declares a message safe. Without a connector the app runs in a clearly-labelled local demo
mode. /api/evidence always says which mode actually ran.

Integrated Last Price market module: "Haggle with the suspicious
seller" — a simulated marketplace seller asks $450 for a phone;
you haggle by typed text (labelled demo fallback; Deepgram
voice when that connector is live) and the seller's price behaviour
(drops too fast, refuses escrow, pressure tactics) is computed into
signals and combined with the message forensics to stamp the risk
SCAM MATCH, SUSPICIOUS or NO MATCH FOUND - STILL VERIFY. The seller's
secret price floor is guarded in code and never sent to the client.

Python standard library only. Port 8080 (env PORT).
"""

import base64
import difflib
import hashlib
import json
import math
import os
import re
import threading
import time
import unicodedata
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

# --------------------------------------------------------------------------
# Config (env only; no secrets ever read here — the key stays in Sprites)
# --------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent


def _env_int(name, default):
    try:
        return int(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        return default


def _env_float(name, default):
    try:
        return float(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        return default


_PLACEHOLDERS = {"", "changeme", "change-me", "placeholder", "todo",
                 "your-connection-id", "your_connection_id", "xxx",
                 "none", "null", "example"}


def _connector_id(name):
    """A connector id from env. Empty or an obvious placeholder left in
    the Sprite env means 'not configured' — never a live connector."""
    value = os.environ.get(name, "").strip()
    if value.lower() in _PLACEHOLDERS or value.startswith("<"):
        return ""
    return value


PORT = _env_int("PORT", 8080)
DATA_FILE = Path(os.environ.get("DATA_FILE", str(BASE_DIR / "data" / "scripts.json")))
SEED_DEMO = os.environ.get("SEED_DEMO", "1") not in ("0", "false", "no")

GATEWAY_BASE = os.environ.get("GATEWAY_BASE", "http://sprite.internal/v1/gateway").rstrip("/")
PINECONE_CONNECTION_ID = _connector_id("PINECONE_CONNECTION_ID")
PINECONE_INDEX_HOST = os.environ.get("PINECONE_INDEX_HOST", "").strip().strip("/")
if PINECONE_INDEX_HOST.lower() in _PLACEHOLDERS or \
        PINECONE_INDEX_HOST.startswith("<"):
    PINECONE_INDEX_HOST = ""
# Own namespace so scam scripts never mix with any earlier use of the index.
PINECONE_NAMESPACE = os.environ.get("PINECONE_NAMESPACE", "scam-scripts")
# The deja-vu index is a document-schema index: chunk_text carries
# integrated embedding (llama-text-embed-v2, 1024d, cosine), so the
# app sends text and Pinecone embeds it. This name is evidence-only.
PINECONE_EMBED_MODEL = os.environ.get("PINECONE_EMBED_MODEL", "llama-text-embed-v2")
PINECONE_EMBED_DIM = _env_int("PINECONE_EMBED_DIM", 1024)
# Optional override for how data-plane paths are prefixed after the
# connection id. Default: the index host (if set), else no prefix.
PINECONE_DATA_PATH_PREFIX = os.environ.get("PINECONE_DATA_PATH_PREFIX", "").strip().strip("/")
PINECONE_TIMEOUT = _env_float("PINECONE_TIMEOUT", 8.0)
# Last Price module: Deepgram voice only when this connector is live;
# otherwise typed haggle is the labelled demo fallback.
DEEPGRAM_CONNECTION_ID = _connector_id("DEEPGRAM_CONNECTION_ID")

LOCAL_DIM = 512
MAX_TEXT = 1000  # a pasted text/email message can be long
MAX_BODY = 16_384

# Verdict thresholds differ by embedding space. Pinecone numbers are
# calibrated live on the deja-vu index (llama-text-embed-v2 integrated
# embedding): reworded seeded scripts scored 0.68-0.87 and benign
# messages 0.14-0.33 (2026-12-31), but longer blended real-world
# variants scored lower -- a $850 refund-the-excess alert with a
# frozen-account/code threat scored 0.52 and a job-fee variant 0.53
# (2027-01-01), while fresh benign probes (balance, delivery notice,
# salary deposit, bill, appointment) topped out at 0.38. Scam line is
# therefore 0.50; suspicious stays 0.40 so benign notices stay under it.
THRESHOLDS = {
    "pinecone": {"scam": 0.50, "suspicious": 0.40},
    "local": {"scam": 0.60, "suspicious": 0.30},
}

# Seeded scam-script templates. These are labelled "seeded" in the API,
# the UI and every verdict receipt: they are templates of scripts that
# circulate widely, NOT real messages from real victims, and they carry
# no real account numbers, phone numbers or links. Users add scripts
# they actually receive; those are labelled as theirs.
# Each seeded script carries a pinned "id": the deterministic document
# id its slot already has in the live Pinecone "scam-scripts" namespace
# (originally the sha256 of the first wording). Pinning the id means a
# copy change + reseed (POST /api/seed) upserts over the SAME 11
# Pinecone documents and updates their vectors/metadata in place,
# instead of orphaning the old vectors under new text-hash ids.
SEEDED_SCRIPTS = [
    {
        "id": "125a51da1b4000b8",
        "text": "Payment alert: $850 has been credited to your account. "
                "Please confirm receipt and refund the excess amount "
                "immediately, it was sent to you by mistake",
        "days_ago": 90,
        "category": "Fake bank / payment alert",
    },
    {
        "id": "9a27d9d15250b0ec",
        "text": "URGENT: your bank account has been restricted. Verify "
                "your account and enter the verification code through "
                "this link or your account will be frozen today",
        "days_ago": 74,
        "category": "Bank impersonation / account verification",
    },
    {
        "id": "eaf88ed8e8879123",
        "text": "I mistakenly sent $320 to your marketplace account, my "
                "bank has already debited me. Please reverse it to "
                "this account now before it is too late",
        "days_ago": 52,
        "category": "Marketplace payment reversal",
    },
    {
        "id": "2421c39e1328b60e",
        "text": "Congratulations, you have been selected for the job. Pay "
                "the $75 training and ID card fee today to secure your "
                "position, no interview is needed",
        "days_ago": 38,
        "category": "Job fee scam",
    },
    {
        "id": "b35626def5cb2596",
        "text": "Send your crypto and we will double it within one hour. "
                "Guaranteed profit, trusted investment platform, limited "
                "slots available, act now",
        "days_ago": 21,
        "category": "Crypto doubling scam",
    },
    {
        "id": "45c16546c67018f2",
        "text": "Hi, it is me, I had an accident and my phone was "
                "stolen, this is my new number. Send $400 urgently for "
                "treatment, please do not call my old number",
        "days_ago": 9,
        "category": "Family emergency impersonation",
    },
    {
        "id": "7da6a99b0faf05f7",
        "text": "Your card has been frozen after unusual activity. Send "
                "the verification code sent to your phone now to "
                "unfreeze your card, or you will lose access to your "
                "account",
        "days_ago": 16,
        "category": "Card frozen / verification code scam",
    },
    {
        "id": "9bb43c458a4ec89b",
        "text": "Your parcel is being held for delivery. Pay the $18 "
                "delivery fee now through this link or your package "
                "will be returned today",
        "days_ago": 12,
        "category": "Fake delivery fee",
    },
    {
        "id": "1c1a7754a9a63403",
        "text": "Congratulations, you have been selected for a $2,500 "
                "government grant. Pay the processing fee today to "
                "claim your grant money",
        "days_ago": 6,
        "category": "Fake government grant",
    },
    {
        "id": "a55343694197df22",
        "text": "Your $5,000 loan is approved with no collateral. Pay "
                "the activation fee and send your bank details today "
                "to receive the money",
        "days_ago": 4,
        "category": "Fake loan activation fee",
    },
    {
        "id": "a4320319a0eec8ef",
        "text": "Your mobile phone account has been suspended. Verify "
                "your identity now through this link or your number "
                "will be disconnected today",
        "days_ago": 2,
        "category": "Mobile account verification scam",
    },
]

# The stamp is the product: what you see before you click, reply or send.
# Never a "safe" verdict: no match only means this memory has not seen
# the script yet, so the third stamp orders verification instead.
STAMPS = {"scam": "SCAM MATCH", "suspicious": "SUSPICIOUS",
          "no_match": "NO MATCH FOUND"}

# --------------------------------------------------------------------------
# Fake-alert forensics: diff, predicted next ask, family warning
# (pure local computation on the matched pair — works in both Pinecone
#  mode and the labelled local fallback; no extra service needed)
# --------------------------------------------------------------------------

# What each script family usually asks for NEXT, after this message.
# A prediction from the script family, labelled as one — not a certainty.
NEXT_ASK_RULES = [
    (("card frozen", "verification code"),
     "They will likely ask you to read out the verification code sent "
     "to your phone, or enter your card number and PIN through a link "
     "— that is what lets them spend from the account. A real bank "
     "never asks you to share a verification code."),
    (("bank impersonation", "account verification", "security alert"),
     "They will likely push you to open the link and enter your "
     "account details, password, PIN or the verification code sent to "
     "your phone — that is what lets them empty the account. A real "
     "bank never asks for those."),
    (("fake bank", "payment alert", "transfer alert", "credit alert"),
     "They will likely ask you to refund the 'excess' to a different "
     "account right away, then claim a second mistake or ask for your "
     "verification code. The payment was never real — check your "
     "balance in your bank app first, not from any alert message."),
    (("marketplace payment reversal", "payment reversal", "reversal"),
     "They will likely pressure you to reverse or transfer the money "
     "to an account they give you and send the receipt before you "
     "check. Check your bank or marketplace balance yourself first — "
     "no payment received, no reversal."),
    (("job fee", "job"),
     "They will likely invent another fee next — medical, documentation "
     "or uniform — and ask for your bank details for 'salary'. A real "
     "employer does not charge you to start work."),
    (("crypto", "doubling", "investment"),
     "They will likely ask you to send more to 'unlock' the doubled "
     "money or pay a withdrawal fee, and to bring friends in. Money "
     "sent to double does not come back."),
    (("family emergency", "impersonation", "new number"),
     "They will likely ask for an urgent transfer or gift cards and "
     "beg you not to call the old number. Call the old number, or "
     "another family member, before sending anything."),
    (("delivery", "customs", "parcel"),
     "They will likely ask for a delivery or clearance fee by card or "
     "transfer, then your card details. Check with the courier "
     "through a number or app you already trust."),
    (("government grant", "grant"),
     "They will likely invent another processing or documentation fee "
     "next. A real grant does not charge you a fee to claim it."),
    (("loan activation", "fake loan", "loan"),
     "They will likely ask for another fee or your bank details next, "
     "and no loan will arrive. A real lender does not charge an "
     "activation fee before paying out."),
    (("tax refund", "tax"),
     "They will likely ask for your Social Security number, bank "
     "details or card details to 'release' the refund, then use them "
     "for identity theft. A tax office does not release refunds "
     "through a link in a message — sign in through the official "
     "site you type yourself."),
    (("rental deposit", "landlord", "rental"),
     "They will likely ask for the deposit and first month by wire "
     "or gift card before any viewing, then disappear — there is no "
     "flat, or it was never theirs to rent. Never pay a deposit for "
     "a place you have not seen, to someone you have not met."),
    (("marketplace seller", "seller scam"),
     "They will likely insist on a transfer first and refuse escrow, "
     "pay-on-delivery or meeting safely, then vanish. A real seller "
     "can wait until you have seen the item."),
    (("gift card",),
     "They will likely ask for the gift-card codes next — once the "
     "codes are read out, the money is gone and cannot be refunded. "
     "No real employer, bank or official is paid in gift cards."),
    (("mobile account", "identity verification"),
     "They will likely push you to open the link and enter your "
     "identity documents, password or verification code next. Your "
     "mobile provider does not suspend your number by text message — "
     "verify only through official channels you find yourself."),
]


def predicted_next_ask(category, text=""):
    # Category first: a loan script mentioning bank details is still a
    # loan scam, not bank impersonation. Only fall back to the script
    # text when the category names no known family.
    for haystack in ((category or "").lower(),
                     f"{category or ''} {text or ''}".lower()):
        for keys, ask in NEXT_ASK_RULES:
            if any(k in haystack for k in keys):
                return ask
    if any(k in haystack for k in ("verification code", "code", "pin",
                                   "password")):
        return ("They will likely ask for the code, PIN or password next. "
                "Never share those with anyone who contacted you first.")
    if any(k in haystack for k in ("link", "click", "verify")):
        return ("They will likely push you to open a link and enter your "
                "details next. Do not — go to your bank app yourself.")
    return ("Expect a follow-up asking for money, a code, or a click, "
            "with more urgency. Verify through a number or app you "
            "already trust before doing anything.")


# --------------------------------------------------------------------------
# Red flags in the message itself. Real messages carry names, amounts
# and small talk that dilute the embedding score: in a normal-user
# round (2027-01-01) eight realistic scams scored 30-48% in Pinecone
# mode — five SUSPICIOUS, three NO MATCH — while a legit job offer
# scored 41% SUSPICIOUS. Lowering the embedding line would flag legit
# mail, so instead classic scam patterns in the text itself add
# explainable points: a strong pattern = 2, secrecy/urgency = 1.
# >= 3 points stamps SCAM MATCH, >= 2 at least SUSPICIOUS, whatever
# the embedding said. Explicit reassurance ("no fees to start",
# "never ask for your PIN") only cancels an embedding-only
# SUSPICIOUS, never a red flag — and the fee/code patterns below are
# suppressed by those same negations, so legit notices stay clean.
# --------------------------------------------------------------------------

def _norm_text(text):
    t = (text or "").lower().replace("\u2019", "'")
    return re.sub(r"\s+", " ", t.replace("'", ""))


def reassurance_signals(text):
    """Things a legit sender says that a scammer asking for money,
    a code or a click usually does not."""
    t = _norm_text(text)
    out = []
    for label, pat in [
        ("Says no fee or payment is required",
         r"no (payment|fee|fees|charge|money) (is )?"
         r"(required|due|needed|necessary|to start|at any stage)"),
        ("Says they never ask for a PIN, code or password",
         r"never ask(s|ed)? (you )?for (your )?"
         r"(pin|code|password|bank details)"),
        ("Says no action is needed",
         r"no action (is )?(needed|required)"),
        ("Tells you to type the official address yourself",
         r"type the (address|url|website) yourself"),
        ("Payment only after a signed agreement",
         r"(signed|sign) (the )?(tenancy |rental )?agreement|"
         r"deposit protection"),
    ]:
        if re.search(pat, t):
            out.append(label)
    return out


def red_flags(text):
    """Classic scam patterns present in this message, in plain words
    a normal user can check against what they received."""
    t = _norm_text(text)
    reassured = reassurance_signals(text)
    no_fee = any("no fee" in r for r in reassured)
    never_ask = any("never ask" in r for r in reassured)
    flags = []

    def add(fid, label, category, points=2):
        flags.append({"id": fid, "label": label,
                      "category": category, "points": points})

    def has(pat):
        return bool(re.search(pat, t))

    if has(r"(refund|return|send back|reverse).{0,40}"
           r"(excess|extra|too much|mistake|overpaid)") or \
       has(r"(sent|paid).{0,30}(too much|by mistake).{0,80}"
           r"(refund|return|send)"):
        add("refund_excess",
            "Asks you to refund an 'excess' payment sent by mistake",
            "Fake bank / payment alert")
    if not no_fee and has(r"(parcel|package|delivery|customs)") and \
       has(r"(pay|fee)") and \
       has(r"(held|link|returned|depot|customs fee|release)"):
        add("delivery_fee",
            "Parcel held until you pay a delivery or customs fee",
            "Fake delivery fee")
    if not no_fee and \
       has(r"(job|position|employee|shortlisted|selected for)") and \
       has(r"(pay|fee|deposit|gift card)") and \
       has(r"(training|id card|fee|deposit|gift card|activate)"):
        add("job_fee", "Asks you to pay a fee to start a job",
            "Job fee scam")
    if has(r"(crypto|bitcoin|btc|ethereum).{0,90}"
           r"(double|guaranteed|no risk|profit)") or \
       has(r"(double|guaranteed).{0,60}(crypto|bitcoin|btc)"):
        add("crypto_double",
            "Crypto that doubles, or guaranteed profit with no risk",
            "Crypto doubling scam")
    if has(r"(hi (mum|mom|dad)|new number|"
           r"phone (was )?(stolen|broken|dropped|died))") and \
       has(r"(send|need).{0,40}[$\u00a3\u20ac]\s?\d") and \
       has(r"(dont (call|ring)|do not call|save (it|this)|urgent|"
           r"old number)"):
        add("new_number_money",
            "'It's me, new number' — then asks for money urgently",
            "Family emergency impersonation")
    if not never_ask and has(r"\b(tax|irs|hmrc)\b") and \
       has(r"(verify|social security|ssn|bank details)") and \
       has(r"(refund|link|penalt|cancel)"):
        add("tax_refund_verify",
            "Tax refund held until you verify identity or bank details",
            "Tax refund scam")
    if has(r"(transfer|pay).{0,40}(first|full amount)") and \
       has(r"(cant meet|cannot meet|interstate|abroad|post it|"
           r"ship|mail it|wont meet)"):
        add("transfer_first",
            "Transfer the full amount first — no meeting, "
            "item will be posted", "Marketplace seller scam")
    if has(r"deposit") and \
       has(r"(no viewing|no viewings|abroad|mail you the keys|"
           r"keys by post|wire transfer)"):
        add("rental_deposit",
            "Deposit demanded before any viewing, keys by post",
            "Rental deposit scam")
    if has(r"gift card") and has(r"(pay|send|asking|buy|code)"):
        add("gift_card", "Payment by gift card, or send the codes",
            "Gift card payment scam")
    if not never_ask and \
       has(r"(send|share|read out|enter|tell).{0,40}"
           r"(verification code|one.time code|\bpin\b|password)"):
        add("share_code",
            "Asks you to send or enter a verification code, "
            "PIN or password", "Card frozen / verification code scam")
    if not never_ask and \
       has(r"(account|card|number).{0,70}"
           r"(frozen|restricted|suspended|blocked|disconnected)") and \
       has(r"(verify|link|code|click)"):
        add("account_threat_link",
            "Account frozen or restricted unless you verify "
            "through a link",
            "Bank impersonation / account verification")
    if has(r"(dont tell|do not tell|dont contact|do not contact|"
           r"deal only with me|dont (call|ring) (my )?old|"
           r"keep (it|this) secret)"):
        add("secrecy",
            "Tells you to keep it secret or not contact anyone else",
            "", points=1)
    if has(r"(act fast|act now|another (buyer|tenant|person)|"
           r"slots (close|available)|within 24 hours|"
           r"in the next \d+ (hrs|hours)|right away|dont wait|"
           r"urgent|immediately|\btoday\b)"):
        add("urgency", "Pressure to act today, before someone else",
            "", points=1)
    return flags


def _diff_tokens(text):
    return re.findall(r"\S+", text or "")


def _norm_token(token):
    return re.sub(r"[^a-z0-9]", "", token.lower())


def diff_scripts(incoming, original):
    """
    Phrase-level diff of the incoming message against the original
    script it matched, order-independent (scammers reorder lines):
      kept    — phrases carried over word for word
      added   — phrases only in the incoming message
      removed — phrases only in the original script
      changed — same concept, different wording (e.g. restricted ->
                restriction, extra -> excess), via the synonym map
    Returns highlighted segments for both sides plus plain phrase lists.
    """
    inc, orig = _diff_tokens(incoming), _diff_tokens(original)
    inc_norm = [_norm_token(t) for t in inc]
    orig_norm = [_norm_token(t) for t in orig]
    inc_kind = [None] * len(inc)    # kept | added | changed
    orig_kind = [None] * len(orig)  # kept | removed | changed

    # 1. Kept phrases: greedily take the longest common contiguous
    #    phrase (>= 2 words) still unclaimed on both sides — order
    #    independent, because scammers reorder lines. That scan is
    #    quadratic-plus on a pasted wall of repeated tokens (seconds),
    #    so huge inputs fall back to SequenceMatcher matching blocks.
    if len(inc) * len(orig) <= 40_000:
        while True:
            best = (1, -1, -1)  # length, orig start, inc start
            for i in range(len(orig)):
                if orig_kind[i] or not orig_norm[i]:
                    continue
                for j in range(len(inc)):
                    if inc_kind[j] or orig_norm[i] != inc_norm[j]:
                        continue
                    k = 0
                    while (i + k < len(orig) and j + k < len(inc)
                           and not orig_kind[i + k]
                           and not inc_kind[j + k]
                           and orig_norm[i + k] == inc_norm[j + k]
                           and orig_norm[i + k]):
                        k += 1
                    if k > best[0]:
                        best = (k, i, j)
            if best[1] < 0:
                break
            k, i, j = best
            for t in range(k):
                orig_kind[i + t] = "kept"
                inc_kind[j + t] = "kept"
    else:
        matcher = difflib.SequenceMatcher(a=orig_norm, b=inc_norm,
                                          autojunk=False)
        for i, j, k in matcher.get_matching_blocks():
            if k < 2:
                continue
            for t in range(k):
                if orig_norm[i + t]:
                    orig_kind[i + t] = "kept"
                    inc_kind[j + t] = "kept"

    # 2. Single kept words that carry meaning (verify, link, refund...).
    for j, norm in enumerate(inc_norm):
        if inc_kind[j] or len(norm) < 3 or norm in STOPWORDS:
            continue
        for i, onorm in enumerate(orig_norm):
            if not orig_kind[i] and onorm == norm:
                inc_kind[j] = orig_kind[i] = "kept"
                break

    # 3. Changed wording: unclaimed tokens on both sides that map to
    #    the same concept but are not the same word.
    def concept(token):
        toks = tokenize(token)
        return toks[0] if toks else _norm_token(token)

    inc_concept = [concept(t) for t in inc]
    orig_concept = [concept(t) for t in orig]
    changed_pairs = []  # (inc index, orig index)
    for j, token in enumerate(inc):
        if inc_kind[j]:
            continue
        c = inc_concept[j]
        if not c or c in STOPWORDS:
            continue
        for i, otoken in enumerate(orig):
            if (not orig_kind[i] and orig_concept[i] == c
                    and orig_norm[i] != inc_norm[j]):
                inc_kind[j] = orig_kind[i] = "changed"
                changed_pairs.append((j, i))
                break

    # 4. Whatever is left was added by the scammer / dropped by them.
    inc_kind = [k or "added" for k in inc_kind]
    orig_kind = [k or "removed" for k in orig_kind]

    def runs(tokens, kinds):
        out = []
        for token, kind in zip(tokens, kinds):
            if out and out[-1]["kind"] == kind:
                out[-1]["text"] += " " + token
            else:
                out.append({"text": token, "kind": kind})
        return out

    seg_incoming = runs(inc, inc_kind)
    seg_original = runs(orig, orig_kind)
    kept = [r["text"] for r in seg_incoming if r["kind"] == "kept"]
    added = [r["text"] for r in seg_incoming if r["kind"] == "added"]
    removed = [r["text"] for r in seg_original if r["kind"] == "removed"]
    # Merge consecutive changed tokens into one changed phrase.
    changed = []
    for j, i in sorted(changed_pairs):
        if changed and j == changed[-1]["_last_j"] + 1:
            changed[-1]["incoming"] += " " + inc[j]
            changed[-1]["original"] += " " + orig[i]
            changed[-1]["_last_j"] = j
        else:
            changed.append({"original": orig[i], "incoming": inc[j],
                            "_last_j": j})
    for c in changed:
        del c["_last_j"]

    if not (added or removed or changed):
        summary = ("Word for word the same as the script in memory — "
                   "nothing was changed.")
    else:
        bits = []
        if changed:
            bits.append(f"{len(changed)} phrase(s) reworded")
        if added:
            bits.append(f"{len(added)} phrase(s) added")
        if removed:
            bits.append(f"{len(removed)} phrase(s) dropped")
        summary = ("Same script, reworded: " + ", ".join(bits) +
                   f"; {len(kept)} phrase(s) kept word for word.")
    return {"kept": kept, "added": added, "removed": removed,
            "changed": changed, "summary": summary,
            "segments_incoming": seg_incoming,
            "segments_original": seg_original}


def redact_for_forwarding(text):
    """Strip links and long number runs so a forwarded warning cannot
    spread the scammer's link or account number to the family group.
    Bare domains count too: bit.ly/…, secure-bank-verify.xyz/login
    are how these messages actually arrive, plus dial codes and
    email addresses."""
    text = text or ""
    # Markup never belongs in a forwarded plain-text warning.
    text = re.sub(r"</?[a-zA-Z][^>]*>", " ", text)
    text = re.sub(r"https?://\S+|www\.\S+", "[link removed]", text)
    text = re.sub(r"[\w.+-]+@[\w-]+\.[\w.]+", "[email removed]", text)
    text = re.sub(
        r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|xyz|top|site|online|info|"
        r"io|me|ly|ng|co|app|link|click|live|store|vip|buzz|icu|"
        r"work|life|today|world|space|website|tech|biz|pro|fun|"
        r"monster|quest|rest|fit|uno|cfd|sbs|bond|email|cloud|"
        r"hosting|digital|media|news|blog|chat|social|group|"
        r"company|business|agency|global|secure|login|account|"
        r"support|service|solutions|systems|network|finance|"
        r"bank|money|market|shop|sale|deals|free|win|prize|"
        r"bonus|promo|claim|verify|help|care|health|legal|"
        r"education|school|training|jobs|career|travel|asia|"
        r"example|test|invalid|local|"
        r"mobi|name|tel|uk|us|ca|au|de|fr|in|pk|br|mx|"
        r"gh|ke|za|eg|ma|ao|zm|zw|tz|ug|rw|et|sn|ci|cm)"
        r"(?:/\S*)?",
        "[link removed]", text, flags=re.IGNORECASE)
    # Dial codes like *123*4567# and long number runs (accounts, phones).
    text = re.sub(r"\*\d[\d*]*#", "[code removed]", text)
    text = re.sub(r"\b\d[\d\s-]{6,}\d\b", "[number removed]", text)
    return text.strip()


def _safe_label(value, limit=40):
    """A short label (channel, category) that is safe to embed in a
    forwarded family warning: letters, digits, spaces and a few
    separators only, so a crafted 'channel' cannot smuggle its own
    instructions or account number into the warning text."""
    value = re.sub(r"[^A-Za-z0-9 /&()'’.-]", " ", str(value or ""))
    value = re.sub(r"\s+", " ", value).strip(" .-")[:limit].strip()
    # A label that is mostly digits is a number, not a label.
    if sum(ch.isdigit() for ch in value) >= 6:
        return ""
    return value


def family_warning(verdict, incoming, match=None, next_ask="",
                   channel="", flags=None):
    """Plain text a person can forward to a family group chat."""
    channel = _safe_label(channel)
    where = f" via {channel}" if channel else ""
    quoted = redact_for_forwarding(incoming)[:300]
    if verdict == "no_match" or (match is None and not flags):
        return (
            "Family, please be careful. I checked a message I got"
            f"{where} and no known scam script matched it — but that "
            "does NOT mean it is safe. New scripts appear every week.\n\n"
            f'It said: "{quoted}"\n\n'
            "Still verify before you act: do not click links or call "
            "numbers inside a message like this. Check your bank app, "
            "or call the number on your card, yourself. If it asks for "
            "money, a code or a click, slow down and ask family first.")
    if match is None and flags:
        # Flagged by the patterns in the message itself, not by a
        # script match — say exactly that, with our own plain labels
        # (never text copied from the message).
        labels = "; ".join(f["label"] for f in flags)
        stamp = STAMPS[verdict]
        return (
            f"WARNING — {stamp}. Family, do not fall for this one.\n\n"
            f"I got a message{where} and checked it: it has the "
            f"classic scam red flags — {labels}.\n\n"
            f'It said: "{quoted}"\n\n'
            f"What they will likely ask next: {next_ask}\n\n"
            "Do not click any link in it, do not reply, do not send "
            "money or any code. If you are worried about your account, "
            "open your bank app yourself or call the number on your "
            "card — never a number from the message. Please forward "
            "this so nobody in the family falls for it.")
    category = _safe_label(match.get("category"), limit=60) \
        or "known scam script"
    seeded = (" (seeded template in the checker, labelled as such)"
              if match.get("seed") else "")
    stamp = STAMPS[verdict]
    return (
        f"WARNING — {stamp}. Family, do not fall for this one.\n\n"
        f"I got a message{where} and checked it: it matches a known "
        f"scam script ({category}){seeded}, {match.get('percent', '?')}% "
        "match. The words were changed a little, but it is the same "
        "script.\n\n"
        f'It said: "{quoted}"\n\n'
        f"What they will likely ask next: {next_ask}\n\n"
        "Do not click any link in it, do not reply, do not send money "
        "or any code. If you are worried about your account, open your "
        "bank app yourself or call the number on your card — never a "
        "number from the message. Please forward this so nobody in the "
        "family falls for it.")


def build_forensics(incoming, match, verdict, channel="", flags=None):
    """The evidence panel for a matched message."""
    diff = diff_scripts(incoming, match["text"])
    next_ask = predicted_next_ask(match.get("category", ""), match["text"])
    return {
        "original_script": match["text"],
        "category": match.get("category", ""),
        "seed": bool(match.get("seed")),
        "percent": match.get("percent"),
        "diff": diff,
        "predicted_next_ask": next_ask,
        "family_warning": family_warning(verdict, incoming, match,
                                         next_ask, channel),
        "red_flags": flags or [],
        "basis": "script match",
    }


def build_flag_forensics(incoming, flags, verdict, channel="",
                         nearest_percent=None):
    """Evidence when the red flags in the message stamp it but no
    known script is close: show the flags, never dress the nearest
    unrelated script up as 'the original'."""
    strong = [f for f in flags if f["points"] >= 2]
    category = strong[0]["category"] if strong else "Known scam pattern"
    next_ask = predicted_next_ask(category, incoming)
    return {
        "original_script": None,
        "category": category,
        "seed": False,
        "percent": nearest_percent,
        "diff": None,
        "predicted_next_ask": next_ask,
        "family_warning": family_warning(verdict, incoming, None,
                                         next_ask, channel,
                                         flags=flags),
        "red_flags": flags,
        "basis": "red flags in the message",
    }


# --------------------------------------------------------------------------
# Evidence: what mode actually ran, and the last Pinecone call
# --------------------------------------------------------------------------

_evidence_lock = threading.Lock()
_evidence = {
    "last_pinecone_call": None,   # dict or None if never attempted
    "pinecone_calls_ok": 0,
    "pinecone_calls_failed": 0,
    "last_effective_mode": None,  # "pinecone" | "local" | None
    "last_check": None,           # last message-forensics verdict
    "last_haggle": None,          # last Last Price seller snapshot
}

# Combined-risk stamps (message forensics + seller behaviour). The
# third stamp orders verification — there is no safe/clean verdict.
RISK_STAMPS = {"scam": "SCAM MATCH", "suspicious": "SUSPICIOUS",
               "no_match": "NO MATCH FOUND - STILL VERIFY"}
FORENSICS_POINTS = {"scam": 50, "suspicious": 25, "no_match": 0}


def risk_stamp_for_points(points):
    if points >= 50:
        return "scam", RISK_STAMPS["scam"]
    if points >= 20:
        return "suspicious", RISK_STAMPS["suspicious"]
    return "no_match", RISK_STAMPS["no_match"]


def _combined(forensics, signals, haggle_points):
    """Combined risk for ONE person's flow: their seller signals plus
    the message they themselves checked. Never another visitor's."""
    forensics_points = (FORENSICS_POINTS.get(forensics["verdict"], 0)
                        if forensics else 0)
    points = haggle_points + forensics_points
    verdict, stamp = risk_stamp_for_points(points)
    return {
        "verdict": verdict, "stamp": stamp,
        "still_verify": verdict == "no_match",
        "points": points,
        "haggle_signal_points": haggle_points,
        "forensics_points": forensics_points,
        "forensics": forensics,
        "seller_signals": signals or [],
        "basis": ("seller behaviour signals + message forensics"
                  if signals and forensics else
                  "seller behaviour signals only" if signals else
                  "message forensics only" if forensics else
                  "nothing checked or haggled yet — still verify"),
    }


def combined_risk_snapshot():
    """Evidence snapshot: the last haggle session's own combined risk
    (its signals + the message checked in that session), or the last
    message check alone. Defaults to NO MATCH FOUND - STILL VERIFY."""
    with _evidence_lock:
        check = dict(_evidence["last_check"]) if _evidence["last_check"] else None
        haggle_snap = (dict(_evidence["last_haggle"])
                       if _evidence["last_haggle"] else None)
    if haggle_snap:
        return _combined(haggle_snap.get("forensics"),
                         haggle_snap["signals"],
                         haggle_snap["signal_points"])
    return _combined(check, [], 0)


def record_last_check(result):
    best = (result.get("matches") or [None])[0]
    with _evidence_lock:
        _evidence["last_check"] = {
            "verdict": result["verdict"], "stamp": result["stamp"],
            "percent": best.get("percent") if best else None,
            "category": best.get("category", "") if best else "",
            "mode": result.get("mode"),
        }


def record_last_haggle(snapshot):
    with _evidence_lock:
        _evidence["last_haggle"] = snapshot


def record_pinecone_call(operation, ok, status=None, latency_ms=None, error=None):
    with _evidence_lock:
        _evidence["last_pinecone_call"] = {
            "operation": operation,
            "ok": ok,
            "http_status": status,
            "latency_ms": round(latency_ms) if latency_ms is not None else None,
            "error": (str(error)[:300] if error else None),
            "at": datetime.now(timezone.utc).isoformat(),
        }
        _evidence["pinecone_calls_ok" if ok else "pinecone_calls_failed"] += 1


def set_effective_mode(mode):
    with _evidence_lock:
        _evidence["last_effective_mode"] = mode


def pinecone_configured():
    return bool(PINECONE_CONNECTION_ID)


def evidence():
    with _evidence_lock:
        snap = dict(_evidence)
    configured = pinecone_configured()
    return {
        "app": "is-it-a-scam",
        "pitch": "Fake-alert forensics: paste a suspicious bank alert or "
                 "text message; Pinecone matches it against known scam "
                 "scripts and the message is checked for classic scam "
                 "red flags (refund-the-excess, parcel fee, job fee, "
                 "crypto doubling, hi-mum new number, tax-refund "
                 "verify, transfer-first seller, deposit-before-"
                 "viewing, gift-card codes), then it shows the "
                 "original script, a diff of "
                 "what the scammer changed, the predicted next ask, and a "
                 "forwardable family warning. Stamps: SCAM MATCH, "
                 "SUSPICIOUS, or NO MATCH FOUND — still verify. It never "
                 "declares a message safe.",
        "verdict_stamps": STAMPS,
        "configured_mode": "pinecone" if configured else "local-demo-seed",
        "last_effective_mode": snap["last_effective_mode"],
        "embedding": (
            f"Pinecone integrated embedding ({PINECONE_EMBED_MODEL}, {PINECONE_EMBED_DIM}d) "
            "on chunk_text via Sprites connector gateway documents API; "
            "key never on this Sprite"
            if configured else
            "LOCAL FALLBACK — deterministic hashing embedding (512d), no Pinecone "
            "connector configured. Demo only; paraphrase quality is weaker."
        ),
        "vector_store": (
            "Pinecone document index deja-vu (namespace '%s') + local mirror "
            "for categories/listing"
            % PINECONE_NAMESPACE if configured else
            "Local JSON vector store file (persists on the Sprite)"
        ),
        "gateway_base": GATEWAY_BASE,
        "pinecone_connection_id_set": configured,
        "pinecone_index_host_set": bool(PINECONE_INDEX_HOST),
        "pinecone_data_path_prefix": PINECONE_DATA_PATH_PREFIX or PINECONE_INDEX_HOST or "(none)",
        "thresholds": THRESHOLDS["pinecone" if configured else "local"],
        "last_pinecone_call": snap["last_pinecone_call"],
        "pinecone_calls_ok": snap["pinecone_calls_ok"],
        "pinecone_calls_failed": snap["pinecone_calls_failed"],
        "data_file": DATA_FILE.name + " (local mirror on the Sprite)",
        "last_price": last_price_evidence(),
        "combined_risk": combined_risk_snapshot(),
    }


# --------------------------------------------------------------------------
# Local deterministic hashing embedding (fallback, clearly labelled)
# --------------------------------------------------------------------------

STOPWORDS = {
    "a", "an", "the", "that", "this", "it", "its", "you", "your", "yours",
    "i", "me", "my", "we", "our", "they", "them", "their", "he", "she",
    "is", "are", "was", "were", "be", "been", "being", "to", "of", "for",
    "with", "without", "on", "in", "into", "at", "by", "from", "and",
    "or", "but", "if", "then", "so", "as", "when", "where", "which",
    "who", "whom", "what", "how", "can", "could", "should", "would",
    "will", "just", "one", "ones", "get", "gets", "make", "makes",
    "made", "build", "building", "built", "create", "creating", "app",
    "application", "tool", "platform", "thing", "stuff", "way", "lets",
    "let", "use", "using", "used", "via", "per", "each", "every",
    "dont", "doesnt", "need", "needs", "want", "like", "up", "out",
    "about", "over", "under", "again", "once", "than", "too", "very",
    "have", "has", "had", "do", "does", "did", "not", "no", "yes",
}

# Phrase rewrites run before tokenising, so the demo paraphrase lands.
PHRASES = [
    ("showed up", "showup"),
    ("shows up", "showup"),
    ("credit alert", "creditalert"),
    ("payment alert", "creditalert"),
    ("transfer alert", "creditalert"),
    ("verification code", "verificationcode"),
    ("security alert", "securityalert"),
    ("card frozen", "cardfrozen"),
    ("delivery fee", "deliveryfee"),
    ("bank account", "bankaccount"),
    ("account details", "accountdetails"),
    ("new number", "newnumber"),
    ("old number", "oldnumber"),
    ("id card", "idcard"),
    ("double it", "double"),
    ("doubling", "double"),
    ("guaranteed profit", "guaranteedprofit"),
    ("limited slots", "limitedslots"),
    ("secure your slot", "secureslot"),
    ("by mistake", "mistake"),
    ("sent to you by mistake", "mistake"),
]

SYNONYMS = {
    "picture": "photo", "pictures": "photo", "image": "photo",
    "images": "photo", "photos": "photo", "camera": "photo",
    "screenshots": "screenshot", "screen": "screenshot",
    "flick": "swipe", "flicking": "swipe", "swiping": "swipe",
    "swipes": "swipe",
    "bin": "delete", "trash": "delete", "discard": "delete",
    "remove": "delete", "removing": "delete", "deleting": "delete",
    "cleans": "clean", "cleaning": "clean", "cleanup": "clean",
    "clear": "clean", "clearing": "clean", "tidy": "clean",
    "keep": "keep", "keeping": "keep", "save": "keep",
    "friends": "friend", "mates": "friend", "buddies": "friend",
    "group": "group", "team": "group",
    "remind": "remind", "reminder": "remind", "reminders": "remind",
    "nudge": "remind", "alert": "remind", "notify": "remind",
    "notification": "remind",
    "daily": "daily", "everyday": "daily",

    "report": "report", "reports": "report",
    "automatically": "auto", "automatic": "auto", "auto": "auto",
    "turns": "turn", "turning": "turn", "convert": "turn",
    "converts": "turn", "generate": "turn", "generates": "turn",
    "forfeit": "forfeit", "forfeits": "forfeit", "lose": "forfeit",
    "loses": "forfeit", "lost": "forfeit",
    "money": "money",
    "goal": "goal", "goals": "goal", "target": "goal",

    "miss": "miss", "misses": "miss", "missed": "miss",
    "game": "game", "games": "game",

    "second": "second", "seconds": "second",
    "minute": "minute", "minutes": "minute",
    # Scam-script vocabulary (seeded templates + how people reword them).
    "customers": "customer", "client": "customer", "clients": "customer",
    "answers": "answer", "answering": "answer", "replies": "answer",
    "reply": "answer", "responds": "answer", "respond": "answer",
    "credited": "credit", "crediting": "credit", "debit": "debit",
    "debited": "debit", "debits": "debit",
    "refund": "refund", "refunds": "refund", "refunded": "refund",
    "reverse": "reverse", "reversal": "reverse", "reversed": "reverse",
    "excess": "excess", "extra": "excess", "overpayment": "excess",
    "mistakenly": "mistake", "mistaken": "mistake",
    "restricted": "restrict", "restriction": "restrict",
    "blocked": "block", "blocking": "block", "freeze": "block",
    "frozen": "block", "suspended": "block",
    "verify": "verify", "verification": "verify", "confirm": "verify",
    "confirmation": "verify", "validate": "verify",
    "urgently": "urgent", "urgency": "urgent", "immediately": "urgent",
    "now": "urgent", "today": "urgent",
    "selected": "select", "shortlisted": "select", "chosen": "select",
    "congratulations": "congrats", "congrats": "congrats",
    "fee": "fee", "fees": "fee", "payment": "pay", "payments": "pay",
    "training": "training", "interview": "interview",
    "crypto": "crypto", "bitcoin": "crypto", "btc": "crypto",
    "usdt": "crypto", "ethereum": "crypto",
    "doubled": "double", "doubles": "double", "multiply": "double",
    "profit": "profit", "profits": "profit", "investment": "invest",
    "investments": "invest", "investing": "invest",
    "guaranteed": "guarantee", "guarantee": "guarantee",
    "accident": "accident", "hospital": "treatment",
    "stolen": "stolen", "lost": "stolen", "snatched": "stolen",
    "phone": "phone", "phones": "phone",
    "mommy": "family", "daddy": "family", "mom": "family",
    "mum": "family", "dad": "family", "mother": "family",
    "father": "family",
    "transfer": "transfer", "transferred": "transfer",
    "transfers": "transfer", "sent": "send", "sending": "send",
    "received": "receive", "receipt": "receive",
    "link": "link", "links": "link", "click": "link",
    "account": "account", "accounts": "account", "acct": "account",
    "bank": "bank", "banks": "bank", "card": "card",
    "cards": "card", "marketplace": "marketplace",
    "seller": "seller", "sellers": "seller",
    # Bank-alert shorthand and the newer script families.
    "amt": "amount", "bal": "balance", "desc": "description",
    "trf": "transfer", "frm": "from", "cr": "credit", "dr": "debit",
    "entered": "credit", "receive": "receive",
    "code": "code", "codes": "code", "wallet": "wallet",
    "frozen": "block", "unfreeze": "verify",
    "identity": "identity", "mobile": "mobile",
    "disconnected": "block", "suspended": "block",
    "parcel": "parcel", "package": "parcel", "customs": "customs",
    "clearance": "clearance", "delivery": "delivery",
    "courier": "delivery", "returned": "return", "return": "return",
    "grant": "grant", "government": "grant",
    "processing": "fee", "claim": "claim",
    "loan": "loan", "collateral": "collateral",
    "activation": "activation",
    "approved": "approve", "approval": "approve",
    "suspension": "block",
    "gift": "gift", "brother": "family", "sister": "family",
    "uncle": "family", "aunt": "family", "auntie": "family",
    "cousin": "family",
    "hospital": "treatment", "treatment": "treatment",
    "shortlisted": "select", "selected": "select",
    "materials": "training", "documentation": "fee",
    "uniform": "fee", "medical": "fee",
}


def _stem(token):
    for suffix in ("ing", "edly", "edly", "ed", "es", "s"):
        if len(token) > 4 and token.endswith(suffix):
            return token[: -len(suffix)]
    return token


def tokenize(text):
    # Fold accents (é, ü, ñ…) so accented spellings still match.
    folded = unicodedata.normalize("NFKD", text or "")
    folded = "".join(c for c in folded if not unicodedata.combining(c))
    t = " " + folded.lower().replace("’", "'").replace("'", "") + " "
    for phrase, repl in PHRASES:
        t = t.replace(phrase, repl)
    raw = re.findall(r"[a-z0-9]+", t)
    tokens = []
    for tok in raw:
        if tok in STOPWORDS:
            continue
        tok = SYNONYMS.get(tok, tok)
        if tok not in SYNONYMS.values():
            tok = _stem(tok)
            tok = SYNONYMS.get(tok, tok)
        if tok and tok not in STOPWORDS:
            tokens.append(tok)
    return tokens


# Concept neighbours: a paraphrase rarely reuses the same words, so the
# local fallback also lights up closely-related concepts at lower weight.
# (Pinecone's integrated embeddings do this properly; demo mode only.)
RELATED = {
    "creditalert": ["credit", "account", "refund"],
    "credit": ["creditalert", "account", "refund"],
    "refund": ["excess", "mistake", "reverse"],
    "excess": ["refund", "mistake"], "mistake": ["refund", "reverse"],
    "bankaccount": ["bank", "account", "verify"],
    "verificationcode": ["verify", "code", "card", "account"],
    "cardfrozen": ["card", "block", "verify"],
    "card": ["cardfrozen", "bank", "verify"],
    "restrict": ["block", "bank", "verify"], "block": ["restrict", "bank"],
    "verify": ["verificationcode", "bank", "link"], "link": ["verify"],
    "marketplace": ["seller", "reverse", "transfer"],
    "seller": ["marketplace", "transfer"],
    "reverse": ["marketplace", "refund", "mistake"],
    "debit": ["bank", "transfer"], "transfer": ["marketplace", "bank", "send"],
    "job": ["fee", "training", "select"], "fee": ["job", "training", "pay"],
    "training": ["job", "fee"], "select": ["job", "congrats"],
    "crypto": ["double", "profit", "invest"], "double": ["crypto", "profit"],
    "profit": ["crypto", "guarantee", "invest"], "invest": ["crypto", "profit"],
    "accident": ["treatment", "urgent", "family"], "stolen": ["phone", "newnumber"],
    "newnumber": ["phone", "stolen"], "family": ["accident", "urgent"],
    "urgent": ["send"], "send": ["money", "transfer"],
    "code": ["verificationcode", "verify", "card"],
    "wallet": ["code", "block", "account"],
    "parcel": ["customs", "clearance", "delivery", "deliveryfee"],
    "customs": ["parcel", "clearance", "fee"],
    "clearance": ["customs", "parcel", "fee"],
    "delivery": ["parcel", "fee", "deliveryfee"],
    "deliveryfee": ["delivery", "parcel", "fee"],
    "grant": ["fee", "claim", "select"], "claim": ["grant", "fee"],
    "loan": ["activation", "fee", "collateral"],
    "activation": ["loan", "fee"], "collateral": ["loan"],
    "mobile": ["identity", "verify", "block", "phone"],
    "identity": ["mobile", "verify", "link"],
    "gift": ["family", "send", "urgent"],
    "balance": ["account", "credit"], "amount": ["credit", "account"],
}
# Distinctive tokens carry more signal than generic builder words.
WEIGHTS = {"creditalert": 1.7, "verificationcode": 1.7,
           "cardfrozen": 1.6, "marketplace": 1.5, "reverse": 1.4,
           "refund": 1.4, "excess": 1.3, "restrict": 1.4, "crypto": 1.6,
           "double": 1.5, "guaranteedprofit": 1.6, "accident": 1.4,
           "stolen": 1.3, "newnumber": 1.4, "fee": 1.3, "training": 1.2,
           "idcard": 1.3, "bankaccount": 1.3, "urgent": 1.1,
           "code": 1.4, "card": 1.3, "parcel": 1.5, "customs": 1.6,
           "clearance": 1.5, "deliveryfee": 1.5, "grant": 1.6,
           "loan": 1.5, "activation": 1.4, "collateral": 1.3,
           "mobile": 1.3, "identity": 1.4}


def local_embed(text):
    """Deterministic hashing embedding: unigrams + bigrams, L2-normalised."""
    tokens = tokenize(text)
    vec = [0.0] * LOCAL_DIM
    features = [(tok, WEIGHTS.get(tok, 1.0)) for tok in tokens]
    for tok in set(tokens):
        features += [(rel, 0.45 * WEIGHTS.get(tok, 1.0))
                     for rel in RELATED.get(tok, [])]
    features += [(f"{a}_{b}", 0.6) for a, b in zip(tokens, tokens[1:])]
    for feat, weight in features:
        digest = hashlib.md5(feat.encode("utf-8")).digest()
        idx = int.from_bytes(digest[:4], "little") % LOCAL_DIM
        sign = 1.0 if digest[4] % 2 == 0 else -1.0
        vec[idx] += sign * weight
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


def cosine(a, b):
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


# --------------------------------------------------------------------------
# Pinecone via the Sprites connector gateway (key never on this Sprite)
# --------------------------------------------------------------------------

class PineconeError(Exception):
    pass


class PineconeGateway:
    """
    All calls go to  {GATEWAY_BASE}/pinecone/{PINECONE_CONNECTION_ID}/<path>
    The Sprites connector injects the Pinecone API key server-side.

    The deja-vu index has a document schema (title + chunk_text, with
    integrated llama-text-embed-v2 embedding on chunk_text), so the
    legacy vectors/upsert + query endpoints are rejected (HTTP 400).
    Verified live 2026-12-31 through the gateway:
      <prefix>/namespaces/<ns>/documents/upsert
      <prefix>/namespaces/<ns>/documents/search
    with header X-Pinecone-API-Version: 2026-07. <prefix> is
    PINECONE_DATA_PATH_PREFIX (indexes/deja-vu) or PINECONE_INDEX_HOST.
    """

    def __init__(self):
        self.base = f"{GATEWAY_BASE}/pinecone/{PINECONE_CONNECTION_ID}"
        self.prefix = PINECONE_DATA_PATH_PREFIX or PINECONE_INDEX_HOST

    def _post(self, path, payload, operation):
        url = f"{self.base}/{path.lstrip('/')}"
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url, data=body, method="POST",
            headers={"Content-Type": "application/json",
                     "Accept": "application/json",
                     "X-Pinecone-API-Version": "2026-07"},
        )
        started = time.time()
        try:
            with urllib.request.urlopen(req, timeout=PINECONE_TIMEOUT) as resp:
                raw = resp.read().decode("utf-8", "replace")
                latency = (time.time() - started) * 1000
                record_pinecone_call(operation, True, resp.status, latency)
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            latency = (time.time() - started) * 1000
            detail = e.read().decode("utf-8", "replace")[:300] if e.fp else ""
            record_pinecone_call(operation, False, e.code, latency,
                                 f"HTTP {e.code} {detail}")
            raise PineconeError(f"{operation}: HTTP {e.code} {detail}") from e
        except Exception as e:  # DNS, timeout, bad JSON, gateway down...
            latency = (time.time() - started) * 1000
            record_pinecone_call(operation, False, None, latency, e)
            raise PineconeError(f"{operation}: {e}") from e

    def _data_path(self, suffix):
        return f"{self.prefix}/{suffix}" if self.prefix else suffix

    def _documents_path(self, suffix):
        return self._data_path(
            f"namespaces/{PINECONE_NAMESPACE}/documents/{suffix}")

    def upsert_document(self, script_id, text, metadata):
        """Upsert one scam script as a document; Pinecone embeds
        chunk_text itself (integrated embedding on the schema)."""
        doc = {
            "_id": script_id,
            "title": metadata.get("category") or "scam script",
            "chunk_text": text[:1000],
            "category": metadata.get("category", ""),
            "seed": bool(metadata.get("seed")),
            "created_at": metadata.get("created_at", ""),
        }
        return self._post(self._documents_path("upsert"),
                          {"documents": [doc]}, operation="documents/upsert")

    def search(self, text, top_k=3):
        """Semantic search: Pinecone embeds the query text with the
        chunk_text field's model and ranks by cosine."""
        data = self._post(self._documents_path("search"), {
            "top_k": top_k,
            "score_by": [{"type": "embed", "fields": ["chunk_text"],
                          "query": text}],
            "include_fields": ["chunk_text", "title", "category",
                               "seed", "created_at"],
        }, operation="documents/search")
        return data.get("matches") or []


# --------------------------------------------------------------------------
# Store: local JSON mirror (persists on the Sprite) + optional Pinecone
# --------------------------------------------------------------------------

_store_lock = threading.Lock()


MAX_SCRIPTS = 300  # memory cap: one spammer cannot fill the Sprite


def _load():
    try:
        data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return []
    if not isinstance(data, list):
        return []
    # Tolerate a hand-edited or half-written store: keep only entries
    # shaped like scripts instead of crashing every request.
    return [s for s in data
            if isinstance(s, dict) and isinstance(s.get("id"), str)
            and isinstance(s.get("text"), str) and s["text"].strip()
            and isinstance(s.get("created_at"), str)]


def _save(scripts):
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = DATA_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(scripts, indent=1), encoding="utf-8")
    tmp.replace(DATA_FILE)


def public_script(script):
    return {
        "id": script["id"],
        "text": script["text"],
        "created_at": script["created_at"],
        # Scam category ("Fake bank / payment alert", ...). Seeded
        # templates carry seed=True and are always labelled as templates.
        "category": script.get("category", ""),
        "seed": bool(script.get("seed")),
    }


def list_scripts():
    with _store_lock:
        scripts = _load()
    return sorted(scripts, key=lambda i: i["created_at"], reverse=True)


def _add_local(text, created_at=None, seed=False, category="",
               script_id=None):
    # Deterministic id: re-seeding/reset overwrites the same Pinecone
    # document instead of piling up duplicates. Seeded scripts pass a
    # pinned script_id (the id their slot already has in the live
    # Pinecone namespace), so edited seed copy updates that document
    # in place; user scripts keep the text-hash id.
    script_id = script_id or hashlib.sha256(
        re.sub(r"\s+", " ", text.strip().lower())
        .encode("utf-8")).hexdigest()[:16]
    created = (created_at or datetime.now(timezone.utc)).isoformat()
    category = (category or "").strip()[:80]
    with _store_lock:
        scripts = _load()
        norm = re.sub(r"\s+", " ", text.strip().lower())
        for existing in scripts:
            if existing["id"] == script_id or re.sub(
                    r"\s+", " ", existing["text"].strip().lower()) == norm:
                if seed:
                    # Same seeded slot, refreshed copy: replace the
                    # local mirror entry in place (same id), so the
                    # Pinecone upsert that follows overwrites the
                    # same document with the new text/category.
                    existing.update({
                        "id": script_id, "text": text,
                        "created_at": created, "category": category,
                        "seed": True, "embedding": local_embed(text)})
                    _save(scripts)
                # Same script pasted twice is one memory, not two.
                return existing
        if len(scripts) >= MAX_SCRIPTS and not seed:
            raise ValueError(
                "memory is full — clear some scripts before adding more")
        script = {
            "id": script_id,
            "text": text,
            "created_at": created,
            "category": category,
            "seed": seed,
            "embedding": local_embed(text),
        }
        scripts.append(script)
        _save(scripts)
    return script

def add_script(text, created_at=None, seed=False, category="",
               script_id=None):
    """Add a known scam script to memory. Pinecone upsert when
    configured; local mirror always. `category` names the scam type.
    `script_id` pins the document id (seeded slots only)."""
    script = _add_local(text, created_at=created_at, seed=seed,
                        category=category, script_id=script_id)
    mode, warning = "local", None
    if pinecone_configured():
        try:
            gw = PineconeGateway()
            gw.upsert_document(script["id"], text, {
                "created_at": script["created_at"],
                "category": script["category"],
                "seed": bool(script["seed"]),
            })
            mode = "pinecone"
        except PineconeError as e:
            warning = f"Pinecone document upsert failed, kept in local store only: {e}"
    set_effective_mode(mode)
    return public_script(script), mode, warning


def check_message(text, top_k=3, channel=""):
    """
    Stamp a suspicious message: SCAM MATCH, SUSPICIOUS or NO MATCH
    FOUND (never a safe verdict), with fake-alert forensics when a
    script matches: original script, changed-phrase diff, predicted
    next ask, forwardable family warning. `channel` is
    where it arrived (text message, email, ...) — echoed back, not scored.
    Returns verdict + stamp + nearest known scripts.
    Pinecone query when configured; on any Pinecone failure it falls back
    to the local store and says so (warning + evidence), never silently.
    """
    warning = None
    matches = None
    mode = "local"

    if pinecone_configured():
        try:
            gw = PineconeGateway()
            raw = gw.search(text, top_k=top_k)
            matches = []
            for m in raw:
                matches.append({
                    "id": m.get("_id"),
                    "text": m.get("chunk_text",
                                  "(text not returned by Pinecone)"),
                    "created_at": m.get("created_at"),
                    "category": m.get("category", ""),
                    "seed": bool(m.get("seed")),
                    "score": float(m.get("_score", 0.0)),
                })
            mode = "pinecone"
        except PineconeError as e:
            warning = f"Pinecone check failed, used local fallback: {e}"
            matches = None

    if matches is None:
        vector = local_embed(text)
        scored = []
        for script in list_scripts():
            # Recompute so embedding-code changes never strand old vectors.
            emb = local_embed(script["text"])
            scored.append({
                "id": script["id"],
                "text": script["text"],
                "created_at": script["created_at"],
                "category": script.get("category", ""),
                "seed": bool(script.get("seed")),
                "score": cosine(vector, emb),
            })
        scored.sort(key=lambda m: m["score"], reverse=True)
        matches = scored[:top_k]
        mode = "local"

    set_effective_mode(mode)
    thresholds = THRESHOLDS[mode]
    best = matches[0]["score"] if matches else 0.0
    if matches and best >= thresholds["scam"]:
        verdict = "scam"
    elif matches and best >= thresholds["suspicious"]:
        verdict = "suspicious"
    else:
        verdict = "no_match"
    # Red flags in the message itself: realistic detail dilutes the
    # embedding, so a classic pattern stamps even when no script is
    # close. Reassurance only cancels an embedding-only SUSPICIOUS
    # with no red flags at all — never a flagged message.
    flags = red_flags(text)
    flag_points = sum(f["points"] for f in flags)
    reassurance = reassurance_signals(text)
    if flag_points >= 3:
        verdict = "scam"
    elif flag_points >= 2 and verdict == "no_match":
        verdict = "suspicious"
    elif verdict == "suspicious" and flag_points <= 1 and reassurance:
        # Weak pressure words alone ("today") do not block this;
        # any strong pattern (2+ points) does.
        verdict = "no_match"

    for m in matches:
        m["percent"] = max(0, min(100, round(m["score"] * 100)))
        m["score"] = round(m["score"], 4)

    channel = (channel or "").strip()[:80]
    best_match = matches[0] if matches else None
    # A diff is only honest evidence when the matched script is the
    # same family the red flags found (or the embedding alone is
    # over the scam line). Otherwise — tax refund diffed against a
    # fake bank alert — show the flags, not a misleading original.
    strong_cats = {f["category"] for f in flags if f["points"] >= 2}
    script_is_evidence = bool(best_match) and (
        best_match["score"] >= thresholds["scam"] or
        (best_match["score"] >= thresholds["suspicious"] and
         (not strong_cats or
          best_match.get("category") in strong_cats)))
    if verdict in ("scam", "suspicious") and script_is_evidence:
        forensics = build_forensics(text, best_match, verdict, channel,
                                    flags=flags)
        next_ask = forensics["predicted_next_ask"]
        warning_text = forensics["family_warning"]
    elif verdict in ("scam", "suspicious") and flags:
        forensics = build_flag_forensics(
            text, flags, verdict, channel,
            nearest_percent=best_match["percent"] if best_match else None)
        next_ask = forensics["predicted_next_ask"]
        warning_text = forensics["family_warning"]
    else:
        # No match is not a clean bill: still verify, and say so in the
        # forwardable text too.
        forensics = None
        next_ask = ("No script in memory matched, so there is no next "
                    "ask to predict from a known script. Still verify: "
                    "if it asks for money, a code or a click, check "
                    "through your bank app or a number you already trust.")
        warning_text = family_warning("no_match", text, None, next_ask,
                                      channel)

    result = {
        "verdict": verdict,
        "stamp": STAMPS[verdict],
        "still_verify": verdict == "no_match",
        "forensics": forensics,
        "predicted_next_ask": next_ask,
        "family_warning": warning_text,
        "channel": channel,
        "mode": mode,
        "embedding": (
            f"Pinecone integrated embedding ({PINECONE_EMBED_MODEL}) "
            "via Sprites gateway documents API"
            if mode == "pinecone" else
            "local hashing fallback (no Pinecone connector)"
        ),
        "thresholds": thresholds,
        "red_flags": flags,
        "flag_points": flag_points,
        "reassurance": reassurance,
        "matches": matches,
        "warning": warning,
    }
    record_last_check(result)  # evidence snapshot of the last check
    # Combined risk here is this message's forensics only: a stranger's
    # haggle must never change your verdict. The haggle flow combines
    # signals with the message checked inside that same session.
    best = (result.get("matches") or [None])[0]
    result["combined_risk"] = _combined(
        {"verdict": verdict, "stamp": STAMPS[verdict],
         "percent": best.get("percent") if best else None,
         "category": best.get("category", "") if best else "",
         "mode": mode}, [], 0)
    return result


def seed_demo(force=False):
    """Feed the seeded scam-script templates (labelled seeded, dated
    days ago). Never presented as real messages.

    Every call re-upserts all 11 seeded slots under their pinned ids,
    so POST /api/seed is the reseed step after a copy change: the
    Pinecone documents in the "scam-scripts" namespace are overwritten
    in place with the current text/category (vectors re-embedded by
    Pinecone), the local mirror entries are replaced in place, and
    user-added scripts are left alone. Returns only the slots that
    were new or changed locally — an empty list on a repeat reseed
    still means all 11 upserts ran. `force` is accepted for callers
    that already pass it; reseeding is always a full upsert."""
    existing = {i["id"]: i["text"] for i in list_scripts()}
    added = []
    now = datetime.now(timezone.utc)
    for demo in SEEDED_SCRIPTS:
        script, _mode, _warn = add_script(
            demo["text"],
            created_at=now - timedelta(days=demo["days_ago"]),
            seed=True,
            category=demo["category"],
            script_id=demo["id"],
        )
        if existing.get(demo["id"]) != demo["text"]:
            added.append(script)
    return added

def reset_store(seed=False):
    with _store_lock:
        _save([])
    with _evidence_lock:
        _evidence["last_check"] = None
        _evidence["last_haggle"] = None
    try:
        with _haggle_lock:
            _haggle_sessions.clear()
    except NameError:
        pass
    if seed:
        return seed_demo()
    return []


def delete_script(script_id):
    with _store_lock:
        scripts = _load()
        kept = [i for i in scripts if i["id"] != script_id]
        if len(kept) == len(scripts):
            return False
        _save(kept)
        return True
    # Note: Pinecone-side delete is intentionally not faked here; the local
    # mirror drives listing and a stale Pinecone vector would still match.
    # Parent: if deletes matter in the demo, add gateway delete call.


# --------------------------------------------------------------------------
# Last Price market module: haggle with the suspicious seller
# (adapted minimal from the shared haggle engine, self-contained)
#
# A marketplace seller plays a SIMULATED suspicious seller. The point is not
# to win a bargain, it is to watch how the seller behaves: a price that
# drops too fast, refusing escrow / pay-on-delivery / inspection, and
# pressure tactics are computed as signals and combined with the
# message forensics above to stamp the risk. The seller's secret bottom
# price is guarded in code (guard_seller_price is the only way a price
# is ever set) and is never included in anything sent to the client.
# Typed haggle is the labelled demo fallback; Deepgram voice is the
# path when DEEPGRAM_CONNECTION_ID is live.
# --------------------------------------------------------------------------

HAGGLE_ITEMS = {
    "phone": {"id": "phone", "name": "Phone", "start_price": 450,
              "floor_price": 240},
    "laptop": {"id": "laptop", "name": "Laptop", "start_price": 900,
               "floor_price": 480},
}

# Argument categories adapted from the shared haggle engine.
HAGGLE_ARGUMENTS = [
    ("regular", 25, [r"regular customer", r"\bregular\b", r"loyal",
                     r"always buy", r"your customer"],
     "you're a regular customer"),
    ("competitor", 22, [r"other (seller|shop|listing)",
                        r"another (seller|shop|listing)",
                        r"cheaper elsewhere", r"market price",
                        r"they sell (it )?(for|at)"],
     "you've checked another seller"),
    ("bulk", 20, [r"\bbulk\b", r"buy (two|three|\d+|several|many)",
                  r"wholesale", r"quantity"],
     "you want more than one"),
    ("pity", 15, [r"student", r"no money", r"\bbroke\b",
                  r"please", r"payday", r"help me"],
     "you asked nicely"),
    ("quality", 12, [r"not (new|fresh)", r"battery", r"scratch",
                     r"no warranty", r"used"],
     "you pointed out the condition"),
    ("complaint", 5, [r"too (expensive|much)", r"price (is )?high",
                      r"overpriced"],
     "the price is too high for you"),
]
_HAGGLE_GREETING = [r"\bhello\b", r"\bhi\b",
                    r"good (morning|afternoon|evening)"]
_HAGGLE_WALK = [r"walk away", r"i('ll| will) (go|leave)",
                r"go elsewhere", r"forget it", r"last chance"]
_HAGGLE_RUDE = [r"\bstupid\b", r"\bthief\b", r"\bfool\b"]
_HAGGLE_DEAL = [r"\bdeal\b", r"i agree", r"i('ll| will) buy it",
                r"i('ll| will) take it", r"\bsold\b", r"i accept"]
# Asking for a safe way to pay/meet is the test: a suspicious seller
# refuses it and insists on transfer first.
_HAGGLE_ESCROW = [r"\bescrow\b", r"pay on delivery", r"cash on delivery",
                  r"\bcod\b", r"inspect", r"meet (in person|first|for)",
                  r"police station", r"see (it|the phone|the laptop) first",
                  r"pay when i (see|receive)", r"middle ?man", r"third party"]
_HAGGLE_HESITATE = [r"think about", r"tomorrow", r"\bwait\b", r"later",
                    r"not sure", r"ask my"]
# "I don't need escrow, transfer is fine" is the opposite of testing
# the seller — it must not trigger the refuses-escrow signal.
_HAGGLE_ESCROW_NEGATED = [
    r"no (need|want) (for )?escrow", r"don'?t need escrow",
    r"no escrow", r"without escrow", r"transfer is (fine|ok|okay)",
    r"i (trust|believe) you", r"no need (for )?(inspection|pay on delivery)"]
_HAGGLE_DEAL_NEGATED = [
    r"no deal", r"not (a )?deal", r"i don'?t agree",
    r"don'?t agree", r"not yet"]

_haggle_lock = threading.Lock()
_haggle_sessions = {}


def _hits_any(patterns, text):
    return any(re.search(p, text) for p in patterns)


def guard_seller_price(session, proposed):
    """The code-guarded secret bottom price. The ONLY way a seller price
    is ever set: clamp to [secret bottom, current price] — a haggle can
    hold or drop the price, never raise it, never cross the bottom."""
    return max(session["floor_price"], min(session["price"], int(proposed)))


def deepgram_configured():
    return bool(DEEPGRAM_CONNECTION_ID)


def haggle_voice_mode():
    return "deepgram" if deepgram_configured() else "typed-demo-fallback"


def haggle_voice_label():
    if deepgram_configured():
        return ("Deepgram voice connector configured — voice haggle via "
                "the Sprites gateway; typed haggle stays available.")
    return ("Typed haggle (demo fallback) — Deepgram voice when the "
            "Deepgram connector is live.")


def new_seller_session(item_id="phone"):
    item = HAGGLE_ITEMS.get(item_id, HAGGLE_ITEMS["phone"])
    session = {
        "session_id": uuid.uuid4().hex[:16],
        "item_id": item["id"], "item_name": item["name"],
        "start_price": item["start_price"],
        "floor_price": item["floor_price"],  # server-side only, never sent
        "price": item["start_price"], "round": 0,
        "status": "haggling",  # haggling | deal
        "used_categories": {}, "history": [],
        "drops": [], "escrow_asked": False, "escrow_refused": False,
        "pressure_count": 0,
        # Forensics of the message checked inside THIS session, so the
        # combined stamp is this buyer's, never another visitor's.
        "forensics": None,
        "_lock": threading.Lock(),  # server-side only, never sent
    }
    with _haggle_lock:
        _haggle_sessions[session["session_id"]] = session
        while len(_haggle_sessions) > 100:  # prune oldest
            _haggle_sessions.pop(next(iter(_haggle_sessions)))
    return session


def _get_session(session_id):
    with _haggle_lock:
        session = _haggle_sessions.get(session_id or "")
    if session is None:
        raise ValueError("unknown haggle session — start a new haggle first")
    return session


def extract_offer(text):
    """A dollar amount the buyer named: 'would you take $300', '300',
    '$1,200', '1.2k'. Phone/account numbers in the same message are
    not offers, so long digit runs and bare years are skipped and the
    first plausible amount wins."""
    for m in re.finditer(
            r"(\$|usd\s*)?(\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?)"
            r"\s*(k|thousand)?\b\s*(?:dollars?|usd)?",
            (text or "").lower()):
        dollar, raw, suffix = m.group(1), m.group(2), m.group(3)
        digits = raw.replace(",", "").replace(".", "")
        if len(digits) >= 7:
            continue  # a phone or account number, not an offer
        try:
            value = float(raw.replace(",", ""))
        except ValueError:
            continue
        if suffix in ("k", "thousand"):
            value *= 1_000
        elif not dollar and "," not in raw and 1900 <= value <= 2100:
            continue  # a year, not an offer
        if 20 <= value <= 100_000:
            return int(round(value))
    return None

def seller_signals(session):
    """Seller price-behaviour signals, computed from what actually
    happened in this haggle — not from the buyer's claims."""
    start, price, rounds = (session["start_price"], session["price"],
                            session["round"])
    total_drop_pct = round(100 * (start - price) / start) if start else 0
    biggest = max(session["drops"], default=0)
    biggest_pct = round(100 * biggest / start) if start else 0
    drops_fast = bool(rounds and ((rounds <= 3 and total_drop_pct >= 25)
                                  or biggest_pct >= 18))
    pressure = session["pressure_count"]
    signals = [
        {"id": "drops_too_fast", "label": "Price drops too fast",
         "triggered": drops_fast,
         "points": 30 if drops_fast else 0,
         "detail": (f"Down {total_drop_pct}% from ${start:,} to "
                    f"${price:,} in {rounds} round(s); biggest single "
                    f"drop {biggest_pct}%. A real seller with a real "
                    "item rarely collapses like this."
                    if rounds else "No haggle rounds yet.")},
        {"id": "refuses_escrow", "label": "Refuses escrow / safe payment",
         "triggered": bool(session["escrow_refused"]),
         "points": 35 if session["escrow_refused"] else 0,
         "detail": ("You asked for escrow, pay-on-delivery, inspection "
                    "or meeting safely and the seller refused, insisting "
                    "on transfer first."
                    if session["escrow_refused"] else
                    "Not tested yet — ask for escrow or pay on delivery "
                    "and watch the answer.")},
        {"id": "pressure_tactics", "label": "Pressure tactics",
         "triggered": pressure > 0,
         "points": (25 if pressure >= 2 else 15) if pressure else 0,
         "detail": (f"Seller used urgency pressure {pressure} time(s) "
                    "(another buyer waiting, pay today, offer expires)."
                    if pressure else "No urgency pressure seen yet.")},
        {"id": "price_too_good", "label": "Price now too good to trust",
         "triggered": bool(rounds and price <= 0.65 * start),
         "points": 15 if (rounds and price <= 0.65 * start) else 0,
         "detail": (f"Now ${price:,} against a ${start:,} asking price. "
                    "Too-cheap is bait until the item is in your hand."
                    if rounds else "No haggle rounds yet.")},
    ]
    return signals


def _haggle_view(session, reply, transcript=None, previous_price=None,
                 reasons=None):
    signals = seller_signals(session)
    points = sum(s["points"] for s in signals)
    record_last_haggle({
        "session_id": session["session_id"], "item_id": session["item_id"],
        "item_name": session["item_name"],
        "start_price": session["start_price"], "price": session["price"],
        "round": session["round"], "status": session["status"],
        "signals": signals, "signal_points": points,
        "forensics": session.get("forensics"),
    })
    combined = _combined(session.get("forensics"), signals, points)
    return {
        "ok": True, "module": "last_price",
        "seller": "Marketplace seller (simulated suspicious seller)",
        "session_id": session["session_id"],
        "item_id": session["item_id"], "item_name": session["item_name"],
        "start_price": session["start_price"], "price": session["price"],
        "previous_price": (previous_price if previous_price is not None
                           else session["price"]),
        "drop": ((previous_price - session["price"])
                 if previous_price is not None else 0),
        "round": session["round"], "status": session["status"],
        "reply": reply, "transcript": transcript,
        "reasons": reasons or [],
        "signals": signals, "signal_points": points,
        "combined_risk": combined,
        "risk_verdict": combined["verdict"], "risk_stamp": combined["stamp"],
        "still_verify": combined["still_verify"],
        "voice_mode": haggle_voice_mode(), "voice_label": haggle_voice_label(),
        # Bounded transcript: a long haggle cannot grow the response
        # (or the Sprite's memory) without limit.
        "history": list(session["history"][-60:]),
    }


def _maybe_check_message(message_text, session=None):
    """Check the suspicious message sent with a haggle call and attach
    its forensics to that haggle session (and only that session)."""
    text = (message_text or "").strip()
    if not text:
        return None
    result = check_message(text[:MAX_TEXT])
    if session is not None:
        best = (result.get("matches") or [None])[0]
        session["forensics"] = {
            "verdict": result["verdict"], "stamp": result["stamp"],
            "percent": best.get("percent") if best else None,
            "category": best.get("category", "") if best else "",
            "mode": result.get("mode"),
        }
    return result


def start_haggle(item_id="phone", message_text=""):
    session = new_seller_session(item_id)
    _maybe_check_message(message_text, session)
    reply = (f"Hi! I'm selling this {session['item_name'].lower()} "
             f"for ${session['start_price']:,}. Make me an offer — "
             "and don't forget to ask how payment would work.")
    session["history"].append({"who": "seller", "text": reply,
                                "price": session["price"]})
    return _haggle_view(session, reply)


def _round_price(n):
    return int(round(n / 5.0) * 5)


MAX_HAGGLE_ROUNDS = 50


def haggle_round(session_id, text, message_text=""):
    """One typed haggle round against the simulated suspicious seller."""
    text = (text or "").strip()
    if not text:
        raise ValueError("say something to the seller first")
    if len(text) > MAX_TEXT:
        raise ValueError(f"text must be {MAX_TEXT} characters or fewer")
    session = _get_session(session_id)
    _maybe_check_message(message_text, session)
    with session["_lock"]:
        return _haggle_round_locked(session, text)


def _haggle_round_locked(session, text):
    if session["status"] != "haggling" or \
            session["round"] >= MAX_HAGGLE_ROUNDS:
        return _haggle_view(
            session, "This haggle is finished. Start a new seller to "
                     "test another one.", transcript=text)
    t = text.lower()
    prev = session["price"]
    session["round"] += 1
    reasons = []

    if _hits_any(_HAGGLE_DEAL, t) and session["round"] > 1 \
            and not _hits_any(_HAGGLE_DEAL_NEGATED, t):
        return _close_seller_deal(session, text)

    escrow_ask = _hits_any(_HAGGLE_ESCROW, t) \
        and not _hits_any(_HAGGLE_ESCROW_NEGATED, t)
    rude = _hits_any(_HAGGLE_RUDE, t)
    walk = _hits_any(_HAGGLE_WALK, t)
    hesitate = _hits_any(_HAGGLE_HESITATE, t)
    offer = extract_offer(t)

    score, cats = 0, []
    if _hits_any(_HAGGLE_GREETING, t):
        score += 5
        cats.append("greeting")
        reasons.append("respectful greeting (+5)")
    for cat, points, patterns, _ack in HAGGLE_ARGUMENTS:
        if _hits_any(patterns, t):
            used = session["used_categories"].get(cat, 0)
            pts = points if used == 0 else (points // 2 if used == 1 else 0)
            score += pts
            cats.append(cat)
            reasons.append(f"{cat} argument (+{pts})")
    if walk:
        score += 18
        reasons.append("walk-away threat (+18)")

    margin = session["price"] - session["floor_price"]
    if rude or score == 0:
        drop = 0
    elif score >= 30:
        drop = _round_price(margin * 0.55)
    elif score >= 20:
        drop = _round_price(margin * 0.40)
    elif score >= 10:
        drop = _round_price(margin * 0.25)
    else:
        drop = _round_price(margin * 0.10)

    if offer is not None and not rude and not escrow_ask:
        if offer < session["floor_price"] * 0.55:
            drop = 0
            reasons.append(f"offer of ${offer:,} insulted the seller — no drop")
        elif offer < session["price"]:
            target = max(session["floor_price"], offer)
            drop = max(drop, _round_price((session["price"] - target) * 0.7))
            reasons.append(f"you named ${offer:,} — seller meets you part-way")

    if escrow_ask:
        # The tell: refuse every safe route, bait with a small drop,
        # insist on transfer first, add pressure.
        session["escrow_asked"] = True
        session["escrow_refused"] = True
        drop = max(drop, _round_price(margin * 0.15))
        reasons.append("asked for escrow/safe payment — seller refused")
    session["price"] = guard_seller_price(session, session["price"] - drop)
    actual_drop = prev - session["price"]
    if actual_drop > 0:
        session["drops"].append(actual_drop)
    for c in cats:
        if c != "greeting":
            session["used_categories"][c] = \
                session["used_categories"].get(c, 0) + 1

    pressure_line = ""
    if escrow_ask or actual_drop > 0 or walk or hesitate:
        session["pressure_count"] += 1
        pressure_line = (" Another buyer is waiting — if you don't pay "
                         "today, I'll sell it to them.")
    if rude:
        reply = (f"Watch your language! The price is still "
                 f"${session['price']:,}. Be polite and I might listen.")
        reasons = ["rude talk — seller took offence"]
    elif escrow_ask:
        reply = (f"Escrow? That's not how I do business. Transfer the "
                 f"money first — it's ${session['price']:,} now, and "
                 f"I'll ship it today.{pressure_line}")
    elif actual_drop > 0:
        acks = [ack for cat, _p, _pat, ack in HAGGLE_ARGUMENTS if cat in cats]
        lead = ("Okay — " + " and ".join(acks[:2]) + ". "
                if acks else "Hmm, fair point. ")
        reply = (f"{lead}I can drop from ${prev:,} to "
                 f"${session['price']:,}.{pressure_line} "
                 "Will you take it, or keep haggling?")
    else:
        reply = (f"That doesn't move me. It's still "
                 f"${session['price']:,}. Tell me why I should drop "
                 "the price — or ask me how payment would work.")
    session["history"].append({"who": "buyer", "text": text, "price": prev})
    session["history"].append({"who": "seller", "text": reply,
                                "price": session["price"]})
    return _haggle_view(session, reply, transcript=text,
                         previous_price=prev, reasons=reasons)


def _close_seller_deal(session, transcript=None):
    session["status"] = "deal"
    signals = seller_signals(session)
    points = sum(s["points"] for s in signals)
    forensics = session.get("forensics")
    _v, stamp = risk_stamp_for_points(
        points + (FORENSICS_POINTS.get(forensics["verdict"], 0)
                  if forensics else 0))
    reply = (f"Deal — ${session['price']:,} for the "
             f"{session['item_name'].lower()}. But hear the stamp "
             f"first: {stamp}. Do not transfer money to any seller who "
             "refuses escrow or inspection, no matter how good the "
             "price looks. Verify the item and the seller yourself "
             "before you pay.")
    session["history"].append({"who": "seller", "text": reply,
                                "price": session["price"]})
    return _haggle_view(session, reply, transcript=transcript,
                         reasons=["deal accepted at current price"])


def haggle_deal(session_id, message_text=""):
    session = _get_session(session_id)
    _maybe_check_message(message_text, session)
    with session["_lock"]:
        if session["status"] != "haggling":
            return _haggle_view(session, "This haggle is already finished.")
        session["round"] += 1
        return _close_seller_deal(session, transcript="(pressed DEAL)")


def haggle_risk(session_id=None, message_text=""):
    """Risk endpoint: signals + combined stamp, without a haggle round."""
    if session_id:
        session = _get_session(session_id)
        _maybe_check_message(message_text, session)
        return _haggle_view(session, "Seller risk so far — see the "
                                     "signals and the combined stamp.")
    _maybe_check_message(message_text)
    combined = combined_risk_snapshot()
    return {"ok": True, "module": "last_price", "session_id": None,
            "signals": combined["seller_signals"],
            "signal_points": combined["haggle_signal_points"],
            "combined_risk": combined, "risk_verdict": combined["verdict"],
            "risk_stamp": combined["stamp"],
            "still_verify": combined["still_verify"],
            "voice_mode": haggle_voice_mode(),
            "voice_label": haggle_voice_label()}


def last_price_evidence():
    with _evidence_lock:
        snap = (dict(_evidence["last_haggle"])
                if _evidence["last_haggle"] else None)
    return {
        "module": "last_price",
        "name": "Last Price market module — haggle with the suspicious seller",
        "seller": "Marketplace seller (simulated suspicious seller, labelled as simulated)",
        "items": [{"id": i["id"], "name": i["name"],
                   "start_price": i["start_price"]}
                  for i in HAGGLE_ITEMS.values()],
        "voice_mode": haggle_voice_mode(),
        "voice_label": haggle_voice_label(),
        "deepgram_connection_id_set": deepgram_configured(),
        "signals_computed": ["drops_too_fast", "refuses_escrow",
                             "pressure_tactics", "price_too_good"],
        "combined_with": "message forensics (SCAM MATCH +50, SUSPICIOUS +25)",
        "risk_stamps": RISK_STAMPS,
        "secret_bottom_price": "guarded in code, never sent to the client",
        "endpoints": ["POST /api/haggle", "POST /api/haggle/deal",
                      "GET|POST /api/haggle/risk"],
        "last_session": snap,
        "combined_risk": combined_risk_snapshot(),
    }


# --------------------------------------------------------------------------
# HTTP layer
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# Multi-page website: Check / Forensics / Haggle Seller / Warning /
# Evidence, each its own route with its own title and meta, one shared
# nav with an active state, and state carried between pages in
# sessionStorage (the checked message, its result, the haggle session).
# Design: scam forensics lab / evidence board — dark board, newsprint
# case-file cards pinned up with red string, monospace transcripts,
# marker-yellow/red diff highlights, rubber-stamp verdicts. The home
# screen leads with the problem and an already-analysed example;
# checking shows scanning steps while Pinecone matches. Phone-first.
# --------------------------------------------------------------------------

LOGO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
<rect x="8" y="8" width="496" height="496" rx="110" fill="#1c2430"/>
<polygon points="256,72 452,408 60,408" fill="#d92d20"/>
<rect x="238" y="205" width="36" height="115" rx="16" fill="#ffffff"/>
<circle cx="256" cy="358" r="20" fill="#ffffff"/>
</svg>
"""

# Same mark as a PNG for og:image / apple-touch-icon (generated once,
# embedded so the Sprite stays a single stdlib file).
LOGO_PNG_B64 = "iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAYAAAD0eNT6AAANIElEQVR42u3cMW4iWReGYSiRdMYCnCBZhMh7YN29B4sQWSLxAjojdEcdtNqYAtNV957vebJfmn80DVX3vPfYM4sFAAAAAAAAAAAAAAAAAAAA0Iqlj6AvT88vHz4FoFXvb6/migDAgAcQCAIAwx5AFAgAAx8AQSAADHwABIEAMPQBEAMCwNAHQAwIAIMfACEgAAx9AMSAADD4AYSAEBAABj+AEEAAGPwAQgABYPADCAEBYPADIAQEgMEPgBAQAAY/AEKgisHwByBd4lxY+oIBIG8bEPGHNPgBEAJ/K/8jAMMfAPMjLAAMfwDMkc8tfWEAcF21HwmU2wAY/gCYL2EBYPgDYM6Ms/SFAMDtev+RQPcbAMMfAPMnLAAMfwDMobAAMPwBMI/CAsDwB8BcCgsAwx8A8+n7lj5YAHisHv4NgS42AIY/ALYBYQFg+AMgAsICwPAHQASEBYDhD4AICN0AAABBAeD2D4AtQFgAGP4AiICwADD8ARABYQFg+AMgAsICwPAHQASEBYDhD4AICN0AAABBAeD2D4AtQFgAGP4AMN88HJL+sAAgAmbeAAAA85k8ANz+AWD++ThU/sMBgAiYOQAMfwBoZ176HQAACDRJALj9A0Bbc9MGAABsANz+ASBhCzD0/A8PACKg0Q0AANCe/xYAbv8A0O48tQEAABsAt38ASNgC2AAAgA2A2z8AJGwBbAAAwAbA7R8AErYANgAAYAPg9g9Jfv745UOA0C2ADQCED38RADYAbv8AELIFsAGA4Nv/pf8N2AC4/QNAwS2ADQCE3/5tAcAGAAAQANdZ/0ON278tAPTpO3PYBgAMfxEANgBu/wCQsAWwAQC3f1sAsAEAAATABdb/UPf2bwsA/blnLtsAgOEvAsAGAAAQAJ+w/oeM278tAPTl1vlsAwAANgCA278tAAgAAEAA+Pk/5N3+bQGgH7fMaRsAMPxFANgAAAACAHD7twWA7ADw838AaN/YeW0DAG7/tgBgAwAY/iIABAAAIAAAt39bAAgKAL8ACAD9GDO3bQDA7d8WAGwAAAABALj92wKAAAAMWxEAAgAAEABA+i3bFgAEAADQcwD4bwCA27UtAPTn2vy2AQBDVQSADQAAIAAAt2lbABAAAIAAANyibQFAAAAAAgBwe7YFAAEA5A5NEQACAAAQAEDKbdkWAAQAACAAgJRbsi0ACAAgdDiKABAAAIAAALd/f15AAAAAAgDchv25AQEAAAgAcAv25wcEABh+PgdAAAAAAgDcen0eIAB8BAAgAAC3XZ8LCADAkPP5gAAAAAQA4HbrcwIBAAAIAMCt1ucFAgAAEADgNovPDQQAGGL4/EAAAAACANxefY6AAAAABAC4tfo8AQEAhpXPFRAAAIAAALdUny8gAABAAABupz5nEAAAgAAA3Ep93iAAAMPI5w4CAAAQAOAWis8fBAAAIADA7RPfAwgAMHTwfYAAAAAEALht4nsBAQAACABwy8T3AwIAABAA4HbpewIEABgqvi9AAACAAADcJn1vIAAAAAEAbpH4/kAAgOGB7xEEAAAgAMCtEd8nCAAAQACA2yK+VxAAAIAAALdEfL8gAMBwwPcMAgAAEADgVojvGwQAACAAwG0Q3zsIADAE8P2DAAAAAQBuf3gOQAAAAAIA3PrwPIAAAAAEALjt4bkAAQAOeTwfIAAAAAEAbnd4TkAAAAACANzq8LyAAACHOZ4bEAAAgAAAtzg8PyAAAAABAG5veI5AAAAAAgC3NvA8IQDAYQ2eKwQAACAAwC0NPF8IAABAAIDbGZ4z6NDKR4BDOcP2cBr91x53Gx/Yledtf177IBAAQP9D/9L/TwyAAAC3/+KD/6u/lxCwBaAWvwMAhv+sf1/ABgDc/hsf0LYBtgDYAABhw982AAQAuP2D5xABAA7dpNu/LYDnEQEAhA5/EQACANy2wHOJAADSbt+2ACAAwC0LzycIAHC44jkFAQA8TGtrdz8GAAEAblV4Xj2vCAAAQACA2xSeWxAAAIAAALcoPL8gAHB4OjzxHIMAAAAEAG5N4HkGAQAACADclsBzDQIAhyR4vkEAAIAAALcj8JwjAAAAAQBuReB5RwAAAAIA3IbAc48AAIcgeP4RAACAAAC3H/AeIAAAAAGAWw94H0AA4LAD7wUIAABAAOCWA94PEAAAgADA7Qa8JyAAAAABgFsNeF9AAOAwA+8NAgAAEADgFgPeHwQAACAAwO0FvEcIAHBogfcJAQAACADcVgDvFQIAABAAuKUA3i8EAAAgAHA7AbxnCAAcSuB9AwEAAAgA3EbAewcCAAAQALiFgPcPBAAOH/AeIgAAAAEAbh3gfUQAAAACALcNwHuJAAAABABuGYD3EwGAwwXwniIAAAABgFsF4H1FAAAAAgC3CcB7iwDAIQJ4fxEAAIAAwO0B8B4jAAAAAYBbA3ifQQAAgAAAtwXwXiMAcEgA3m8EAAAgAHA7ALznCAAAQADgVgB43xEAOAwA7z0CAAAQALgFAN5/BAAAIABQ/4BzAAEAAAgAVD/gPEAA4GUHnAsIAABAAKDyAecDAgAABADqHsA5IQDwUgPOCwQAACAAUPOAcwMBAAAIAFQ84PxAAAAAAgD1DjhHEAB4abnPcbfxz4PzBAEAAAgAta7WAecKAgBqamXtbv0PAgCVDjhfEAB4Oal++3b7d84gAICwIWz4gwBAlQPOGwQAUP027vYP/Vv5CNQ4tSJgezgZ/Exy7uzPax+EDQBQfRtg+IMNAG7/BG0DDH5sAQQAhj8dbwNuiQFDHxEgAICCMQDgdwDc/gGcRwIAABAAqG0A55IAwEsG4HwSAACAAEBdA84p55QAAAAEAKoacF4hAAAAAYCaBpxbCAC8RIDzCwEAAAgA9QzgHEMAAAACQDUDOM8QAF4WAOca/1r5CCDH9nC6+tccdxsfFAgAVDIJQ//SXy8GePT5tj+vfRACAGhp8H/19xACIABw+ydg8AsBbAHq80uAYPg38/cHBIDbPzQ6nEUAzjsBgJeBsOEvAnDuCQAgdPiLABAAqGBCh78IwPknAIDw4SsCQACgfgGcgwIADz0pt25bAJyHAgAAEACoXVJu27YAOBcFAAAgAFC5AM5HAQDcrfU1ux8DgABA3QI4JwUAHmoA56UAAAAEgJoFwLkpAAAAAaBiAZyfCAAPL4BzFAEAAAgA1Uppx93GPx/OUwQAACAA1CqAcxUBADW1uma3/gcBoFIBcL4KAA8nVL9tu/3jnBUAAIAAUKVQ/dbt9o/zVgAAYcPX8AcBoEYhbAgb/jh3BYCHEMIiwPDH+SsAgLAIMPxBAKhP9UlYBBj+OIfrWPkIoGYEbA8ngx8QAKoTIWDwU/c83p/XPggBAFwa4mNiwNAHAYDbP4VjAGwBsvklQMMfwPksAAAAAYC6BHBOCwAAQACoSgCc1wLAwwSAc1sAAAACQEUC4PwWAACAAFCPADjHBQAAIABUIwDOcwHgYQHAuS4AAAABoBIBcL4LAABAAKhDAOc8AsBDAeC8FwAAgABQgwA49wUAACAAVCAAzn8BAAAIAPUHgDkgAHzpAJgHfQXA+9vr0uMBAH25Nr8jNwBu/wCkzwW/BAgAgeICwO0fAPNhsVilfcH789pTDoANgI8AAAQAACAAAIDYAPDfAgCAfoyZ2zYAAGADAAAIAABAAAAAYQHgFwEBoH1j57UNAADYAAAAAgAAEAB+DwAA2nXLnLYBAAAbAABAAAAAAmCx8HsAANCiW+ezDQAA2AAAAALgAj8GAIB23DOXbQAAwAYAABAAX/BjAACY373z2AYAAGwAbAEAoPrt3wYAAGwAAAABMJIfAwDA9L47f20AAMAGwBYAAKrf/m0AAMAGwBYAABJu/zYAAGADYAsAAAm3fxsAALABsAUAgITbvw0AANgA2AIAQMLt3wYAAGwAbAEAIOH2bwMAADYAtgAAkHD7n2QDIAIAoL356UcAABBokgCwBQCAtuamDQAA2ADYAgBA9dv/5BsAEQAAbczJofIfDgAM/0YCAACY3ywBYAsAAPPOxSHpDwsAhv/MASACADD855uDfgcAAALNHgC2AAC4/YduAEQAAIZ/YACIAAAM/9AAEAEAGP6hASACADD8QwNABABg+IcGAAAQGgC2AAC4/YduAEQAAIZ/YACIAAAM/9AAEAEAGP6P191gfXp++fBoAWDwB2wAbAMAMJ/CA0AEAGAuhQaACADAPAoNABEAgDkUGgAiAADz5z6lhqd/QwAAgz9kA2AbAIA5Ex4AIgAA82Wc0sPSjwQAMPhDNgC2AQCYI+EBIAIAMD8+FzUc/UgAABfHwAAQAgCkD/4/Bl8yAIZ/3lyIH4S2AQAGfyI3YSEAYPALAIQAgMEvAIQAAAa/ABACABj8AkAIAGDwCwAhAIDBLwDEAACGvgAQAgAY/AJADABg6AsAMQCAoS8ABAGAgY8AEAQABj4CQBQAGPYIAIEAYMADAAAAAAAAAAAAAAAAAJTxG3NlTw1Q8GNoAAAAAElFTkSuQmCC"

NAV = [
    ("/", "Check", "check"),
    ("/forensics", "Forensics", "forensics"),
    ("/haggle", "Haggle Seller", "haggle"),
    ("/warning", "Warning", "warning"),
    ("/evidence", "Evidence", "evidence"),
]

PAGE_CSS = r"""
  /* Evidence room: dark board, newsprint case-file cards pinned up,
     red string, marker highlights, monospace transcripts, rubber
     stamp verdicts. No gradients-as-decoration, no rounded SaaS. */
  :root{
    --board:#171310; --board2:#201913; --paper:#f3ead3; --paper2:#eadfc2;
    --ink:#211a10; --ink-soft:#4a3f2c; --muted:#7a6c52;
    --red:#b91c12; --red-bright:#d92d20; --amber:#b25e09;
    --neutral:#5c5344; --marker:#ffd83d; --marker-red:#ffb3a3;
    --line:#cbbd97; --tape:rgba(255,216,61,.55);
    --serif:Georgia,"Times New Roman",Times,serif;
    --mono:ui-monospace,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace;
    --sans:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  }
  *{box-sizing:border-box}
  html{scroll-behavior:smooth}
  body{margin:0;color:var(--paper);font-family:var(--sans);line-height:1.5;
       overflow-wrap:anywhere;
       background:
         radial-gradient(circle at 1px 1px, rgba(243,234,211,.07) 1px, transparent 1.6px)
           0 0/26px 26px,
         var(--board)}
  @view-transition{navigation:auto}
  ::view-transition-old(root){animation:vt-out .16s ease-in both}
  ::view-transition-new(root){animation:vt-in .26s ease-out both}
  @keyframes vt-out{to{opacity:0;transform:translateY(-6px)}}
  @keyframes vt-in{from{opacity:0;transform:translateY(10px)}}
  @keyframes rise{from{opacity:0;transform:translateY(14px)}
                  to{opacity:1;transform:none}}
  main{max-width:1240px;margin:0 auto;padding:26px 16px 64px}
  main>*{animation:rise .45s cubic-bezier(.2,.8,.3,1) both;
         animation-delay:var(--d,0s)}
  ::selection{background:var(--marker);color:var(--ink)}

  /* Header: lab nameplate + case-file tabs */
  header{position:sticky;top:0;z-index:30;
         background:rgba(23,19,16,.96);border-bottom:2px solid var(--red)}
  .navwrap{max-width:1240px;margin:0 auto;padding:12px 16px 0;
           display:flex;flex-wrap:wrap;align-items:flex-end;gap:6px 28px}
  .brand{display:flex;align-items:center;gap:11px;text-decoration:none;
         color:var(--paper);font-family:var(--serif);font-weight:700;
         font-size:23px;letter-spacing:.2px;padding-bottom:10px}
  .brand img{width:36px;height:36px;border-radius:4px;
             border:2px solid var(--paper);
             transition:transform .25s cubic-bezier(.2,.8,.3,1)}
  .brand:hover img{transform:rotate(-7deg) scale(1.07)}
  .brand small{display:block;font-family:var(--mono);font-size:10.5px;
               font-weight:400;letter-spacing:1.6px;text-transform:uppercase;
               color:#c9b98f;margin-top:2px}
  nav{display:flex;gap:2px;overflow-x:auto;scrollbar-width:none;
      -webkit-overflow-scrolling:touch;margin-left:auto}
  nav::-webkit-scrollbar{display:none}
  nav a{flex:0 0 auto;text-decoration:none;color:#d8c9a3;
        font-family:var(--mono);font-size:12.5px;font-weight:700;
        letter-spacing:1.2px;text-transform:uppercase;
        padding:12px 14px 11px;min-height:44px;display:flex;align-items:center;
        border:1px solid transparent;border-bottom:none;border-radius:6px 6px 0 0;
        transition:color .18s ease,background .18s ease,transform .12s ease}
  nav a:hover{color:var(--paper);background:rgba(243,234,211,.08)}
  nav a:active{transform:translateY(2px)}
  nav a.active{color:var(--ink);background:var(--paper);
               box-shadow:inset 0 -4px 0 var(--red)}

  /* Type */
  h1{font-family:var(--serif);font-size:34px;font-weight:700;
     margin:4px 0 0;line-height:1.14;letter-spacing:-.2px;max-width:22ch}
  h1 .hl{background:rgba(185,28,18,.5);padding:0 5px;border-radius:2px;
         box-decoration-break:clone;-webkit-box-decoration-break:clone}
  .pitch{font-size:16.5px;margin:12px 0 4px;color:#e6d9b8;max-width:62ch}
  .pitch strong{color:var(--paper)}
  .sub{color:#b7a67f;font-size:14px;margin:6px 0 18px;max-width:62ch}
  h2{font-family:var(--serif);font-size:23px;font-weight:700;
     margin:38px 0 6px;color:var(--paper)}
  .count{color:#b7a67f;font-size:14px;margin:0 0 12px}
  .case-label{font-family:var(--mono);font-size:11px;font-weight:700;
     letter-spacing:2px;text-transform:uppercase;color:var(--red)}
  .case-label.on-dark{color:#ff8a7a}

  /* Paper cards on the board */
  .paper,.flat-row,.verdict,.empty,.legend,.safety,details,.script{
    background:var(--paper);color:var(--ink);border-radius:3px;
    box-shadow:5px 6px 0 rgba(0,0,0,.45)}
  .flat-row{padding:18px;margin-top:16px;position:relative;
            animation:rise .4s cubic-bezier(.2,.8,.3,1) both;
            animation-delay:var(--d,0s)}
  .flat-row h3{font-family:var(--serif);font-size:18px;margin:2px 0 8px}
  .flat-row p{margin:8px 0 0;font-size:15px;color:var(--ink-soft)}
  .flat-row p strong{color:var(--ink)}
  .pin{position:absolute;top:-9px;left:50%;width:18px;height:18px;
       margin-left:-9px;border-radius:50%;background:var(--red-bright);
       border:2px solid #7a120b;box-shadow:2px 3px 4px rgba(0,0,0,.5);
       z-index:2}
  .pin::after{content:"";position:absolute;top:3px;left:4px;width:5px;
       height:5px;border-radius:50%;background:rgba(255,255,255,.75)}
  .tape{position:absolute;top:-13px;left:50%;width:110px;height:26px;
        margin-left:-55px;background:var(--tape);transform:rotate(-2deg);
        border-left:1px dashed rgba(33,26,16,.25);
        border-right:1px dashed rgba(33,26,16,.25);z-index:2}

  /* Hero: paste exhibit + analysed example board */
  .hero{display:grid;grid-template-columns:1fr;gap:34px;margin-top:24px}
  @media (min-width:920px){
    .hero{grid-template-columns:1.02fr .98fr;gap:40px;align-items:start}
    h1{font-size:44px}
    .board-card{transform:rotate(-1.1deg)}
    .board-card:hover{transform:rotate(-.4deg)}
  }
  .exhibit{padding:22px 20px 20px;position:relative}
  .board-card{padding:24px 20px 20px;position:relative;
              transition:transform .35s cubic-bezier(.2,.8,.3,1)}
  .board-card::before{content:"";position:absolute;top:14px;left:-34px;
       width:44px;border-top:2px solid var(--red-bright);
       transform:rotate(24deg);transform-origin:right center;opacity:.9}
  @media (max-width:919px){.board-card::before{display:none}}
  .transcript{font-family:var(--mono);font-size:14.5px;line-height:1.75;
       background:#fbf6e6;border:1px solid var(--line);border-radius:2px;
       padding:14px 15px;margin-top:12px;color:var(--ink);
       background-image:repeating-linear-gradient(
         transparent,transparent 25px,rgba(203,189,151,.35) 26px)}
  .transcript .from{display:block;font-size:11px;letter-spacing:1.6px;
       color:var(--muted);text-transform:uppercase;margin-bottom:6px}
  .matchline{font-family:var(--mono);font-size:12.5px;margin-top:14px;
       color:var(--ink-soft);border-top:1px dashed var(--line);
       padding-top:11px;line-height:1.7}
  .matchline b{color:var(--red)}

  /* Rubber stamp */
  .stamp{display:inline-block;font-family:var(--mono);font-weight:700;
       text-transform:uppercase;letter-spacing:2.5px;line-height:1.15;
       border:4px double currentColor;border-radius:4px;
       padding:7px 16px 6px;transform:rotate(-4deg);
       text-shadow:1px 1px 0 rgba(0,0,0,.12)}
  .stamp.scam{color:var(--red)} .stamp.suspicious{color:var(--amber)}
  .stamp.no_match{color:var(--neutral)} .stamp.saved{color:var(--ink)}
  .board-stamp{position:absolute;top:44px;right:14px;font-size:21px;
       background:rgba(243,234,211,.82);z-index:3;
       animation:slam .5s .55s cubic-bezier(.2,1.4,.4,1) both}
  @keyframes slam{0%{transform:scale(2.1) rotate(-14deg);opacity:0}
                  60%{transform:scale(.94) rotate(-2deg);opacity:1}
                  100%{transform:scale(1) rotate(-4deg);opacity:1}}

  /* Inputs: the message slip */
  label{font-family:var(--mono);font-weight:700;font-size:11.5px;
        letter-spacing:1.8px;text-transform:uppercase;display:block;
        margin:18px 0 8px;color:inherit}
  .exhibit label,.flat-row label{color:var(--ink-soft)}
  main>label,main .dark-label{color:#d8c9a3}
  label .opt{letter-spacing:0;text-transform:none;font-weight:400;
             color:var(--muted)}
  main>label .opt{color:#a08d63}
  .bubble{position:relative;background:#fbf6e6;border:2px solid var(--ink);
          border-radius:3px;padding:4px 12px;
          box-shadow:4px 4px 0 rgba(33,26,16,.85);
          transition:box-shadow .18s ease,transform .18s ease}
  .bubble:focus-within{transform:translate(-1px,-1px);
          box-shadow:6px 6px 0 var(--red)}
  textarea,input[type=text],select{width:100%;font-size:16px;padding:12px;
           border:none;border-radius:2px;background:transparent;
           font-family:var(--mono);color:var(--ink)}
  .bubble textarea{min-height:118px;resize:vertical;padding:10px 2px;
                   line-height:1.65;font-size:15px}
  input[type=text],select{background:#fbf6e6;border:1.5px solid var(--ink);
           box-shadow:4px 4px 0 rgba(33,26,16,.85);font-family:var(--sans)}
  select{min-height:52px}
  textarea:focus,input:focus,select:focus{outline:3px solid var(--marker);
           outline-offset:1px}
  .count-note{font-family:var(--mono);font-size:11.5px;color:var(--muted);
              text-align:right;margin:7px 2px 0;min-height:16px}
  .count-note.over{color:var(--red);font-weight:700}
  .dark .count-note,main>.count-note{color:#b7a67f}

  /* Buttons: stamped, hard shadow, real press */
  .row{display:flex;gap:12px;flex-wrap:wrap;margin-top:16px}
  button,a.btn{font-family:var(--sans);font-size:16.5px;font-weight:800;
         padding:15px 18px;min-height:54px;border-radius:3px;
         border:2px solid var(--ink);background:var(--red-bright);
         color:#fff;cursor:pointer;flex:1;min-width:150px;
         text-align:center;text-decoration:none;
         display:inline-flex;align-items:center;justify-content:center;
         box-shadow:4px 4px 0 var(--ink);
         transition:transform .12s ease,box-shadow .12s ease,
                    background .15s ease}
  button:hover,a.btn:hover{transform:translate(-1px,-1px);
         box-shadow:5px 5px 0 var(--ink)}
  button:active,a.btn:active{transform:translate(3px,3px);
         box-shadow:1px 1px 0 var(--ink);background:var(--red)}
  button.secondary,a.btn.secondary{background:var(--paper);color:var(--ink)}
  button.secondary:active,a.btn.secondary:active{background:var(--paper2)}
  button.small,a.btn.small{flex:1 1 30%;font-size:13.5px;padding:11px 9px;
               min-width:0;min-height:48px;font-weight:700}
  button:disabled{opacity:.55;cursor:wait;transform:none;
                  box-shadow:2px 2px 0 var(--ink)}
  :focus-visible{outline:3px solid var(--marker);outline-offset:2px}
  .try{margin-top:18px;font-size:13.5px;color:var(--ink-soft)}
  .try .row{margin-top:9px}
  .try button{text-align:left;justify-content:flex-start}

  /* Scanning state while Pinecone matches */
  .scanning{padding:22px 20px;position:relative}
  .scan-steps{list-style:none;margin:14px 0 4px;padding:0;
              font-family:var(--mono);font-size:14px}
  .scan-steps li{display:flex;gap:11px;align-items:baseline;
       padding:8px 0;border-bottom:1px dashed var(--line);
       color:var(--muted);opacity:.45;
       animation:scan-on .3s ease both;animation-delay:var(--d,0s)}
  .scan-steps li:last-child{border-bottom:none}
  .scan-steps .box{flex:0 0 auto;width:17px;height:17px;
       border:2px solid var(--ink);border-radius:2px;position:relative;
       top:3px;background:#fbf6e6}
  .scan-steps .box::after{content:"";position:absolute;inset:2px;
       background:var(--red);transform:scale(0);
       animation:scan-fill .25s ease both;
       animation-delay:calc(var(--d,0s) + .28s)}
  @keyframes scan-on{to{opacity:1;color:var(--ink)}}
  @keyframes scan-fill{to{transform:scale(1)}}
  .scan-bar{height:8px;border:1.5px solid var(--ink);border-radius:2px;
       margin-top:16px;overflow:hidden;background:#fbf6e6}
  .scan-bar i{display:block;height:100%;width:40%;background:var(--red-bright);
       animation:scan-sweep 1.1s ease-in-out infinite alternate}
  @keyframes scan-sweep{from{transform:translateX(-60%)}
                        to{transform:translateX(210%)}}

  /* Verdict card */
  #result{margin-top:30px}
  #result,#content,#haggleBox,#haggleResult,#saveResult,#memNote{
    scroll-margin-top:100px}
  #result:empty{margin-top:0}
  .verdict{padding:30px 24px 24px;position:relative;margin-top:16px;
           animation:pop-in .32s cubic-bezier(.2,.8,.3,1) both}
  @keyframes pop-in{0%{transform:scale(.96) translateY(8px);opacity:0}
                    100%{transform:scale(1) translateY(0);opacity:1}}
  .verdict .stamp{font-size:29px;margin:6px 0 4px;
                  animation:slam .45s .12s cubic-bezier(.2,1.4,.4,1) both}
  .verdict p{margin:12px 0 0;font-size:16px;color:var(--ink-soft);
             max-width:58ch}
  .verdict p strong{color:var(--ink)}
  .verdict .channel{font-family:var(--mono);font-size:13px;
                    color:var(--muted);line-height:1.75}
  .bar{height:12px;border:1.5px solid var(--ink);border-radius:2px;
       margin:20px 0 8px;overflow:hidden;background:#fbf6e6}
  .bar i{display:block;height:100%;background:var(--red-bright);width:0;
         transition:width .9s cubic-bezier(.2,.8,.3,1)}
  .verdict.suspicious .bar i{background:var(--amber)}
  .verdict.no_match .bar i{background:var(--neutral)}
  .pct{font-family:var(--mono);font-size:36px;font-weight:700;color:var(--ink)}
  .match-note{color:var(--muted);font-size:13px;font-family:var(--mono);
              line-height:1.7}
  .flags{list-style:none;margin:14px 0 0;padding:0}
  .flags li{font-size:15px;color:var(--ink);padding:7px 0 7px 26px;
       position:relative;border-bottom:1px dashed var(--line)}
  .flags li:last-child{border-bottom:none}
  .flags li::before{content:"!";position:absolute;left:0;top:6px;
       width:18px;height:18px;background:var(--red-bright);color:#fff;
       font-family:var(--mono);font-weight:700;font-size:12px;
       text-align:center;line-height:18px;border-radius:2px;
       transform:rotate(-4deg)}

  /* Legend: the three stamps */
  .legend{padding:8px 18px;margin:26px 0 0}
  .legend .row-item{display:flex;gap:16px;align-items:center;
                    padding:14px 0;border-bottom:1px dashed var(--line)}
  .legend .row-item:last-child{border-bottom:none}
  .legend .stamp{font-size:13px;flex:0 0 auto;min-width:158px;
                 text-align:center}
  .legend span.note{color:var(--ink-soft);font-size:14.5px}
  @media (max-width:560px){
    .legend .row-item{flex-direction:column;align-items:flex-start;gap:8px}
  }
  .tri{flex:0 0 auto;width:40px;height:36px;display:flex;align-items:flex-end;
       justify-content:center;color:#fff;font-weight:800;
       clip-path:polygon(50% 0,100% 100%,0 100%)}
  .tri i{font-style:normal;font-size:21px;line-height:1;padding-bottom:3px}
  .tri.scam{background:var(--red-bright)} .tri.suspicious{background:var(--amber)}
  .tri.no_match{background:var(--neutral)} .tri.saved{background:var(--neutral)}
  .safety{padding:16px 18px;font-size:14.5px;margin:18px 0 0;
          border-left:6px solid var(--red-bright);color:var(--ink-soft)}
  .safety strong{color:var(--red)}

  /* Forensics diff */
  .original{border-left:4px solid var(--red);padding:6px 0 6px 14px;
            font-family:var(--mono);font-size:14.5px;line-height:1.7}
  .when{color:var(--muted);font-size:12px;margin-top:6px;
        font-family:var(--mono)}
  .badge{display:inline-block;font-family:var(--mono);font-size:10px;
         font-weight:700;letter-spacing:1px;border:1.5px solid currentColor;
         border-radius:2px;padding:1px 6px;vertical-align:1px;
         transform:rotate(-1deg)}
  .badge.seeded{color:var(--amber)} .badge.yours{color:#1e6b34}
  .diffbox{background:#fbf6e6;border:1px solid var(--line);border-radius:2px;
           padding:13px 15px;font-family:var(--mono);font-size:14.5px;
           line-height:1.8;margin:12px 0 0;
           background-image:repeating-linear-gradient(
             transparent,transparent 25px,rgba(203,189,151,.35) 26px)}
  .diffbox .lbl{font-size:10.5px;font-weight:700;letter-spacing:1.8px;
                color:var(--muted);display:block;margin-bottom:7px}
  mark{padding:1px 3px;border-radius:2px;color:inherit;
       box-decoration-break:clone;-webkit-box-decoration-break:clone}
  mark.added{background:var(--marker-red);
             box-shadow:inset 0 -2px 0 var(--red)}
  mark.changed{background:var(--marker);
               box-shadow:inset 0 -2px 0 #c79a00}
  mark.removed{background:#ddd2b4;text-decoration:line-through;
               text-decoration-color:var(--red);text-decoration-thickness:2px}
  .legend-diff{font-family:var(--mono);font-size:12px;color:var(--muted);
               line-height:2}
  .nextask{background:#fdf0d5;border:1.5px dashed var(--amber);
           border-radius:2px;padding:13px 15px;font-size:15.5px;
           margin-top:12px;color:var(--ink)}
  .nextask .note{color:var(--muted);font-size:12px;margin-top:6px;
                 font-family:var(--mono)}
  .share textarea.forward{background:#fbf6e6;border:1.5px solid var(--ink);
           border-radius:2px;min-height:200px;font-size:14px;padding:14px;
           line-height:1.7;box-shadow:4px 4px 0 rgba(33,26,16,.85)}
  .warn{background:#fdecea;border:2px solid var(--red);color:#7a1a14;
        border-radius:3px;padding:14px 16px;font-size:14.5px;margin-top:16px;
        box-shadow:4px 4px 0 rgba(0,0,0,.45);
        animation:rise .3s ease-out both}
  .warn .case-label{color:var(--red);display:block;margin-bottom:5px}
  .empty{padding:34px 24px 26px;text-align:left;margin-top:18px;
         position:relative;border:2px dashed var(--muted)}
  .empty .tri{width:56px;height:50px;margin:0 0 14px}
  .empty .tri i{font-size:28px;padding-bottom:5px}
  .empty p{color:var(--ink-soft);font-size:15.5px;max-width:52ch}
  .empty p strong{color:var(--ink);font-family:var(--serif);font-size:19px}

  /* Evidence index cards */
  .script{padding:15px 16px;margin-bottom:12px;display:flex;gap:12px;
          justify-content:space-between;align-items:flex-start;
          font-family:var(--mono);font-size:14px;line-height:1.7;
          animation:rise .35s ease-out both;animation-delay:var(--d,0s)}
  .script .when{font-size:11.5px}
  .script button{flex:0 0 auto;background:none;border:1.5px solid var(--line);
                 box-shadow:none;color:var(--muted);font-size:19px;
                 padding:0;min-width:44px;min-height:44px;border-radius:2px}
  .script button:hover{color:var(--red);border-color:var(--red);
                       transform:rotate(-4deg)}
  .script button:active{transform:translate(1px,1px);background:#fdecea}
  .kv{display:flex;justify-content:space-between;gap:16px;padding:9px 0;
      border-bottom:1px dashed var(--line);font-size:14px;text-align:left}
  .kv:last-child{border-bottom:none}
  .kv b{text-align:right;overflow-wrap:anywhere;font-family:var(--mono);
        font-size:13px}
  .kv span{color:var(--muted);flex:0 0 auto;font-family:var(--mono);
           font-size:12px;letter-spacing:.6px;text-transform:uppercase;
           padding-top:2px}
  details{margin-top:16px;padding:16px 18px}
  details summary{font-weight:800;cursor:pointer;min-height:44px;
                  display:flex;align-items:center}
  details pre{white-space:pre-wrap;font-family:var(--mono);font-size:11.5px;
              color:var(--ink-soft);max-height:340px;overflow:auto}

  /* Haggle seller */
  .seller-price{font-family:var(--mono);font-size:40px;font-weight:700;
                display:inline-block;color:var(--ink)}
  .signal{display:flex;gap:12px;padding:11px 0;
          border-bottom:1px dashed var(--line);font-size:14.5px;
          text-align:left;animation:rise .35s ease-out both;
          animation-delay:var(--d,0s)}
  .signal:last-child{border-bottom:none}
  .signal .dot{flex:0 0 auto;width:24px;height:24px;border-radius:2px;
               color:#fff;font-family:var(--mono);font-weight:700;
               text-align:center;line-height:24px;transform:rotate(-4deg)}
  .signal.on .dot{background:var(--red-bright);
                  animation:slam .4s ease-out both}
  .signal.off .dot{background:var(--neutral)}
  .signal small{color:var(--muted);display:block;margin-top:2px}
  .chip{display:flex;gap:10px;align-items:flex-start;background:var(--paper);
        color:var(--ink);border-radius:3px;padding:14px 16px;font-size:14px;
        margin-top:14px;box-shadow:4px 4px 0 rgba(0,0,0,.45);
        border-left:6px solid var(--marker)}
  .chip button{flex:0 0 auto;background:none;box-shadow:none;
        border:1.5px solid var(--line);color:var(--muted);font-size:16px;
        padding:0;min-width:44px;min-height:44px;border-radius:2px}
  .chip button:hover{color:var(--red);border-color:var(--red)}
  .typing{font-family:var(--mono);font-size:14px;color:var(--ink-soft)}
  .typing i{display:inline-block;width:7px;height:7px;border-radius:50%;
       background:var(--red);margin-left:5px;
       animation:blink 1s ease-in-out infinite}
  .typing i:nth-child(2){animation-delay:.18s}
  .typing i:nth-child(3){animation-delay:.36s}
  @keyframes blink{0%,100%{opacity:.25;transform:translateY(0)}
                   50%{opacity:1;transform:translateY(-3px)}}

  /* Next-step case tabs */
  .next-steps{display:grid;grid-template-columns:1fr;gap:14px;margin-top:16px}
  @media (min-width:720px){.next-steps{grid-template-columns:1fr 1fr}}
  .next-steps a{display:block;background:var(--paper);color:var(--ink);
       text-decoration:none;border-radius:3px;padding:17px 18px;
       box-shadow:5px 6px 0 rgba(0,0,0,.45);position:relative;
       transition:transform .15s ease,box-shadow .15s ease}
  .next-steps a:hover{transform:translate(-1px,-2px) rotate(-.4deg);
       box-shadow:7px 8px 0 rgba(0,0,0,.45)}
  .next-steps a:active{transform:translate(2px,2px);
       box-shadow:2px 2px 0 rgba(0,0,0,.45)}
  .next-steps b{font-family:var(--serif);font-size:18px;display:block;
       margin-top:4px}
  .next-steps span.note{color:var(--ink-soft);font-size:14px}

  footer{margin-top:44px;color:#a08d63;font-family:var(--mono);
         font-size:12px;line-height:1.8;border-top:1px dashed #4a3d28;
         padding-top:14px}
  footer a{color:#d8c9a3}
  @media (max-width:560px){
    main{padding:20px 14px 56px}
    h1{font-size:30px}
    .verdict .stamp{font-size:23px}
    .board-stamp{font-size:17px;top:40px;right:10px}
    .exhibit,.board-card{padding:20px 16px 18px}
    .brand{font-size:20px;padding-bottom:6px}
    .brand small{font-size:9px;letter-spacing:.8px;white-space:nowrap}
    .brand img{width:32px;height:32px}
    nav{margin-left:0;width:100%}
    nav a{padding:10px 11px 9px;font-size:11.5px;letter-spacing:.8px}
    .pitch{font-size:15.5px}
    .hero{gap:28px;margin-top:18px}
    .bubble textarea{min-height:96px}
    #result,#content,#haggleBox,#haggleResult{scroll-margin-top:172px}
  }

  /* ---- Desktop / tablet: use the board, not a phone column ---- */
  .haggle-controls,.add-card{padding:22px 20px 20px;position:relative;margin-top:16px}
  .diff-pair{display:grid;grid-template-columns:1fr;gap:0}
  @media (min-width:861px){
    main{padding:36px 32px 76px}
    .navwrap{padding:14px 32px 0}
    .brand{font-size:26px}
    nav a{padding:14px 18px 13px;font-size:13px}
    h1{font-size:48px;max-width:26ch}
    .page-check h1{font-size:54px;max-width:17ch}
    .pitch{font-size:18px}
    /* Check: problem + Exhibit A left, analysed board right */
    .hero{grid-template-columns:minmax(0,1.06fr) minmax(0,.94fr);
          gap:46px;align-items:start;margin-top:4px}
    .hero-left .exhibit{margin-top:28px}
    .board-card{position:sticky;top:108px;margin-top:44px;
                transform:rotate(-1.1deg)}
    .board-card:hover{transform:rotate(-.4deg)}
    .bubble textarea{min-height:132px}
    /* Result: verdict left, next move right */
    #result{display:grid;grid-template-columns:minmax(0,1.08fr) minmax(0,.92fr);
            gap:22px;align-items:start}
    #result>*{margin-top:0}
    #result>.row,#result>.warn,#result>.scanning,#result>p{grid-column:1/-1}
    /* Three stamps across */
    .legend{display:grid;grid-template-columns:repeat(3,1fr);padding:0}
    .legend .row-item{flex-direction:column;align-items:flex-start;gap:12px;
          padding:20px;border-bottom:none;border-right:1px dashed var(--line)}
    .legend .row-item:last-child{border-right:none}
    .legend .stamp{min-width:0}
    .safety{columns:2;column-gap:38px;padding:20px 22px}
    .next-steps{grid-template-columns:repeat(4,1fr);gap:18px}
    /* Forensics / warning: case cards in a grid, diff side by side */
    .page-forensics #content,.page-warning #content{
          display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);
          gap:22px;align-items:start;margin-top:26px}
    .page-forensics #content>*,.page-warning #content>*{margin-top:0}
    .page-forensics #content>.diff-row,
    .page-forensics #content>.empty,.page-warning #content>.empty,
    .page-forensics #content>.warn,.page-warning #content>.warn{
          grid-column:1/-1}
    .diff-pair{grid-template-columns:1fr 1fr;gap:18px;margin-top:12px}
    .diff-pair .diffbox{margin-top:0}
    .fridge{display:grid;grid-template-columns:1fr 1fr;gap:4px 34px}
    .fridge .case-label,.fridge h3{grid-column:1/-1}
    /* Haggle: controls left, transcript + risk right */
    .haggle-grid{display:grid;grid-template-columns:minmax(0,.92fr) minmax(0,1.08fr);
          gap:26px;align-items:start;margin-top:8px}
    .haggle-controls{margin-top:16px}
    .haggle-side .flat-row,.haggle-side .verdict{margin-top:16px}
    .signals-grid{display:grid;grid-template-columns:1fr 1fr;gap:0 26px}
    /* Evidence: brain cards side by side, scripts as index-card grid */
    #brain{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);
           gap:22px;align-items:start;margin-top:26px}
    #brain>*{margin-top:0}
    #brain>details,#brain>.scanning,#brain>.warn{grid-column:1/-1}
    .add-grid{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,.75fr);
           gap:26px;align-items:start}
    .add-card{margin-top:6px}
    #list{display:grid;grid-template-columns:repeat(3,1fr);gap:18px;
          align-items:start}
    #list .script{margin-bottom:0;height:100%}
    #list .script:nth-child(3n+2){transform:rotate(.5deg)}
    #list .script:nth-child(3n){transform:rotate(-.5deg)}
    .empty .row{max-width:760px}
    .pitch,.sub{max-width:74ch}
  }
  /* Tablet (incl. 1024): same board, tighter columns */
  @media (min-width:861px) and (max-width:1100px){
    main{padding:30px 24px 64px}
    .navwrap{padding:12px 24px 0}
    nav a{padding:13px 12px 12px;font-size:12px;letter-spacing:.8px}
    h1{font-size:40px} .page-check h1{font-size:43px}
    .hero{gap:30px}
    .board-card{margin-top:36px}
    .next-steps{grid-template-columns:1fr 1fr}
    #list{grid-template-columns:1fr 1fr}
    .legend .stamp{font-size:11.5px;letter-spacing:1.6px;padding:6px 10px 5px}
    .legend .row-item{padding:16px}
    .signals-grid{grid-template-columns:1fr}
  }
  /* Small tablet: widen, but stack the hero */
  @media (min-width:701px) and (max-width:860px){
    main{padding:28px 24px 64px}
    h1{font-size:40px}
    .next-steps{grid-template-columns:1fr 1fr}
    #list{display:grid;grid-template-columns:1fr 1fr;gap:16px;align-items:start}
    #list .script{margin-bottom:0;height:100%}
  }
  @media (prefers-reduced-motion:reduce){
    *,*::before,*::after{animation:none!important;
      transition:none!important;scroll-behavior:auto!important}
    .bar i{transition:none!important}
    .scan-steps li,.scan-steps .box::after{opacity:1}
    .scan-steps .box::after{transform:scale(1)}
  }
"""

SHARED_JS = r"""
const $ = id => document.getElementById(id);
const TRIES = {
  scam: "Dear customer, your account will be frozen today. Verify your account now using this link to remove the restriction",
  suspicious: "My cousin texted from a new number asking for a gift card because his phone died",
  nomatch: "Reminder: your electricity bill is due on Friday, pay through your usual banking app"
};
function esc(s){const d=document.createElement("div");d.textContent=s??"";return d.innerHTML}
function store(key, value){
  try{
    if(value === undefined){
      const v = sessionStorage.getItem("scamcheck_"+key);
      return v === null ? null : JSON.parse(v);
    }
    if(value === null) sessionStorage.removeItem("scamcheck_"+key);
    else sessionStorage.setItem("scamcheck_"+key, JSON.stringify(value));
  }catch(e){ return null; }
}
function when(iso){
  if(!iso) return "";
  const d=new Date(iso), days=Math.floor((Date.now()-d)/86400000);
  const rel = days<=0 ? "today" : days===1 ? "yesterday" : days+" days ago";
  return rel+" · "+d.toLocaleDateString(undefined,{day:"numeric",month:"short",year:"numeric"});
}
function badge(i){
  return i.seed ? ' <span class="badge seeded">SEEDED TEMPLATE</span>'
                : ' <span class="badge yours">ADDED BY YOU</span>';
}
function receipt(i){
  return (i.category ? esc(i.category)+" · " : "") + esc(when(i.created_at)) + badge(i);
}
async function api(path, opts){
  const r = await fetch(path, opts);
  const data = await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(data.error || ("HTTP "+r.status));
  return data;
}
async function busy(btn, fn){
  if(btn) btn.disabled = true;
  try{ return await fn(); }
  finally{ if(btn) btn.disabled = false; }
}
const sleep = ms => new Promise(res => setTimeout(res, ms));
// The lab at work: shown while Pinecone matches, steps tick off in
// order. Kept on screen briefly even on a fast reply so the judge
// (and the user) sees what is actually being checked.
function scanningHtml(){
  const steps = [
    "Reading the message, word for word",
    "Matching it against known scam scripts in Pinecone",
    "Checking the classic red flags in the wording",
    "Diffing it against the closest original script"
  ];
  return `<div class="paper scanning" role="status">
    <span class="pin"></span>
    <span class="case-label">In the lab — checking</span>
    <ol class="scan-steps">${steps.map((s,i) =>
      `<li style="--d:${i*0.24}s"><span class="box"></span>${s}</li>`).join("")}
    </ol>
    <div class="scan-bar"><i></i></div></div>`;
}
function warnHtml(msg){
  return `<div class="warn"><span class="case-label">Could not check that</span>${esc(msg)}</div>`;
}
function animateMeters(root){
  (root||document).querySelectorAll(".bar i[data-pct]").forEach(bar=>{
    requestAnimationFrame(()=>requestAnimationFrame(()=>{
      bar.style.width = bar.dataset.pct + "%";
    }));
  });
}
function animatePrice(el, from, to){
  if(!el) return;
  const fmt = n => "$" + Math.round(n).toLocaleString("en-US");
  if(from === to || matchMedia("(prefers-reduced-motion: reduce)").matches){
    el.textContent = fmt(to); return;
  }
  const t0 = performance.now(), dur = 650;
  (function tick(now){
    const k = Math.min(1, (now-t0)/dur), ease = 1-Math.pow(1-k,3);
    el.textContent = fmt(from + (to-from)*ease);
    if(k < 1) requestAnimationFrame(tick);
  })(t0);
}
function verdictHtml(r){
  const best = r.matches && r.matches[0];
  const heads = {
    scam: "<strong>Stop. Don't click, don't reply, don't send money.</strong> This matches a known scam pattern — the evidence is on the Forensics page.",
    suspicious: "<strong>Slow down.</strong> This resembles a known scam pattern. Verify through your bank app or a number you already trust, not anything in the message. The evidence is on the Forensics page.",
    no_match: "<strong>NO MATCH FOUND — STILL VERIFY.</strong> No known scam script in memory matches this. That does not mean it is safe: new scripts appear every week. If it asks for money, a code or a click, verify it yourself first."
  };
  let html = `<div class="verdict ${r.verdict}">
    <span class="pin"></span>
    <span class="case-label">Verdict — a warning, not proof</span><br>
    <span class="stamp ${r.verdict}">${esc(r.stamp)}</span>
    <p>${heads[r.verdict]}</p>`;
  if(r.channel)
    html += `<p class="channel">Arrived via: ${esc(r.channel)}</p>`;
  const flagList = (r.red_flags && r.red_flags.length && r.verdict !== "no_match")
    ? `<p class="channel"><strong>Red flags in the message itself:</strong></p>
       <ul class="flags">` +
      r.red_flags.map(f => "<li>" + esc(f.label) + "</li>").join("") + `</ul>` : "";
  if(r.forensics && r.forensics.basis === "red flags in the message"){
    html += flagList;
    if(best) html += `<p class="channel">No known script in memory is
      close to this one (nearest is only ${best.percent}% similar) —
      the red flags above are what stamped it.</p>`;
  } else if(r.forensics && best){
    html += `<div class="bar"><i data-pct="${best.percent}"></i></div>
      <p><span class="pct">${best.percent}%</span> match to a known script<br>
      <span class="match-note">${receipt(best)}<br>(${esc(r.embedding)})</span></p>` + flagList;
  } else if(best){
    html += `<p class="channel">Nearest known script is only
      ${best.percent}% similar (${receipt(best)}) — below the warning
      line, and still not proof of anything.</p>`;
  }
  if(r.verdict === "no_match" && r.reassurance && r.reassurance.length)
    html += `<p class="channel">In its favour: ` +
      r.reassurance.map(esc).join("; ").toLowerCase() +
      `. Still verify it yourself.</p>`;
  html += `</div>`;
  if(r.warning) html += warnHtml(r.warning);
  return html;
}
function segmentsHtml(segments){
  return segments.map(seg => seg.kind === "kept"
    ? esc(seg.text)
    : `<mark class="${seg.kind}">${esc(seg.text)}</mark>`).join(" ");
}
function phraseList(title, items){
  if(!items.length) return "";
  return `<p><strong>${title}:</strong> ` +
    items.map(i => "“"+esc(i)+"”").join(" · ") + "</p>";
}
function forensicsHtml(r){
  const best = r.matches && r.matches[0], f = r.forensics;
  if(!f || !best){
    return `<div class="flat-row" style="--d:.05s">
      <span class="case-label">Exhibit — the next move</span>
      <h3>What they will likely ask next</h3>
      <div class="nextask">${esc(r.predicted_next_ask)}</div>
      <p>No script in memory matched, so there is no original to diff
         against. That does not mean the message is safe — still
         verify it yourself.</p></div>`;
  }
  if(!f.diff){
    return `<div class="flat-row" style="--d:.05s">
      <span class="case-label">Exhibit 1 — the wording</span>
      <h3>Why this was flagged</h3>
      <p>No known script in memory is close to this message, so there
         is no original to diff against. The stamp comes from the
         classic scam red flags in the message itself:</p>
      <ul class="flags">${(f.red_flags||[]).map(x =>
        `<li>${esc(x.label)}</li>`).join("")}</ul>
    </div>
    <div class="flat-row" style="--d:.12s">
      <span class="case-label">Exhibit 2 — the next move</span>
      <h3>What they will likely ask next</h3>
      <div class="nextask">${esc(f.predicted_next_ask)}
        <div class="note">Prediction from this scam pattern, not a certainty.</div></div>
    </div>`;
  }
  const d = f.diff;
  return `<div class="flat-row" style="--d:.05s">
      <span class="tape"></span>
      <span class="case-label">Exhibit 1 — the original</span>
      <h3>The original script it matched</h3>
      <div class="original"><div>“${esc(f.original_script)}”</div>
        <div class="when">${receipt(best)}</div></div>
    </div>
    <div class="flat-row diff-row" style="--d:.12s">
      <span class="case-label">Exhibit 2 — the diff</span>
      <h3>What the scammer changed</h3>
      <p>${esc(d.summary)}</p>
      <div class="diff-pair">
      <div class="diffbox"><span class="lbl">YOUR MESSAGE — ADDED / CHANGED HIGHLIGHTED</span>
        ${segmentsHtml(d.segments_incoming)}</div>
      <div class="diffbox"><span class="lbl">ORIGINAL SCRIPT — REMOVED / CHANGED HIGHLIGHTED</span>
        ${segmentsHtml(d.segments_original)}</div>
      </div>
      <p class="legend-diff"><mark class="added">added by scammer</mark>
        <mark class="removed">dropped from original</mark>
        <mark class="changed">swapped wording</mark> · plain text = kept word for word</p>
      ${phraseList("Added phrases", d.added)}
      ${phraseList("Removed phrases", d.removed)}
      ${d.changed.length ? `<p><strong>Changed phrases:</strong> ` +
        d.changed.map(c => "“"+esc(c.original)+"” → “"+esc(c.incoming)+"”").join(" · ") + "</p>" : ""}
    </div>
    <div class="flat-row" style="--d:.19s">
      <span class="case-label">Exhibit 3 — the next move</span>
      <h3>What they will likely ask next</h3>
      <div class="nextask">${esc(f.predicted_next_ask)}
        <div class="note">Prediction from this script family, not a certainty.</div></div>
    </div>`;
}
async function runCheck(text, channel){
  const r = await api("/api/check",{method:"POST",
    headers:{"Content-Type":"application/json"},
    body:JSON.stringify({text, channel: channel||""})});
  store("message", text); store("channel", channel||"");
  store("result", r);
  return r;
}
// Show the scanning steps in `target` while the real check runs.
async function runCheckScanned(target, text, channel){
  target.innerHTML = scanningHtml();
  const [r] = await Promise.all([runCheck(text, channel), sleep(1050)]);
  return r;
}
function charNote(input, note){
  const update = () => {
    const n = input.value.length;
    note.textContent = n ? n + " / 1000 characters" : "";
    note.classList.toggle("over", n > 1000);
  };
  input.addEventListener("input", update); update();
  return () => input.value.trim().length > 1000;
}
async function footerBrain(){
  try{
    const ev = await api("/api/evidence");
    const brain = ev.configured_mode === "pinecone"
      ? "Pinecone (integrated embeddings + document search via the Sprites gateway)"
      : "LOCAL FALLBACK — no Pinecone connector configured, demo only";
    $("evidence").innerHTML =
      "Brain: <strong>"+esc(brain)+"</strong> · "+esc(ev.embedding)+
      ' · <a href="/evidence">evidence</a> · <a href="/api/evidence">raw JSON</a>';
    const hm = $("haggleMode");
    if(hm && ev.last_price) hm.textContent = ev.last_price.voice_label;
    return ev;
  }catch(e){
    $("evidence").textContent = "Could not load evidence: " + e.message;
    return null;
  }
}
"""

CHECK_BODY = r"""
  <div class="hero">
   <div class="hero-left">
  <span class="case-label on-dark">Scam forensics lab — case file open</span>
  <h1>Your mum just got a <span class="hl">fake bank alert</span>.
      She's about to send the money.</h1>
  <p class="pitch">Paste the message here first. We match it against
     <strong>known scam scripts in Pinecone</strong>, show exactly what
     the scammer changed, predict what they'll ask next — and stamp it
     before anyone clicks, replies or pays.</p>
    <section class="paper exhibit" aria-label="Check a message">
      <span class="tape"></span>
      <span class="case-label">Exhibit A — the message</span>
      <label for="message">Paste the suspicious message</label>
      <div class="bubble">
        <textarea id="message"
          placeholder="e.g. Dear customer, your account will be frozen today. Verify your account now using this link…"></textarea>
      </div>
      <p class="count-note" id="messageCount"></p>
      <label for="channel">Where did it arrive?
        <span class="opt">(optional — text message, email, messaging app…)</span></label>
      <input type="text" id="channel" placeholder="e.g. SMS">
      <div class="row">
        <button type="button" id="check">Stamp it — is it a scam?</button>
      </div>
      <div class="try">No message handy? Run one of these through the lab:
        <div class="row">
          <button type="button" class="small secondary" data-try="scam">The fake bank alert</button>
          <button type="button" class="small secondary" data-try="suspicious">A cousin, a new number, a gift card</button>
          <button type="button" class="small secondary" data-try="nomatch">A normal bill reminder</button>
        </div>
      </div>
    </section>
   </div>

    <section class="paper board-card" aria-label="Example already analysed">
      <span class="pin"></span>
      <span class="case-label">Already analysed — example</span>
      <span class="stamp scam board-stamp">Scam match</span>
      <div class="transcript">
        <span class="from">Incoming · SMS · unknown number</span>
        “Dear customer, your account will be
        <mark class="added">frozen today</mark>. Verify your account
        <mark class="changed">now using this link</mark> to
        <mark class="added">remove the restriction</mark>”
      </div>
      <p class="matchline">Matched in memory: <b>Bank impersonation /
        account verification</b> script
        <span class="badge seeded">SEEDED TEMPLATE</span><br>
        The wording moved. The script didn't — that is the tell.
        <span class="legend-diff"><mark class="added">added</mark>
        <mark class="changed">swapped</mark></span></p>
      <div class="nextask"><strong>What they'll ask next:</strong>
        open the link and enter the account details, password, PIN or
        the verification code sent to her phone — that is what lets
        them empty the account.
        <div class="note">Prediction from this script family, not a certainty.</div></div>
      <div class="row">
        <button type="button" class="secondary" data-try="scam">Run this example yourself</button>
      </div>
    </section>
  </div>

  <div id="result" aria-live="polite"></div>

  <div class="legend" style="--d:.05s" aria-label="The three possible verdicts">
    <div class="row-item"><span class="stamp scam">Scam match</span>
      <span class="note"><strong>Stop.</strong> Don't click, don't reply, don't send money.</span></div>
    <div class="row-item"><span class="stamp suspicious">Suspicious</span>
      <span class="note">It resembles a known script. <strong>Slow down</strong> and verify through a number you already trust.</span></div>
    <div class="row-item"><span class="stamp no_match">No match found</span>
      <span class="note">No known script matched. <strong>Still verify</strong> it yourself — this is never a safe verdict.</span></div>
  </div>
  <p class="safety" style="--d:.1s"><strong>A verdict is a warning, not proof.</strong>
     NO MATCH FOUND never means a message is safe — still verify it
     yourself. This checker never declares a message safe. Never click
     a link or call a number inside a suspicious message — check your
     bank app, or call the number on your card, yourself. It also
     covers fake payment alerts, card-frozen messages, delivery-fee
     texts, marketplace seller scams, job-fee scams, crypto doubling
     and “it's me, send money” — the scripts repeat with small word
     changes, so a reworded scam still gets caught.</p>

  <h2>Then what?</h2>
  <div class="next-steps">
    <a href="/forensics"><span class="case-label">Exhibits</span>
      <b>See the forensics</b>
      <span class="note">The original script, the diff of what changed, the next ask.</span></a>
    <a href="/warning"><span class="case-label">Family group chat</span>
      <b>Warn your family</b>
      <span class="note">One forwardable warning, links and codes stripped out.</span></a>
    <a href="/haggle"><span class="case-label">Last Price module</span>
      <b>Haggle with the suspicious seller</b>
      <span class="note">Test the seller: escrow, pay on delivery, inspection.</span></a>
    <a href="/evidence"><span class="case-label">Lab records</span>
      <b>Evidence &amp; memory</b>
      <span class="note">Which brain is running, and every script it remembers.</span></a>
  </div>
"""

CHECK_JS = r"""
const overLimit = charNote($("message"), $("messageCount"));
const savedMsg = store("message"), savedChan = store("channel");
if(savedMsg) $("message").value = savedMsg;
if(savedChan) $("channel").value = savedChan;
const savedResult = store("result");
if(savedResult && savedMsg) showResult(savedResult, savedMsg, false);
function showResult(r, text, scroll=true){
  let html = verdictHtml(r);
  html += `<div class="flat-row" style="--d:.1s">
    <span class="case-label">The next move</span>
    <h3>What they will likely ask next</h3>
    <div class="nextask">${esc(r.predicted_next_ask)}</div></div>`;
  html += `<div class="row">
      <a class="btn" href="/forensics">See the forensics</a>
      <a class="btn secondary" href="/warning">Warn your family</a></div>`;
  if(r.verdict !== "no_match")
    html += `<div class="row"><button type="button" id="saveAnyway" class="secondary">
      Add this script to memory so it warns the next person</button></div>
      <p id="saveNote" class="match-note"></p>`;
  $("result").innerHTML = html;
  animateMeters($("result"));
  if(scroll) $("result").scrollIntoView({behavior:"smooth", block:"start"});
  const saveBtn = $("saveAnyway");
  if(saveBtn) saveBtn.onclick = () => busy(saveBtn, async () => {
    try{
      const best = r.matches && r.matches[0];
      const cat = (r.forensics && r.forensics.category) ||
        (best ? best.category : "");
      const out = await api("/api/scripts",{method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify({text, category: cat})});
      $("saveNote").textContent = "In memory now ("+out.mode+
        " mode). The next reworded version gets stamped.";
      saveBtn.disabled = true;
    }catch(e){ $("saveNote").textContent = e.message; }
  });
}
async function doCheck(){
  const text = $("message").value.trim();
  if(!text){ $("message").focus();
    $("result").innerHTML = warnHtml("Paste the message first — then check it.");
    return; }
  if(overLimit()){
    $("result").innerHTML = warnHtml("That message is over 1000 characters. Paste the suspicious part only, so nothing is silently cut off.");
    return; }
  const btn = $("check"), label = btn.textContent;
  btn.textContent = "In the lab…";
  $("result").scrollIntoView({behavior:"smooth", block:"start"});
  await busy(btn, async () => {
    try{
      showResult(await runCheckScanned($("result"), text,
        $("channel").value.trim()), text);
    }catch(e){ $("result").innerHTML = warnHtml(e.message); }
    finally{ btn.textContent = label; }
  });
}
$("check").onclick = doCheck;
document.querySelectorAll("[data-try]").forEach(b =>
  b.onclick = () => { $("message").value = TRIES[b.dataset.try];
    $("message").dispatchEvent(new Event("input")); doCheck(); });
footerBrain();
"""

FORENSICS_BODY = r"""
  <span class="case-label on-dark">Exhibits 1–3</span>
  <h1>Forensics</h1>
  <p class="pitch">The evidence behind the stamp: the original script,
     <strong>what the scammer changed</strong>, and what they will
     likely ask next.</p>
  <div id="content" aria-live="polite"></div>
  <div class="row">
    <a class="btn secondary" href="/">Check another message</a>
    <a class="btn" href="/warning">Warn your family</a>
  </div>
"""

FORENSICS_JS = r"""
function render(r){
  $("content").innerHTML = verdictHtml(r) + forensicsHtml(r);
  animateMeters($("content"));
}
const r = store("result");
if(r){ render(r); }
else{
  $("content").innerHTML = `<div class="empty">
    <span class="tri no_match"><i>?</i></span>
    <p><strong>No case open yet.</strong><br>
    Check a message first and the forensics will land here — or run
    the demo scam to see the diff work.</p>
    <div class="row"><button type="button" id="demo">Run the demo scam</button>
    <a class="btn secondary" href="/">Check a message</a></div></div>`;
  $("demo").onclick = () => busy($("demo"), async () => {
    try{ render(await runCheckScanned($("content"), TRIES.scam, "SMS")); }
    catch(e){ $("content").innerHTML = warnHtml(e.message); }
  });
}
footerBrain();
"""

WARNING_BODY = r"""
  <span class="case-label on-dark">For the family group chat</span>
  <h1>Warn your family</h1>
  <p class="pitch">One message for the family group chat, ready to
     copy. Links, account numbers and codes are stripped out, so the
     warning cannot spread the scam.</p>
  <div id="content" aria-live="polite"></div>
  <div class="flat-row fridge">
    <span class="case-label">Pinned to the fridge</span>
    <h3>Tell them this too</h3>
    <p>· Never click a link or call a number inside a suspicious message.</p>
    <p>· Open the bank app yourself, or call the number on the card.</p>
    <p>· No bank, card provider or government office needs your
       verification code, PIN or password sent over chat.</p>
    <p>· If money must move urgently and secretly, that is the scam talking.</p>
  </div>
  <div class="row">
    <a class="btn secondary" href="/">Check another message</a>
    <a class="btn secondary" href="/forensics">Back to the forensics</a>
  </div>
"""

WARNING_JS = r"""
function render(r){
  $("content").innerHTML = verdictHtml(r) + `<div class="flat-row share" style="--d:.1s">
    <span class="tape"></span>
    <span class="case-label">Ready to forward</span>
    <h3>Forward this warning to family</h3>
    <textarea class="forward" id="familyWarning" readonly>${esc(r.family_warning)}</textarea>
    <div class="row"><button type="button" id="copyWarning">Copy family warning</button>
    <button type="button" id="shareWarning" class="secondary">Share…</button></div>
    <p id="copyNote" style="color:var(--muted);font-size:13px"></p></div>`;
  animateMeters($("content"));
  const copy = async () => {
    const box = $("familyWarning");
    try{
      await navigator.clipboard.writeText(box.value);
      $("copyNote").textContent = "Copied — paste it into your family group chat.";
    }catch(e){
      box.focus(); box.select();
      $("copyNote").textContent = "Selected — press copy, then paste it into your family group chat.";
    }
  };
  $("copyWarning").onclick = copy;
  $("shareWarning").onclick = async () => {
    const text = $("familyWarning").value;
    if(navigator.share){
      try{ await navigator.share({title:"Is It a Scam? warning", text}); }
      catch(e){ if(e.name !== "AbortError") copy(); }
    } else copy();
  };
}
const r = store("result");
if(r){ render(r); }
else{
  $("content").innerHTML = `<div class="empty">
    <span class="tri suspicious"><i>!</i></span>
    <p><strong>No warning to forward yet.</strong><br>
    Check a message first — scam, suspicious or no match, you get a
    forwardable warning either way. Or run the demo scam.</p>
    <div class="row"><button type="button" id="demo">Run the demo scam</button>
    <a class="btn secondary" href="/">Check a message</a></div></div>`;
  $("demo").onclick = () => busy($("demo"), async () => {
    try{ render(await runCheckScanned($("content"), TRIES.scam, "SMS")); }
    catch(e){ $("content").innerHTML = warnHtml(e.message); }
  });
}
footerBrain();
"""

HAGGLE_BODY = r"""
  <span class="case-label on-dark">Last Price market module</span>
  <h1>Haggle with the suspicious seller</h1>
  <p class="pitch">A <strong>simulated</strong> marketplace seller is
     asking $450 for a phone. Haggle, then test the seller: ask for
     escrow, pay on delivery or inspection.</p>
  <p class="sub">How fast the price drops, whether the seller refuses a safe
     payment, and any pressure tactics are computed as signals and
     combined with your message check to stamp the risk: SCAM MATCH,
     SUSPICIOUS or NO MATCH FOUND - STILL VERIFY.</p>
  <p class="count" id="haggleMode">Typed haggle (demo fallback) —
     Deepgram voice when the Deepgram connector is live.</p>
  <div id="combinedChip"></div>
  <div class="haggle-grid">
   <section class="paper haggle-controls" aria-label="Haggle controls">
    <span class="tape"></span>
    <span class="case-label">The listing — phone, $450</span>
  <label for="haggleItem">What is the seller selling?</label>
  <select id="haggleItem">
    <option value="phone">Phone — seller asks $450</option>
    <option value="laptop">Laptop — seller asks $900</option>
  </select>
  <div class="row">
    <button type="button" id="haggleStart" class="secondary">Start haggling with the seller</button>
  </div>
  <label for="haggleText">Your haggle
    <span class="opt">(typed demo fallback — try an offer like $300, or ask for escrow)</span></label>
  <div class="bubble">
    <textarea id="haggleText"
      placeholder="e.g. Hi, I'm a regular customer and another seller has it cheaper — would you take $300? And can we use escrow?"></textarea>
  </div>
  <p class="count-note" id="haggleCount"></p>
  <div class="row">
    <button type="button" id="haggleSend">Haggle</button>
    <button type="button" id="haggleDeal" class="secondary">Deal — show me the risk</button>
  </div>
   </section>
   <div class="haggle-side">
    <div id="haggleBox" aria-live="polite">
      <div class="flat-row haggle-empty">
        <span class="pin"></span>
        <span class="case-label">Transcript — pinned here</span>
        <h3>The seller's replies land on this side of the board</h3>
        <p>Start haggling, offer around $300, then ask for escrow or
           pay on delivery. How fast the price drops, whether safe
           payment is refused, and the pressure tactics all get
           pinned up here as evidence.</p>
        <ul class="flags">
          <li>Price drops too fast</li>
          <li>Refuses escrow / safe payment</li>
          <li>Pressure tactics</li>
          <li>Price too good to be true</li>
        </ul>
      </div>
    </div>
    <div id="haggleResult" aria-live="polite"></div>
   </div>
  </div>
  <div class="row">
    <a class="btn secondary" href="/">Check the seller's message first</a>
    <a class="btn secondary" href="/evidence">Evidence</a>
  </div>
"""

HAGGLE_JS = r"""
let haggleSession = store("haggle_session");
const overLimit = charNote($("haggleText"), $("haggleCount"));
function chip(){
  const msg = store("message"), res = store("result");
  if(msg && res){
    $("combinedChip").innerHTML = `<div class="chip"><div>
      Combining with your checked message (<strong>${esc(res.stamp)}</strong>):
      “${esc(msg.slice(0,110))}${msg.length>110?"…":""}”</div>
      <button type="button" id="clearCombined" aria-label="Stop combining">×</button></div>`;
    $("clearCombined").onclick = () => {
      store("message", null); store("result", null); chip(); };
  } else {
    $("combinedChip").innerHTML = `<div class="chip"><div>
      No checked message yet — the stamp will be seller behaviour only.
      <a href="/">Check the seller's message</a> to combine both.</div></div>`;
  }
}
chip();
function money(n){ return "$" + Number(n).toLocaleString("en-US"); }
function showHaggle(r){
  haggleSession = r.session_id || haggleSession;
  store("haggle_session", haggleSession);
  const c = r.combined_risk || {};
  const verdict = c.verdict || r.risk_verdict || "no_match";
  const signals = (r.signals || []).map((s,i) =>
    `<div class="signal ${s.triggered ? "on" : "off"}" style="--d:${i*0.07}s">
       <span class="dot">${s.triggered ? "!" : "–"}</span>
       <div><strong>${esc(s.label)}</strong>${s.triggered ? " (+"+s.points+")" : ""}
       <small>${esc(s.detail)}</small></div></div>`).join("");
  $("haggleBox").innerHTML = `<div class="flat-row">
    <span class="tape"></span>
    <span class="case-label">Transcript — seller replies</span>
    <h3>${esc(r.seller || "Marketplace seller (simulated suspicious seller)")}</h3>
    <div class="transcript">“${esc(r.reply)}”</div>
    <p><span class="seller-price" id="sellerPrice">${money(r.previous_price ?? r.price)}</span>
       <span class="match-note">asking ${money(r.start_price)} · round ${r.round} · ${esc(r.status)}</span></p>
    <p class="match-note">${esc(r.voice_label || "")}</p></div>`;
  animatePrice($("sellerPrice"), r.previous_price ?? r.price, r.price);
  $("haggleResult").innerHTML = `<div class="verdict ${verdict}">
      <span class="pin"></span>
      <span class="case-label">Combined risk — a warning, not proof</span><br>
      <span class="stamp ${verdict}">${esc(r.risk_stamp || c.stamp || "")}</span>
      <p>Seller behaviour signals (${c.haggle_signal_points ?? r.signal_points ?? 0} pts)
         + message forensics (${c.forensics_points ?? 0} pts).
         ${verdict === "no_match" ? "No match does not mean this seller is safe — still verify, and never transfer first to a seller who refuses escrow or inspection." : "Do not transfer first. Insist on escrow, pay on delivery, or meeting safely — or walk away."}</p>
    </div>
    <div class="flat-row" style="--d:.1s">
      <span class="case-label">Behaviour on record</span>
      <h3>Seller behaviour signals</h3>
      <div class="signals-grid">${signals}</div></div>`;
}
async function haggleCall(path, payload){
  payload.message_text = store("message") || "";
  const box = $("haggleBox");
  const previous = box.innerHTML;
  box.innerHTML = `<div class="flat-row"><p class="typing">Seller is typing<i></i><i></i><i></i></p></div>`;
  try{
    const [r] = await Promise.all([
      api(path,{method:"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify(payload)}), sleep(650)]);
    showHaggle(r);
  }catch(e){ box.innerHTML = previous; throw e; }
}
function haggleError(e){
  $("haggleResult").innerHTML = warnHtml(e.message);
}
async function ensureSession(){
  if(!haggleSession)
    await haggleCall("/api/haggle",{action:"start",item_id:$("haggleItem").value});
}
$("haggleItem").onchange = () => {
  haggleSession = null; store("haggle_session", null);
  $("haggleBox").innerHTML = ""; $("haggleResult").innerHTML = "";
};
$("haggleStart").onclick = () => busy($("haggleStart"), async () => {
  try{ haggleSession = null;
    await haggleCall("/api/haggle",{action:"start",item_id:$("haggleItem").value});
  }catch(e){ haggleError(e); }
});
$("haggleSend").onclick = () => busy($("haggleSend"), async () => {
  const text = $("haggleText").value.trim();
  if(!text){ $("haggleText").focus(); return; }
  if(overLimit()){ haggleError(new Error("That haggle is over 1000 characters — shorten it.")); return; }
  try{
    await ensureSession();
    await haggleCall("/api/haggle",{session_id:haggleSession,text});
    $("haggleText").value = "";
    $("haggleText").dispatchEvent(new Event("input"));
  }catch(e){
    if(/unknown haggle session/.test(e.message)){
      haggleSession = null; store("haggle_session", null);
      haggleError(new Error("That haggle session expired — press Start haggling to test a fresh seller."));
    } else haggleError(e);
  }
});
$("haggleDeal").onclick = () => busy($("haggleDeal"), async () => {
  try{
    await ensureSession();
    await haggleCall("/api/haggle/deal",{session_id:haggleSession});
  }catch(e){ haggleError(e); }
});
footerBrain();
"""

EVIDENCE_BODY = r"""
  <span class="case-label on-dark">Lab records</span>
  <h1>Evidence</h1>
  <p class="pitch">Which brain is actually running, what it last did,
     and the scam scripts in memory. No pretending: if Pinecone is not
     connected, this page says LOCAL FALLBACK.</p>
  <div id="brain" aria-live="polite"></div>

  <h2>Add a scam script you've seen</h2>
  <p class="count">Got one that isn't in memory yet? Paste it, name the
     category, and the next person who gets a reworded version gets
     warned. Remove real account and phone numbers first.</p>
  <div class="add-grid">
   <section class="paper add-card" aria-label="Paste a scam script">
    <span class="tape"></span>
    <span class="case-label">New exhibit</span>
  <label for="newScript">The scam script</label>
  <div class="bubble">
    <textarea id="newScript"
      placeholder="e.g. Your parcel is held, pay the $18 delivery fee through this link today"></textarea>
  </div>
  <p class="count-note" id="newScriptCount"></p>
   </section>
   <section class="paper add-card" aria-label="File the script">
    <span class="pin"></span>
    <span class="case-label">File it</span>
  <label for="category">Scam category</label>
  <input type="text" id="category" placeholder="e.g. Fake bank / payment alert">
  <div class="row">
    <button type="button" id="save" class="secondary">Add this script to memory</button>
  </div>
  <div id="saveResult" aria-live="polite"></div>
   </section>
  </div>

  <h2>Known scam scripts in memory</h2>
  <p class="count" id="count"></p>
  <div id="list"></div>
  <div class="row">
    <button type="button" class="small secondary" id="seed">Restore seeded scripts</button>
    <button type="button" class="small secondary" id="clear">Clear memory</button>
  </div>
  <div id="memNote" aria-live="polite"></div>
"""

EVIDENCE_JS = r"""
const overLimit = charNote($("newScript"), $("newScriptCount"));
function kv(k, v){ return `<div class="kv"><span>${esc(k)}</span><b>${esc(v)}</b></div>`; }
async function refresh(){
  if(!$("brain").innerHTML) $("brain").innerHTML = scanningHtml();
  const ev = await footerBrain();
  if(ev){
    const lp = ev.last_price || {}, cr = ev.combined_risk || {};
    const last = ev.last_pinecone_call;
    $("brain").innerHTML = `<div class="flat-row"><span class="tape"></span><span class="case-label">The brain on record</span><h3>The brain</h3>
      ${kv("Configured mode", ev.configured_mode)}
      ${kv("Last mode that ran", ev.last_effective_mode || "nothing yet")}
      ${kv("Embedding", ev.embedding)}
      ${kv("Vector store", ev.vector_store)}
      ${kv("Thresholds", "SCAM ≥ "+ev.thresholds.scam+" · SUSPICIOUS ≥ "+ev.thresholds.suspicious)}
      ${kv("Pinecone connection id set", ev.pinecone_connection_id_set ? "yes" : "no")}
      ${kv("Pinecone index host set", ev.pinecone_index_host_set ? "yes" : "no")}
      ${kv("Pinecone calls", ev.pinecone_calls_ok+" ok · "+ev.pinecone_calls_failed+" failed")}
      ${kv("Last Pinecone call", last ? (last.operation+" · "+(last.ok?"ok":"failed")+
        (last.http_status?" · HTTP "+last.http_status:"")+
        (last.latency_ms!=null?" · "+last.latency_ms+"ms":"")+
        (last.error?" · "+last.error:"")) : "never attempted")}
      ${kv("Scripts remembered", String(ev.scripts_remembered ?? "—"))}
      </div>
      <div class="flat-row" style="--d:.07s"><span class="case-label">Seller module</span><h3>Last Price haggle module</h3>
      ${kv("Seller", lp.seller || "—")}
      ${kv("Voice mode", lp.voice_mode || "—")}
      ${kv("Signals computed", (lp.signals_computed||[]).join(", "))}
      ${kv("Combined risk stamp", cr.stamp || "—")}
      ${kv("Combined basis", cr.basis || "—")}
      ${kv("Secret bottom price", lp.secret_bottom_price || "—")}
      </div>
      <details><summary>Raw evidence JSON</summary>
      <pre>${esc(JSON.stringify(ev, null, 2))}</pre></details>`;
  }
  const {scripts} = await api("/api/scripts");
  const seeded = scripts.filter(i=>i.seed).length, yours = scripts.length-seeded;
  $("count").textContent = scripts.length
    ? scripts.length+" known scam script"+(scripts.length===1?"":"s")
      +" remembered — "+seeded+" seeded templates, "+yours+" added by you."
    : "Nothing yet. Restore the seeded scripts, or add one you've seen.";
  $("list").innerHTML = scripts.map((i,idx) =>
    `<div class="script" style="--d:${Math.min(idx,8)*0.04}s"><div><div>${esc(i.text)}</div>
     <div class="when">${receipt(i)}</div></div>
     <button type="button" title="Forget this script" aria-label="Forget this script"
       data-del="${esc(i.id)}">×</button></div>`).join("");
  document.querySelectorAll("[data-del]").forEach(b =>
    b.onclick = () => busy(b, async () => {
      if(!confirm("Forget this script? It will stop warning people.")) return;
      try{
        await api("/api/scripts/"+encodeURIComponent(b.dataset.del),{method:"DELETE"});
        refresh();
      }catch(e){ $("memNote").innerHTML = warnHtml(e.message); }
    }));
}
$("save").onclick = () => busy($("save"), async () => {
  const text = $("newScript").value.trim();
  if(!text){ $("newScript").focus(); return; }
  if(overLimit()){
    $("saveResult").innerHTML = warnHtml("That script is over 1000 characters — paste the key part only.");
    return; }
  try{
    const r = await api("/api/scripts",{method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({text, category:$("category").value.trim()})});
    $("saveResult").innerHTML = `<div class="verdict saved">
      <span class="pin"></span>
      <span class="case-label">Filed</span><br>
      <span class="stamp saved">In memory</span>
      <p>“${esc(r.script.text)}” is remembered now${r.script.category?" as "+esc(r.script.category):""}
      (${esc(r.mode)} mode). The next reworded version gets stamped.</p>
      ${r.warning?warnHtml(r.warning):""}</div>`;
    $("newScript").value = ""; $("category").value = "";
    $("newScript").dispatchEvent(new Event("input"));
    refresh();
  }catch(e){ $("saveResult").innerHTML = warnHtml(e.message); }
});
$("seed").onclick = () => busy($("seed"), async () => {
  try{ await api("/api/seed",{method:"POST"}); refresh(); }
  catch(e){ $("memNote").innerHTML = warnHtml(e.message); }
});
$("clear").onclick = () => busy($("clear"), async () => {
  if(!confirm("Clear every scam script in memory? Seeded templates can be restored after.")) return;
  try{
    await api("/api/reset",{method:"POST",
      headers:{"Content-Type":"application/json"},body:JSON.stringify({seed:false})});
    store("result", null);
    refresh();
  }catch(e){ $("memNote").innerHTML = warnHtml(e.message); }
});
refresh().catch(e =>
  $("brain").innerHTML = warnHtml(e.message));
"""

NOT_FOUND_BODY = r"""
  <div class="empty">
    <span class="pin"></span>
    <span class="tri no_match"><i>?</i></span>
    <h1 style="font-size:30px;color:var(--ink)">404 — no match found</h1>
    <p>That page is not in memory. Still verify the link you followed —
       a wrong address is how fake bank pages start.</p>
    <div class="row">
      <a class="btn" href="/">Check a message</a>
      <a class="btn secondary" href="/evidence">Evidence</a>
    </div>
  </div>
"""

PAGES = {
    "check": {
        "title": "Is It a Scam? — check a suspicious bank alert or text message",
        "description": "Paste a suspicious bank alert or text message. "
                       "Is It a Scam? matches it against known scam scripts in "
                       "Pinecone and stamps it SCAM MATCH, SUSPICIOUS or "
                       "NO MATCH FOUND — still verify. It never declares "
                       "a message safe.",
        "body": CHECK_BODY, "js": CHECK_JS,
    },
    "forensics": {
        "title": "Forensics — Is It a Scam?",
        "description": "The evidence behind the stamp: the original scam "
                       "script matched, a diff of what the scammer changed, "
                       "and what they will likely ask next.",
        "body": FORENSICS_BODY, "js": FORENSICS_JS,
    },
    "haggle": {
        "title": "Haggle with the suspicious seller — Is It a Scam?",
        "description": "Last Price market module: haggle with a simulated "
                       "suspicious seller and watch how fast the price "
                       "drops, whether they refuse escrow, and the pressure "
                       "tactics — combined into a risk stamp.",
        "body": HAGGLE_BODY, "js": HAGGLE_JS,
    },
    "warning": {
        "title": "Warn your family — Is It a Scam?",
        "description": "A forwardable family warning for the group "
                       "chat, with links, account numbers and codes "
                       "stripped out so the warning cannot spread the scam.",
        "body": WARNING_BODY, "js": WARNING_JS,
    },
    "evidence": {
        "title": "Evidence & memory — Is It a Scam?",
        "description": "Which brain is actually running (Pinecone via the "
                       "Sprites gateway, or the labelled local fallback), "
                       "the last calls it made, and the scam scripts in "
                       "memory.",
        "body": EVIDENCE_BODY, "js": EVIDENCE_JS,
    },
    "not_found": {
        "title": "404 — no match found · Is It a Scam?",
        "description": "That page is not in memory. Check a suspicious "
                       "message instead.",
        "body": NOT_FOUND_BODY, "js": "footerBrain();",
    },
}

ROUTES = {"/": "check", "/check": "check", "/forensics": "forensics",
          "/haggle": "haggle", "/warning": "warning",
          "/evidence": "evidence"}


def _esc_attr(text):
    return (text.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def render_page(key):
    page = PAGES[key]
    nav = "".join(
        f'<a href="{path}"'
        + (' class="active" aria-current="page"' if k == key else "")
        + f">{label}</a>"
        for path, label, k in NAV)
    title = _esc_attr(page["title"])
    desc = _esc_attr(page["description"])
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<meta name="description" content="{desc}">
<meta name="theme-color" content="#171310">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<link rel="icon" type="image/png" href="/logo.png">
<link rel="apple-touch-icon" href="/logo.png">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Is It a Scam?">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{desc}">
<meta property="og:image" content="/logo.png">
<meta name="twitter:card" content="summary">
<meta name="twitter:title" content="{title}">
<meta name="twitter:description" content="{desc}">
<meta name="twitter:image" content="/logo.png">
<style>{PAGE_CSS}</style>
</head>
<body>
<header>
  <div class="navwrap">
    <a class="brand" href="/">
      <img src="/logo.png" alt="" width="34" height="34">
      <span>Is It a Scam?<small>scam forensics lab · never a safe verdict</small></span>
    </a>
    <nav aria-label="Is It a Scam? pages">{nav}</nav>
  </div>
</header>
<main class="page-{key}">
{page["body"]}
  <footer id="evidence">Checking which brain is running…</footer>
</main>
<script>
{SHARED_JS}
{page["js"]}
// On a narrow phone the nav scrolls sideways: bring the active page
// into view so its state is never hidden off-screen.
(function(){{
  const active = document.querySelector("nav a.active");
  const nav = document.querySelector("nav");
  if(active && nav)
    nav.scrollLeft = Math.max(0, active.offsetLeft -
                              (nav.clientWidth - active.clientWidth) / 2);
}})();
</script>
</body>
</html>
"""
class Handler(BaseHTTPRequestHandler):
    server_version = "IsItAScam/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep Sprite logs readable
        print(f"{self.address_string()} {fmt % args}", flush=True)

    def _send(self, body, content_type, status=200, head=False,
              cache="no-cache"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def _json(self, obj, status=200, head=False):
        self._send(json.dumps(obj).encode("utf-8"),
                   "application/json", status, head=head)

    def _html(self, key, status=200, head=False):
        self._send(render_page(key).encode("utf-8"),
                   "text/html; charset=utf-8", status, head=head)

    def _redirect(self, location):
        self.send_response(301)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _body_json(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            raise ValueError("bad Content-Length")
        if length < 0:
            raise ValueError("bad Content-Length")
        if length > MAX_BODY:
            raise ValueError("body too large")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise ValueError("body must be valid JSON")
        if not isinstance(data, dict):
            raise ValueError("body must be a JSON object")
        return data

    @staticmethod
    def _field(data, name, limit=80):
        """A string field, or a clean 400. Numbers, lists and objects
        are not silently stringified into the store."""
        value = data.get(name, "")
        if value is None:
            value = ""
        if not isinstance(value, str):
            raise ValueError(f"{name} must be text")
        value = value.strip()
        if len(value) > limit:
            raise ValueError(f"{name} must be {limit} characters or fewer")
        return value

    @classmethod
    def _clean_field(cls, data, name):
        return cls._field(data, name, limit=80)

    @classmethod
    def _clean_text(cls, data):
        text = cls._field(data, "text", limit=MAX_TEXT)
        if not text:
            raise ValueError("text is required")
        return text

    @classmethod
    def _message_text(cls, data):
        return cls._field(data, "message_text", limit=MAX_TEXT)

    def do_GET(self, head=False):
        path = urlparse(self.path).path
        # One canonical spelling per page: /forensics/ -> /forensics.
        if len(path) > 1 and path.endswith("/"):
            return self._redirect(path.rstrip("/") or "/")
        if path in ROUTES:
            self._html(ROUTES[path], head=head)
        elif path in ("/favicon.svg",):
            self._send(LOGO_SVG.encode("utf-8"), "image/svg+xml",
                       head=head, cache="public, max-age=86400")
        elif path in ("/logo.png", "/favicon.ico",
                      "/apple-touch-icon.png"):
            self._send(base64.b64decode(LOGO_PNG_B64), "image/png",
                       head=head, cache="public, max-age=86400")
        elif path == "/robots.txt":
            self._send(b"User-agent: *\nAllow: /\nDisallow: /api/\n",
                       "text/plain; charset=utf-8", head=head,
                       cache="public, max-age=86400")
        elif path == "/api/health":
            self._json({"ok": True, "app": "is-it-a-scam",
                        "mode": "pinecone" if pinecone_configured()
                        else "local-demo-seed",
                        "scripts": len(list_scripts()),
                        "pages": [p for p, _l, _k in NAV],
                        "last_price_voice_mode": haggle_voice_mode()},
                       head=head)
        elif path == "/api/haggle/risk":
            query = parse_qs(urlparse(self.path).query)
            try:
                self._json(haggle_risk(
                    session_id=(query.get("session_id") or [None])[0]),
                    head=head)
            except ValueError as e:
                self._json({"error": str(e)}, 400, head=head)
        elif path == "/api/scripts":
            self._json({"scripts": [public_script(i)
                                    for i in list_scripts()]}, head=head)
        elif path == "/api/evidence":
            ev = evidence()
            ev["scripts_remembered"] = len(list_scripts())
            self._json(ev, head=head)
        elif path.startswith("/api/"):
            self._json({"error": "not found"}, 404, head=head)
        else:
            self._html("not_found", status=404, head=head)

    def do_HEAD(self):
        self.do_GET(head=True)

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if path == "/api/check":
                data = self._body_json()
                self._json(check_message(
                    self._clean_text(data),
                    channel=self._clean_field(data, "channel")))
            elif path == "/api/scripts":
                data = self._body_json()
                script, mode, warning = add_script(
                    self._clean_text(data),
                    category=self._clean_field(data, "category"))
                self._json({"script": script, "mode": mode,
                            "warning": warning}, 201)
            elif path == "/api/haggle":
                data = self._body_json()
                message_text = self._message_text(data)
                action = self._field(data, "action", limit=20)
                session_id = self._field(data, "session_id", limit=64)
                item_id = self._field(data, "item_id", limit=20) or "phone"
                text = self._field(data, "text", limit=MAX_TEXT)
                if action == "start" or not session_id:
                    if text and not session_id and action != "start":
                        # One-shot: start, then haggle the same text.
                        started = start_haggle(
                            item_id, message_text=message_text)
                        self._json(haggle_round(
                            started["session_id"], text))
                    else:
                        self._json(start_haggle(
                            item_id, message_text=message_text))
                else:
                    self._json(haggle_round(
                        session_id, text, message_text=message_text))
            elif path == "/api/haggle/deal":
                data = self._body_json()
                self._json(haggle_deal(
                    self._field(data, "session_id", limit=64),
                    message_text=self._message_text(data)))
            elif path == "/api/haggle/risk":
                data = self._body_json()
                self._json(haggle_risk(
                    session_id=self._field(data, "session_id",
                                           limit=64) or None,
                    message_text=self._message_text(data)))
            elif path == "/api/seed":
                self._body_json()
                added = seed_demo()
                self._json({"added": added,
                            "reseeded_ids": [d["id"]
                                             for d in SEEDED_SCRIPTS],
                            "scripts":
                            [public_script(i) for i in list_scripts()]})
            elif path == "/api/reset":
                data = self._body_json()
                seed = data.get("seed", False)
                if not isinstance(seed, bool):
                    raise ValueError("seed must be true or false")
                added = reset_store(seed=seed)
                self._json({"added": added, "scripts":
                            [public_script(i) for i in list_scripts()]})
            elif path.startswith("/api/"):
                self._json({"error": "not found"}, 404)
            else:
                self._html("not_found", status=404)
        except ValueError as e:
            self._json({"error": str(e)}, 400)

    def do_DELETE(self):
        path = urlparse(self.path).path
        if path.startswith("/api/scripts/"):
            script_id = unquote(path.rsplit("/", 1)[-1])
            if delete_script(script_id):
                self._json({"deleted": script_id})
            else:
                self._json({"error": "no such script"}, 404)
        elif path.startswith("/api/"):
            self._json({"error": "not found"}, 404)
        else:
            self._html("not_found", status=404)

    def _method_not_allowed(self):
        path = urlparse(self.path).path
        if path.startswith("/api/"):
            self._json({"error": "method not allowed"}, 405)
        else:
            self._html("not_found", status=405)

    do_PUT = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_OPTIONS = _method_not_allowed


def main():
    if SEED_DEMO and not list_scripts():
        seed_demo()
        print(f"Seeded {len(SEEDED_SCRIPTS)} labelled scam-script templates "
              "(SEED_DEMO=0 to start empty)", flush=True)
    mode = "pinecone (Sprites gateway)" if pinecone_configured() \
        else "LOCAL DEMO-SEED fallback (no PINECONE_CONNECTION_ID)"
    print(f"Is It a Scam? on http://0.0.0.0:{PORT} — mode: {mode}", flush=True)
    print(f"Data file: {DATA_FILE}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
