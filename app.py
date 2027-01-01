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
    (("utility shutoff", "disconnect"),
     "They will likely keep you on the phone and demand payment by "
     "Zelle, wire or gift card, because those cannot be reversed. A "
     "real utility does not cut you off in under an hour or refuse "
     "its normal payment channels — hang up and call the number on "
     "your bill yourself."),
    (("toll",),
     "They will likely ask for your card details on a lookalike site, "
     "then small test charges follow. A toll agency does not collect "
     "by a texted link with a same-day suspension threat — check "
     "through the agency site you type yourself."),
    (("scholarship", "advance fee", "prize fee"),
     "They will likely invent another release or documentation fee "
     "next, and no money will arrive. A real scholarship, grant or "
     "prize does not charge you a fee, by e-transfer to a person, "
     "before paying out."),
    (("supplier bank", "bank-detail change", "invoice fraud"),
     "They will likely press you to pay before anyone checks, then "
     "the real supplier will ask why their invoice is unpaid. Call "
     "the supplier on a number you already had — never one in the "
     "message — and confirm any bank change out loud before paying."),
    (("grandparent", "bail"),
     "They will likely put a fake lawyer or officer on to keep the "
     "pressure on and beg you not to tell family. Hang up and call "
     "your grandchild, or their parents, on the number you already "
     "have before sending anything."),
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
        ("Says they never ask for gift-card or personal-account payment",
         r"never ask(s|ed)? for payment by (gift card|e-transfer|"
         r"wire|zelle|venmo|cash ?app)"),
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
    never_ask = any("PIN" in r for r in reassured)
    flags = []

    def add(fid, label, category, points=2):
        flags.append({"id": fid, "label": label,
                      "category": category, "points": points})

    def has(pat):
        return bool(re.search(pat, t))

    if has(r"(power|electric|electricity|water|gas|utility).{0,60}"
           r"(cut off|disconnect|shut ?off|shutoff|turn(ed)? off)") and \
       has(r"(pay|zelle|wire|gift card|right now|minutes|today)"):
        add("utility_shutoff",
            "Power or water cut off within the hour unless you pay "
            "right now, by Zelle, wire or gift card",
            "Utility shutoff scam")
    if has(r"(grandma|grandpa|grandmother|grandfather|nana)") and \
       has(r"(bail|jail|police|lawyer|car crash|accident)") and \
       has(r"(wire|send|money|[$\u00a3\u20ac]\s?\d)"):
        add("grandparent_bail",
            "Grandchild in trouble, bail money wired today, "
            "keep it secret from family",
            "Grandparent bail scam")
    if has(r"\b(toll|txtag|e-zpass|ezpass|sunpass)\b") and \
       has(r"(unpaid|balance|pay|fee)") and \
       has(r"(link|\.top|\.xyz|card details|suspension|late fee|"
           r"within \d+ hours)"):
        add("toll_fee",
            "Unpaid toll collected through a texted link, with a "
            "late-fee or suspension threat", "Fake toll fee")
    if not no_fee and \
       has(r"(scholarship|grant|award|prize|lottery|inheritance)") and \
       has(r"(pay|fee|e-transfer|wire)") and \
       has(r"(release|claim|disbursement|processing|activate|"
           r"before|today)"):
        add("advance_fee",
            "Scholarship, grant or prize held until you pay a "
            "release or disbursement fee", "Scholarship advance fee scam")
    if has(r"(changed banks|new account|update (our|your|the) "
           r"(bank|payment) details|bank details have changed)") and \
       has(r"(pay|invoice|transfer)") and \
       has(r"(dont call|do not call|overdue|today|new account|"
           r"keep it between us)"):
        add("supplier_bank_change",
            "Supplier suddenly changed banks — pay the invoice to "
            "a new account, do not call to check",
            "Supplier bank-detail change scam")
    if has(r"(refund|return|send back|reverse).{0,40}"
           r"(excess|extra|too much|mistake|overpaid)") or \
       has(r"(sent|paid).{0,30}(too much|by mistake).{0,80}"
           r"(refund|return|send)") or \
       has(r"(overpaid|overpay).{0,90}"
           r"(wire|send|refund|return)") or \
       has(r"(wire|send).{0,40}(difference|extra).{0,20}back"):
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
    if has(r"(transfer|pay|cash ?app|venmo|zelle|wire|send)"
           r".{0,50}(first|full amount|in full)") and \
       has(r"(cant meet|cannot meet|interstate|abroad|post it|"
           r"ship|mail it|wont meet|out of town|overseas|"
           r"cant see|cannot see)"):
        add("transfer_first",
            "Transfer the full amount first — no meeting, "
            "item will be posted", "Marketplace seller scam")
    if (has(r"deposit") and
        has(r"(no viewing|no viewings|abroad|mail you the keys|"
            r"keys by post|wire transfer)")) or \
       (has(r"(room|flat|apartment|house|rent)") and
        has(r"(cant see|cannot see|no viewing|overseas|abroad)") and
        has(r"(wire|send|deposit|first and last|keys)")) or \
       has(r"(courier|mail|post).{0,20}(the )?keys"):
        add("rental_deposit",
            "Deposit demanded before any viewing, keys by post",
            "Rental deposit scam")
    if not never_ask and \
       not has(r"never ask.{0,40}gift card") and \
       has(r"gift card") and has(r"(pay|send|asking|buy|code)"):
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
           r"slots (close|available)|within \d+ (hours|minutes)|"
           r"in the next \d+ (hrs|hours)|right away|dont wait|"
           r"urgent|immediately|\btoday\b|lock it in|about to buy|"
           r"someone else is (keen|interested|ready)|"
           r"another (student|person) is ready)"):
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
                 "viewing, gift-card codes, utility shutoff, grandparent "
                 "bail, toll link, scholarship advance fee, supplier "
                 "bank-detail change, overpaid cheque), then it shows the "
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
# Design: copied from the Pinterest corkboard refs — full-bleed cork
# texture in a wood frame, map centre, pinned paper sheets and
# newspaper clippings joined by red string, yellow sticky notes for
# the next ask and the warning, marker highlights, rubber-stamp
# verdicts, Special Elite / Newsreader / Archivo / Caveat. The home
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
LOGO_PNG_B64 = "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"

# Self-hosted latin woff2 (Archivo, Caveat, Newsreader, Special
# Elite; SIL OFL) so the board type never falls back to a serif.
FONT_B64 = {
    "/fonts/archivo.woff2": (
        "d09GMgABAAAAAIhwABQAAAABXiAAAIf8AAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGoNYG+d0HIsG"
        "P0hWQVKFEgZgP1NUQVSBTicuAIUuL34RCAqB0UCBoT4LhF4AMIK8OgE2AiQDiTgEIAWKPAeMfQwH"
        "W11CUcJUGdDdqDerVGeImx85G9G6bQQU2srxJDMratZolYXo/09JOmRscB3w8WdpBXoEnYhkOgxG"
        "cU5J3Su3lNtsVFV1d+oVILk6vQkOJ4cvuu8VA7N3SleaXsvZdKYhiI827g4tX4WkvQ1Br1XIoZX1"
        "yHzP+z5AZ/lhcrzpb/5R9snwIsJ7jWrktkJ4pEfz4DLfA0ruIrBxGSNZddYL/1Fd/Z8bkVXVyIHU"
        "Mw8fBFcUVkQOz8+t9/8qGDDWzYAFCxhsY2MDBgxaIke0IiIgKmGdFegpRuVhxRl9Z+SdcZ7nnRfG"
        "nZ4ypNP3T2RQ7ODjAqcpIU1/6jTIzudlLQIE0LFj0RHz/Pdj/1v73K9ApZlO11Dck2t+UslkhlIo"
        "kU7zSih6/ke36o8h6zqmEBIYxOIQhWAeQsCT2UxY86K66t5V1VXNdVftu9ZleJ2+PTtAHzi/BDz1"
        "pqHLRq5K291cAL7kYxI7BpRZFsITsCUDQYnnNZ0N9E+WVYgHOrMM6cz/ZmWWLcmyiEdIZpk2BJ/w"
        "GOrj9XcOivKK8oqKCJPHIVj2T/1Zvar6YKAfY+j0SsfLnqqSDOxOK0L3AF4Y/1dT/6u6VdwoakkG"
        "DOOn5A8grGaxmbN3Sxpaz2aP9IDjhxh0YkhkmSQ1V/38uTaU8YgGWhx1STcef77Ix9fFFTU4rra6"
        "1YPwYIXre+kV+5GwUS5PhoRyLCHO1sTf/ZeAODUTtBcMStD7V7Y9cC+Q1f8A/Y1H5nRCy9ZOl4iH"
        "VHhm9O3fBAUGByzU9f6uIbBj5QNCidQBCe6sF0CWW7k9oABz9bEKBMD/mZq280GFvZPDKg8cB4p/"
        "HZdyapXy6+1etSt7uATExYKkFss7eQkqLHDhLXlpCJLPQ/Ckd1BMcYC781tQaUEl6BxCakOOpZs+"
        "5aK0Sle9K5el69Lw/980pfvmJkc76UopFQaQUiGM9X0sa7+UcelKaw3gABgYgBqAzt+bWpb+Bwx3"
        "mmuxHvKcGqEWlPxIVUq5HJKyJjLOdb/XPb8NmrDUkuAYErOjBTEjLUDKYDgaFRrdaABkk+O4nlpv"
        "KeOxnitLeRdZk5kz1qVXCuI1PlIpuwsihRdebCPjwuTC8JLgPM9rp+g9weF3vEyWFKiCwwPAjnRQ"
        "InN/CQVxBquyhYK1YX2fUnay14CPMAQRkUYaaULjikiQIbv3v4Zvac40hvKWHFoHoT3+fO1EN8g2"
        "xYNRPMpAVsCQDVcsCDnGWv+OV+teteehHTAiESkaIaK5vv4fjUAQwmkran5nMFggkkCkmAii1yQw"
        "z9LqEC/eepDQEAWEmBKBkEbhQEDAAHoBIjCw0FAQAAQjHghIFAa0NfB/qbQqgEZLAAyAlG4uuaK7"
        "yrkuui2+47grvMe+L7tffL/c+un5+9v3b7z/1IPbH9zz6PZHzz6+7fEr4spGtHnTxi0bt27ctXHf"
        "09ue3vn0nmcnnt327M5n92zet/nE1tLWA1uPbt+yfc/20zu37tz7/N5hnAMrHW4OzwzvHj67+8Tu"
        "M6ObR8+MXnE7e3fvPbU///yU52e/SA7Sg1NfnvHyglf7X137y4k3028ZA9Nkmk6704V3Rxx30+NP"
        "Lj09/fTSM1AkxaHz8y6OvLjmf2ADG9r9+9MPLiIu4cSnl+p3UV+sHCTTpEgQirF6o9v0+aXmleaN"
        "1kzblbc6V9Enm8PNg3SaFinCa91EV7sNfIE4mIpISIn04zPTPYC6wOoKVAGvqSGnHt89XQDhxdlA"
        "p3/w+JUzN85segRMCIADBA195kLGpa7RqlfUD4CAH+MEACzNDghABQU/ePkVxQKQd9/GNoAMEgDp"
        "jwMQMIjddrAMEH3RBMB52gACKoBlkIMe9w0I9QwNaSZ40FBAdbVrvcM+GmgQoQaA373xs7uuOuOI"
        "XTYYNN80HZoFFEhmpYIgfYyMO8ADKB8NcL4d3nBNiIq1N443K1txZp2uugREflRvWLHswKht37zB"
        "8SG+RW6rHDu4QI0XCxnW2FVwDKMoHqhNH5FW1+Nlis6voXkuAv6hsngzf2cMtSdeqFXMc9S5eBXZ"
        "WbTdfvbloz7ezz9s2BY/5PkaP+Y/+zUUawxoBeJzT4z3wc1wMZzcc/AGe8KWsGTPbEA/qc9X/wd+"
        "ha/grcN8qqO6KkAARUAwDdbDgUCCILY998M53QACVJ/rvRyS2BwWKLoqe4ArtyHSt2agMrPSl0Hd"
        "VqjtKQnBC+ZaCjwDj8V9xf2Be8z6t3FncEdSW3BLcXNhSk+337gRV4HLxDlxOpwIF4KDsf8Cf/Q8"
        "R3O3sWew+7BbsKuwc7E92HZsNTYX6yMVi9VgRcDoIQNiyfNdfzP8euPvz7uTNzz4zLuf3licHB3O"
        "A3h3HU30OqNvz7qSNjTQTMzdWXWrJFu8Y1qVpKKHtqSe9zW1Hjm6tXCLS7W8ufbYbt+S4tJD4p5Q"
        "PXnbsQDywx0rb3crQmvPeabxKgaYSR+tDKmQJqENPViIPX1AQppLbXv3D577z1m73/QLy8M75Jt8"
        "iU/zDm/2Ek9zl1s9Ej0yNKY5Ef7fcntol23IttkaYEn7aTbBmi1gBcRvldiXWU1lLMObCQChIODP"
        "tA4ihVb4RLikN6J4TyF+eFiIB+Xb86GoqBW26GM6G0LBW34O3vqkhfqAkQG+fKw4wJcZxkjMZ1jr"
        "3M2jULQKRXJmOaDdG0ApcjQSdiKnCYEuP6hsHDjGKRK8cP0ywYkWRLtJYkPSmLf8nETrAerczcgQ"
        "GftqkiMFgnEey2PpKhbiDJbQPjwpKLMODg1aGDCTTEwH+nxuqC0gJiVjRqYCWIMKvwBtKiWP0iMK"
        "jxSN6WG17UG3cyTK+qE2lHlBHYuvhEo2I9lpRimv0SQKom6jTHuN7zU6Egq6TGizd/B2qx3Z5WLV"
        "pBjknGE7NBPq5vFNoCtgQg0Gg8FgULYEH8iTvkhrhwwwViiSNmBHxcsXNXAnWcrcW5oZ80+gk6hR"
        "M1EmojSIYn6O8FMKtvlSaBvCM2EpPZHCOCAHdpwZRZ6ZMasWRTqfSXY4H3MvmVPBtseM0BRh/g+u"
        "FRDSW0MYUE1+DtVygJfMyEJwnD6bhDN+r26ZzN/zi4vZRfKTzWLTLsqqrNNIUlaZWmWMqCkYUh4H"
        "eWokKz0xPFGmiJ8QJDOSR+u9CPO2Vm9bJlpgQEpWz6hQH8Mn2rJoj7Z6SnzyZ9JHmk4wIdWk6adG"
        "q5iYpjIzVVNoTSMsI9SIN0snXZkhb74VmGeQuZ5VZi/PxFlxhRIjW2ttCaYaSjDJREX/k6aq+cyM"
        "JB9sSaSFZp1jjG+QYsYS2kZVsmSG6Mis6cYxk1SdQ7U6SMykgTeqE2nl10iO4lAjW+Z7/ShgMJSo"
        "48gGsXCWRzmBQLRPjHwvP4xG0e7TnJyygzPaCXp6BbJGNn/yCozs8aLAyJ44lKinky1bfXyT6nmp"
        "Vy0ladwIycbR6N1ExVGeyhHKo0nIyN5B86dpIYH2rPRMauEbXbhsNhRFnBHM6J0inJsZ9DGzz60X"
        "LbF2UMqRkVWGyqgBhbUG6lkU4ElPoUzwiU+eN3uEAXqNa9Vdi6qm7qaydejRqt2nqtdoHrO6TVfr"
        "bJ2oA7Vjb8NnFJMhcu1HET7GV4Achl1/gHDNzPYYltBtgnzA6AwxDGrfgSO07kC1FkJKsfVwPvK0"
        "IquN1M63F6QGAs5GFRDrDigZDrNkxcxyqQ5MFyujFJVdBggiNKn8LNJE0Qj2yw4LPLg7wAP3rgxc"
        "wMAW7iBQU3GhdHQA2KXq51LQbzs/+Nvpzpn26PjTZDjG6XLuuftF31uwH9JGiksyuQ5s0iZ9Ex2J"
        "xkMqp5SO9N4EK7p2pA7e93ZYA3Jdljkf8VphDcSex+3lXZYy1la41Id9e07nbWufYIqH1S19IN1G"
        "e/XHrUy81bjv6pZ5mbTQP9ZkurY17J4Eljlap3t41DJT77teF1nvuuzWc5Zb3TbYrGnjAEdqZn9E"
        "7+jBkOJmdmd1rqXWKNE3KclVZ0aZoklmNqhjJEZzQSJHXw9bto06j9U404pbLoHbyxz9+edXeuOw"
        "5pdYi21D5ya7i2cihkr9I34r9zjuFigt6bzlXjRxOoedPYe4eD4oLTopG7jG/33TdwPBtDF2/+nb"
        "P3P9WXIaeSZyHZ3Xq6YbNqfG84Oq4X47JJfMlDiarIZiNuNjr2EOHPI420jJeCyX10/Jy402xmmu"
        "bPgtY+ehmGtDxq05vQbmBAtE3sJ2xrkGpbwTQde8vrW8CtCsx47gPIkhAsFncrsaI437rIFpolp7"
        "lNFt9GXZ/q2k1RQ+Xr69G9yqb7jES7K7BJ1bSlvyWmDopF1sY54lbdiTnO3jsnvkkkaC7/dJy37o"
        "/X0eDsu74VL+2FFPhDWdzebVcHhNyvrPwN1Ww73SzYwVzX8ID4dBwhGTnh/De7HJ9ZLyhJp3KRu4"
        "PYs3VdL9O7aNAXc4pl8Z/UHPg3ZzMfTPrS1oO8Ojbo7btUxNtvB8im2TMxXU2jjG6ZbDWeUS8Zxj"
        "Py5rRzMzK1FoP3In0kffwvFrVno9McHb2WUjy/X57+qLq365H4D9cPWfxGUfmc7PxattfU5Ge+mr"
        "5yVf5rGQbjl0TcavSqvv+Pw1Lirp/lUbnmvmuzN5vNfjW3nuoRSVxhhvIU65RDuU4XodcSayl29/"
        "fVl9/IBo5S71+x0ql2TgvEbXn5E3z8cYlu0j+WqXz9k8T7H8WpTCymcKh9SypXHj30rilsIJp51F"
        "lxwUXY0QEGHdh9e/RazobN0UyS1RlGR+ekWarMrVi9GoiVuL/vQYYxyviXqkm2quDMedUOiK64rd"
        "dEu5e+6p9MAjARDVMwBi/OfXSKKBbgaYwyIWMI+5zKBdKS1kvttBpBYvg5LXRYiSlomxPg1Mpku1"
        "ywA3MEVxmaj3XpBDB8nUqA5wNuwgcCAhQAQmrAPDSSYRJRgNGC0iERNFJAM0RtFImJRyZhYErBVa"
        "j4aJax5Usz2xeKSD8COTIVjmN5YixbCUKIOhXK2gDQz1sDSAaIShSRDNha3lFGKkNgjGaIdjLBQ6"
        "UqlTFxzjkqrbBAgmThA9JiEz2RRhpgrNNCLfkJlOagaembhmkZiNbg6OuZPQAQcxHHIY2xEVo4Wa"
        "5STCXC56OzWeuxQfLXAffA9S4KFHxN4vDMO33qcRBBYYHJDgi1WPE0sQoZBQwRaGABcdD4Uykaio"
        "hQk35/fBdSLkQARKcOeCcFdoC0Sy5CoFUM7oITGrmvW8Vu2ZOvX1INTJlXBqDUBL1XZBq5/wuv+4"
        "B0NxFMjhw0OGdA7X9HWOpo7p0UaCD9QsDvBrLoDBhXdvew7CkTA79GzpCPXBX6nWpjmB3P8vGvGv"
        "3+6J9sHesHXaIzKYDULww+8Dv/50ESzUcWMqtxFMGv7Jr0ijFj2mnpn9MaedcdsP7nicUKg8DXTx"
        "PkgimRR8pJJGOuVUUEmAKqqpoZYGmpj4JMTsGYCek4866mmgkSaaaaGVdjropItueuijnwEGGaLm"
        "02DW3gv31d2FZUQIzFd4dQyUBnkDBgiQoECDAQtuX09ndy1ekkgmBR+ppJH+aEYDL5Wcrr4V2Nq3"
        "SXoFqCRAFdXUUOt1WezmjT577DuuGzw1sXl/ho9Uj7aq5KJzf+dAX612DnKkh1ehW0UGECBBgQYD"
        "FlyHY/V1qHJuBieQkVNQUrmoyZK7JTH4bLH+ElrBWZf1IngEbQwzwihjjDPBJFPMdOasW5cxEo0Z"
        "i9sorJ2P6Zu3g066vCfpvaCPfia1MBcuwvwF3JRC4a17cAEKrOeecH7n0P5JsTbjaPDoc3gELj4s"
        "3XcW6ovaGQCB092437jdI8z363XMAeO+FYfXmV0Bj1EQbWYNiGIFNW465+hsZqbTp0lfecV/8x8a"
        "hTv/CPj6F8hALCxUkFTWZpFBAt/8qJWmDqrcHsw/ue2jIvIpW/YzMsmWIQRFvhv8nbRqOMw8CpEZ"
        "IrRtHDi0ypoFe9YnO15QLgjE74iMqub3clz58fmV8KtDc1f9thtyuWUKqyBwpEh8V/vOikJuuJjp"
        "nF8pUrl/pFbY8c/wECHEjwRzJOiDUctLQOXtDBJwPxR4nLTddrMTGHjM+k6zOYO591pVDaY8qRuo"
        "0POkRZtC10IbzS/UPpvPLKh4kV6GolePLQNy3/juV8jDLHSokMCAAwtetEedICiCQ8gtDbgVomEM"
        "l72pA/OtbE76oA0NaYUqlK1EaSUQ0Qc54wDrrzCXjw7Er8G1Cf/a3WqYZ17obUCbEb2//yhkeBhC"
        "EJkEplg/mCw9YPz6IOr+Yr1oyQIBcfbjQ6yDD4bQ6QMwx59nKRCHOAOt+pAMHsQdQkwtxWjJCSyz"
        "jlLAaQrxN++43g5Q/Z5ixttYm9M4FVkIQXhgnOytcg4sgQ5CNBjQ8gbkkRDHwdCIwJPvOwLirsWg"
        "AwOqWv9iEkFgMzFqIBCIVSQ0qVE49xixuo03AQRqbjA65lOL5AAKSPIoMrZuLiSxdBjCAkgJkhIO"
        "9xwZrDhBXCwfyRUbWDwKkOaTAbcjGcLsiIewfsLpoSEixBRf4qAYhKx89CyxxRFXPPElkFAiiSWR"
        "VDLJpZBSKr0KYV7y0uV1YQCNYKh3gAwAyKKK6KHz6NfT1oUULDqQ1GqFw0BiSlW6vuy1qLIVyumD"
        "QT0gK7CpAirgh/1EI1Twqx9olEmF3IJ+2xXC1jYkqrsf+PFm8K88GrFHNjUs8q/Q+RGm6C4f/5zQ"
        "QkN4iAARIfKNeswoSB4UrXjR89xcZtE2c9xNlvjq6qqrA9etKK803azgG+KsysqaRVrSE2saq8z1"
        "5yELSQsPL8vLq7EvN1kgZDKFkOX6fHwE77bYbDpvZkQEY9FoIU1IDU6dHhkUTaOIhHj4vWFM6e+f"
        "PDkmLgekZGkys6TZOZ6lAwlC4Yy3W6FAo3t0OhyukFA4IiNDj8nNRSIRiEIFVKjeRiiUVpufPwnb"
        "0BC78kqSXMGlbm+TE7Eow+pPonaq2GOz9RUmhxYXywvxSkhqdZjD6JfYcwpSKslWYxGLmxSs4nWg"
        "WABDZj8FAHI9GfgM/v8XELcdVidPYgp53TTGnsmiXsTG3sWq3seRPsT0fkBf/8a8/sIMGHqMvDHw"
        "/55P2WxpYNl0TbHh7Jg5UZXRri37Lqu/uF84oB6KHvrRw7HDPzakauIx7THnscxjLceTT3afcp/q"
        "OKM66zzrPqc8l3Au80Lm9ykXMy+2X6FfKbzScJVxVXg1/3rU9fwbBTeqbjJuZt3K/iHzR+Ud1WPR"
        "45YnCTAbnyfVSPUy7QXiRe8LyUvcL3N+aYEhrxiv4l/5YZ4u+DXfqDcLLOrvha432P+niPo/EHhJ"
        "bK7quq4bZvX/Rrtk17CPACBKamGW5/lBXlhLVRVdNNXp6vQNRMoilCbqG5qN+1zzfzzmV4HffDCK"
        "5YMC2EM2HcDpe5g+RudTiVOPBnYSdgWlryTWOiVzcALp/7S0ZyIAYXUtHQTQeQCwengHgEEIICCw"
        "IAC0IgCYAR+0vT1cgAA46P7QXgBAfwkhjrPfZAZMN0GrCrmSxdGRoUEAA4s9jQC0ooKY5O9eRgh2"
        "L8FDuxdw/o459A68BRYKmltK2z1AmhUOLmBnA4E9ACY63nWchh/Q5U/F799f+tYp9Q1xyS8z/2wB"
        "ANoukV7XtsIL2iotRUfHwrTviLSlX5nLskMBQyKCxQTDuEFRyrIhO2f37aFDCCQChxAP4gStApaA"
        "JxAJZAK9wCpwCbYZIuE8YwEMEYV9HV4koA6BSFarOOZnLgQIR2AXtggYAs690wksq98C2GhaCuBJ"
        "fKv/H3Oyi361fv2CAfjvF9/jrwDgs/efLfzsGv/VZ8289ckj7g2uir3HdhLPgAAsDbC55wDoStwq"
        "XaglHpzvEP/69InvPHTKCx988sh5F5z02kFXHHDaIYf96Q9vHfUfCDwESARBFYaGjoOLh09AREUj"
        "nFaESEbRTMysLjnjsnduJIQ4iTySpPDLkClLgSLFSpQqV6dBoyYtRhqj3Vgdxvk+CHDR354Y8swv"
        "nnsVJPg/M3wx2V3/uOpr9guAn+yyO6G899nxMNhpinv22Wu/Y9DAIMGCAgMOIqEogoVgY2BiISMk"
        "IyahIPWGnEEUHT0LtWZO8excHBK4eaXzSZVmhBy58iQrU6VCpRoBv6vWZpRWo3Wq10WpNkSIDKGh"
        "IPCjO2667Qe3QAAawUBQ4cB3J7Y89hD2Gr1LGwCxW1MVQgDAc4EIIZs1E6iDUNhZyC0Z/JpugDAM"
        "Eq0bhQXAHmrdJBwAPri0WXibUMu7VBq+othaswXbPMzaAEPvNq09/bYDdo6BeDORK8AHhYD3ZTCQ"
        "4aFl5fl+hGKdZJAnx6xlcSVYGQECqMR4hotbCM7uUcRK/Jy37ApQ9WL8RsLkhF0xgCt442S+o+Wu"
        "vPR5UDn2sVD6m8gsvpXKBMjRbiXZ33xQ/CuLOVrEOCWVEmsYJwErppoahlsnsr0dC4OJKyo1hQoo"
        "yclvAYGB4k6Lw5zDh06lxFh0YgzFsTIkqaQfct4Xdx11KQY0a/uxiZAcHRX10rV1kquckgCLqabi"
        "eDcZ2r298PD9Zk3WhFT2OOAtcV+lZWUCtC+Cu+J8ebkJNN6wBhqUDEVx1MjQjm3+oLqfPHKmzBnI"
        "5Ie2vk7rgJyc0En9gdNT4NocmP08uXWNnT6sHux4varalrPF7awd3OetseYmtuUg1cXAgcEy7t/N"
        "CcpdPU84mLFqrXE/OuJldKf7VsXZYW/X8fO4vQ9NiEZlqVgtynV4RQORf3tp/vrddipyW3J2JWOg"
        "ugYJMY2gCCCzXlZtxolCrrC1ulf9Cf2zoAS3nxnKamdnp/rDcoGFmC+20A62Q9hsNOl5FkqmWs62"
        "/IQu+VXIxznFaONeXKdmOoK36UA17uHHm1pagmDsBxBXpvLU2aEH3rD6XPJfIDyvanMcNFDUPOhj"
        "5FdhGdd5MTdQ2QheBcWipNuWGLLwISqMoku87ISI1qKIglzV05bKhyYSim+DWcaNWNQPWDklJJxa"
        "yjismoHpcd6RWHDlmFSvmMSdvUThEY562TNChTWyOu5lzJtWYaUgcXh+XxwEQStk5sCHHljWD9h/"
        "FM2r+yIpK5pVOBL5Q1SQMhZuLPgirRnyF2O9KZ+IBcaUryGVq2s6mR6Xg5p0Ipjp2oXOsrBKzlzU"
        "wXGDHIlKkUlaJGM9M8aUaVCChpdvyrAIGo7eWpZB4dY+3wJTJKG3ReZi1mwpNekqPKdmn7cy0WXd"
        "bD/OO1Yte5YWt2E0pBwILpb0py2NPXp2GzdSUYFQeOiZ2TkdhyYBuONlitAorYkJ8b7GrjgX9ofl"
        "PSjihDugyCtXUoWbLkTGVH5XfjoWpm3EurhS/m10ySI2nUl8kVCpDvQKpU3ko4Di8oFAWM/nE1ls"
        "W2tE40vxYmaQPsJDU+xamiQmxShEgECot7bWIX/EDKtmlG/8f1DEP0GSKd7ix0o9bZgjdxSjkAs/"
        "RJIRIuGtmaTYNoskwfaOoqL2qbnhKdtGpEMr1RQ0hXtUlzTTPcZwvQ1txcR6yoxJ2ekwhRbVqAFf"
        "wsCh0VzNSkOlc0rF54EwKzmTtXh9XljwQzRLkboGgt6NXdr2HDk6Ig2Gl5j8PDl3Ad1SDn3qcY2J"
        "+9HtJ3PhXDElFDMDIOmA6H9QpSBjUCtCsQix5GA1eKvLcBxyHCcU9Gyywb+oUFxldYtZYgCqGpED"
        "rurJkbWuarGOTAwz5aI9BVLKI29ZKnZN01E6DdtdsD4Rw5ju4O9wtr7Uq8j7dSomlPvXd0xML/42"
        "REuOBMO2L5DGI1Zn1U5ZxFE7lVl1mXQxKIl4lVSsLFGm4/28uAvkzC+IviJndtVnYLeWWzlKS1Qg"
        "ZYl+mcXSpwaOSrPrFLKn0Ja9VEf6VhNs8Kx8mhePlixxA8x0mlwxrGkVwJVUkXNXaoLi3IJUGLFw"
        "fsvIXirJYpZAkrQYBz/y/c7yx/llDvdLr4TS1X9yyHc1iqcpbnDfK6aG3SyydWJDkJE5EOwiFpad"
        "j5Tj5YmkdORTMpVBY5sTz0IiCzC5aryRty4qPho/4ibMPbLgTV6vseoBB90s79FUScbgSFuXiPaP"
        "14n5ILOcy9BjPmruPKdCh+9c3JxDkHGtHAy5V2m6hLcVRmQCKzwdQ70Q8+JKeTRF7QnzNN5RkiWp"
        "btomeqLyV0vivvaskMdYw0eLr8KIOYTkXdnpsvSqDqrdqwOHrKzLuLsWJBaBoVsmlcpkFQcYJqRm"
        "p4OoFgD07a5YiVWw2J2dZ7e33sxz01MUoCU2oTjyGEDQu9JzdeIWPXQPcl/LmPpp3RTuSSp2SbNX"
        "MBqIGW8hHJaZeE+xgicdlBo1dYBakmdd9pH66WAWVTaa0zt4HdwhlXSci5LmNFUEzFlEmvxmMAWm"
        "7yeZGIpptgvQAn3aeKAha48ljjvBDsJZEigHR/st6vcw0SYmNDYk6mxyAu8Uj0ha/H8KGqNxcTc2"
        "Nj6mcxAKM+nriHOFVbAnN0ln11yHHtT30BMX5haovoEWl+B5vdwwH7bdvq0biEmaXYM1F5pn13A8"
        "KfgUiWtwmo+7UT7ua1y54wBHIHzbSwaxGnFKEgVY7EehWLCkl4k05NXn89sCBdxLuIWxOlR6FyMv"
        "+fCGUkz8G9ZSAu4E+KQe2FXwOTIQ6qvroXplanAYkzhGqIkS/g0RyX2yNytQJIeH+ugoI40CwwUx"
        "fRmt+NiLsYuzigt+ENdx2Dme9+PgoRu3s5GAhOQ+CP6wS7jQGAUo1isqdLc0ctaG0bSFXmqOVKV2"
        "LDhIAHfDEhT8KYYe9n3Biq6W202StsnzZQ72XPyFbHw6oeM/QXiR8yX0sWLYZ+9a2QCJWBg8Vlnt"
        "5T+tkH6N91idV+R61Mk97sJysWq2wLliBgsfSMtyJBqQdevqIw/rNnSRIehloX0baUUKkpZGcQUk"
        "+0xPqGbFpb38X8FDpRZdOEUHLQnJUWE1wCx84jLYGxNHFQ7lybURuQTC+GvELLmYYh1IXu6qFZzU"
        "cYd5fgSUd6lGzOPclTxpObwnhnIe/1oUOzpIAQDtWMpwA+ESejDexBv04Grfz4kabFgu5LcyRIC6"
        "Ipl1pXDeCVv3TLrAd73vEOmU7wrSHulq3xXkksK4oZe1WGXMJMwspX5FzRCxvszwNPs5EKj7NXRG"
        "kjyyQT5g2ivoYKHmozEbN2FKLb5yrkRDA2U8mlOuc1yF9bLXmSRCVmu1BQSA6vAioVcbH17TMa8S"
        "e0cA6QAlPbp+Gk00kQTjrlAoZAIeLPqvqj3pyEyKlJ9uTO5WoftqjOgno6qwpvgn6522rgs3FtoZ"
        "PdKaH50w1ttAb0MiiNO80Gm8dpVsgC/QMEYv/Y6bAim+Ut9OHR9NyB3bLW7p39VTrCgU19lb/6C4"
        "Csd7UIwCDL3ziag+RV8wfT2Lp9aTnyElMVcHImxscObGdns+mOM59qIdGDlkxoMky2FTxwkjv65j"
        "0I7Mqu8RWsVW5ju8yC2kvZqlHVH36uzSm8fxNhVspLMO2uBnYKHRMjckkrONqee6H19IarzJy1M8"
        "fTzG2bGbjPsqfxhqpfqPr5Xpppzyzy+zh7idU/z+Re7gKaFyk53KfBDGhiFe3SETBQ+ZV4URDsZB"
        "eiK1Z5nISJOSTJoOex8kLUBmJakfm7NZk8pJ2tq0Goyj1IhXhkKVUpSPBb+Qw7Iw/bHlAgfdsyh1"
        "dPrC7sFQkAauex0rJ8GVN/imTrsJVCbIn2N+Ec+cwdNp6Yz+8DRt+kxsOTfRbXVcH/p4mfpTBPUJ"
        "kufRuPtP90xcsEq8R1PKhskHWnoPNpfI+jSYY9z8vDL4hVBnjDi6nwn832/8yjQ7GLKZsTzZB5mj"
        "qQbuS9BQPf8celJ6WefxIvvSaVhtxiK3iwyRTRVk2uoeYoBT4Om3SPJI+suwfSQS/fZ53yvu+W8K"
        "+cuH9LZwNFmGQS8iItuhk5SmwLc7bVSeIhkn43PJwBxNEGSN8MsNkrGjCOvyw6KGyowjqTTLgd3R"
        "Sq8iOWSW0nf9Af99cLb7aG/xFOzpEMLCWENYoY8cJfMnz4GW0wb7QsrBxG0qciB0J2b+hjFrJZWc"
        "m76kwIFWq4aUksyIKerL930QXm2uyDKaQ6BvH1AXh3yKZMzsnXPtmo1l3SB3CUv+dDuI5xeIuSRa"
        "PYMVTc2lTCcjP46Omm2t5wWovGGg078D3FX9ZsTp4TISWlFhKUcZl/AydczdUXmQezGTzZcKj3xx"
        "elwiQN/Ug5dM5YbdnApcbUPd6Kerv0PioT70f/7lYh2f83dUH9YNs3M5JuFj+zExK3qeVT+bS4fn"
        "v4ctO/btT0NlIb748l7LaKm/fxLc0APzq7NOZnHJH/IymL8Ms64N+ojL4L1JkCP86G6T1vV31/a3"
        "ZNWOzK4BLKi1tjS1lBjHQDPfKq1v6IEn1TCfp92o1mzUfhtq1BvvUBeHhi6hUpfI82Kk//56tEUg"
        "WSlkndhNJ5NDXXxJj4h5YzWdxA8FqPTtpS0LwzdZWzhRBzkt/bL5dtf8scNHDwkVo1GHoaSFvkIp"
        "8O1oN+Uqo1L08ieqT8i8IaEr3G7OKlHE/NP8TOmL5Iw4J37QdJM32U3X/Cq7BzoJdQuT0ga79+/c"
        "vjxnmsXfVjBZp3KliKNcIwyqmlRamqomX+82pIpULl1PQXrbNPPqY5W/mZmVFVVErSMTCQwNKS+t"
        "aO6xZXTmypHngG9HaO2CpPSB9jHpi/vGtXOb50UmsWnMTFOY+aLSXq/LyHlAFWgLyJVw37FvB71l"
        "0ea6lrpDy1qOKe8TabLe3PjAE2mw5vRsedf+1szU1SfPW7x/Gf7e0nDI0+JhgH7Cyp1bDnVmDg76"
        "mp2jufmxUYXxU4SnRA6K1JTJqWflxYRlhNcURbpj8sU6lw7zoLF4ZDE+5VGCLCME+Hb00e30vh19"
        "crv8wtjxbXbRSsv6VzRiRvQhbYSh0PQBhBB89eGm/ARZryy82WQ0ehyn+09nmprqotM3EhdhW4kL"
        "Iy9eejm2sfRRRp8tf1Q025WG8Vm7twuwvHFrahq6Ly3/KbpQCxXCDjSW8TnYXTtyWsfIqdmvf8/F"
        "4qFkyMcvBL4d3ZKF7tt7w1BkFmnR+B3jpIvHOaNRJDZ5Sd6UoH/kudEUQsMyX+byjs7MwT7Y0LjU"
        "F+vsmIvM0tBkSOMWsHMtNCs7r6DVDZetWXlWmoWVWx3EFGo8c6tDYOPR41ukOoX01MxvxWrVg1q+"
        "OvhvOKL5ktGUakklZb0/tM57qnNwNHDGR9BbBjbXt9QfGmzhRoxfmIi9fT943458X4UxqtyVoK+s"
        "jk699q7ykq7eIJ54T3wJZOzoazmfu02C69ZOTH43pGswiF6TIcDsHdU+Mhh7eF1NLFqVLVmywP6s"
        "4v+0XOer1EeVOhJiqr+dRZ09/usPw42PdCP0wu47okcghWCpYaQbwtOi0QREP4xHCks8jCihPK1t"
        "cxDX+L2P6g/z8S6JnRGRCk+ytpIWYyqjJUUqkw3EXjxX/kIV/ieFwYw67wv103zcy2KHNjW5uE8J"
        "3i15MNIy8mEcqCUU9Fpc7SN29W1Lz/T7fNn+9G19u0a423steakFv4m1Y5iNod8k1zHgsqBKSDod"
        "n1LM3wRwDsj/ts9ac8fS2a5Ayas6YlbfnbrwroEzh7dPbz6kzMzhodjqlGh09aGN1assKzk5j/Hv"
        "fek6sn1R88nwgIuLJCdmqZtOAsKHmifulYufo96/jRY9cX2sXbETi96OBSF0zMDAPiFqj3A2eoC+"
        "5Kbye//cuCaQ3RIW3zQstQA3IXWk1OazYvpoTyZKw7+QIoyoZfmKGE+ZMaIm5d++zzGXzREOpSjL"
        "dqhvl0tS6XYE+EgH5MjfjMl/xIIYz+7vkGrGg/ME2vRUVmR0RGKuooPiVdNvuaTSef+Rye1IPCbc"
        "6CgVxXuL5OFJxn9DS0mC7AUFHFbP8Rw08ulPiEreT29JbIapiFQlDsFrSeXgD/7+iY93MSG5TuBD"
        "XX9rbX+9DF5cik2WECSWNV9MivyLpfdDVUMPPHFVYHutnqrWPM9lrEY9dh/1Wyp16eLq8m0VU6pF"
        "dcr5LwksJ/736bfwqMRCxQSK7+aeLVQqTuL+291oR4XIGZfD3fomm2PyVZn1Y0okFRSGs0xDb7j7"
        "ntmhEyW9zaRHOUslt3NXJQcLy4QUCo9LiwkQ94mp6hL+rz8Jf99eRJdZ9oM8gj5LsQSDc1fd6oLR"
        "H68fl8QUWPQdpWW6ziJLdW24k+Yxkc00rzOcf/b7R3KSgeFxAzYhs9Fq7Cwpje5otGYYM5jruKmG"
        "bmnpBbHSyEi2kMyMlGyN6MIocXsUN3VRJhvBY3wA+q36UbUXW3SdZaX6jkKLVXL8+kc03HWrCufG"
        "TMtWEGtVRobHQJI/+v4sP9xJ85rJJprHCXSE3NEWS0dxnr6jIi6Rfkiuu/0vdTXBXYn+HU80zN4Y"
        "HzFtkOAuQq+yNHE73cWWjlZLbmXkOpbXRDKzvGsjI9cmGXGWpHVARMhusZo6S0pNHX1/tq+a+YFq"
        "CvPG4fRxd1G5LPr25Bc8DjDkSS6jpIwv1Nlt1I3VL9TWbfwe6Sf1dBs3deSFGv6dV7DFF/AliJsX"
        "G4KeHViQo6NV02JLA6VbwOL94ge5Co3oTcN5jqw7OlHm0ZoMaVVqLzcvT7IQjBWv/5s+ebnUpEuv"
        "UHszwsoppITQlzE+X2y41pOlNJ/MOxl6GRPEwjG+Z/xPp78ZW2u0azTpRmO6hlv3AjhudUEY5JM1"
        "Ep1PrE5PqByXyjkzxUITpv8i1QF7SVtXW2cJuYsMHN+pCWlspouNn6YxjjJ67leyoixyCpXWTLrd"
        "ACsOI//z44JsXdj91TN02YRNY4F5fwbS9kbWDz2Zs/PSYcfMca9Sk1dEs94CDnI1zo3B7Jsk0nqk"
        "MYP38PY+cYRHqEx11HX52ftcv4Zwn2yU6rbwVkE5cjryuayRFeVOKaa4u2mkIuSOtlo6S0otHX0w"
        "N6/VGiwtsXSSFgSSzWQheR1P3UUwKe7JXcS6VifkLna00dW4immOdiiuHp54b0892JJxoMVbuytY"
        "JSfkjCpI7M8jx1Em+/BLsdSeqo671FBYu7xndsZ09s3elx/KCooqIxayks1Eyye9KEL7/x0imVkp"
        "CyNevhT+frSIIbecBfZt33Wbw5ZkKfSOoi71pkr0nQWWmAO/bsd1/aOVbobXSJQ//B6pf3oX0VKw"
        "WGc7dBctZ75/qCCypP6F214feq2FluJYSdmp4cUWuz5bMc3u/CS/+xMnOHv4oZxoZHiNqi4bRfnv"
        "+kzMkov3hZT1FaOl/D8R7yVBgESw5DCWXRSjMHAHjITxf9q4rNevqKxx9uAkrCPMgVLImQcyQiMj"
        "fKGTngswJGgsJrR+p4BhatpNCP0h4q4lhWrnd0ZqRfaX2cEgBcTKshKMBQyDOYd5jedQWOOyKEhH"
        "iKfSGRNdXGlMqAjkioLW8gVrteKs+jTO9PEc9ViLrOuZDAMuEaLaGwW6+IAzbH75gsJAoSwslxaR"
        "veDcO7BF8JVkBiq7dO/5Xkl0XeQqxXR+N6UqUBPnQBvPLFAJ55A9U1rE3zlUakSBqP83ABdOkXqy"
        "3/ixnHxU7mdcRdab7tMksGqQNMHLzekqhtFRnRWoBFZ/ItsWGM1Bs8tHaz28MctIvTGfdDvnCNCY"
        "rPV9tk9Af0fe8XVhzRp03ZoZOz8fDp7fth89Zj+Ysl96X5BnDlsU1n6Z1FP+uezZBzcqbtHG/bb0"
        "/7t3/v2rJAXnFETLoGcoLlUOvhzxjMWF7zEzLLiR/wW2mvGjaAEg2G8r5RvtOvzYsGnTGeoJxyL4"
        "KOSNtVJfWWbA26Vjn21nhon9n+TB467Z+IUPC3lpD/p0TV1GPUyI/SzT9RpDHzj9o6Xh4+2wumrO"
        "JtST7fKx17Vl1Rbg6GF76B6afsTmOQoNvK8skkD0VfhfgrOTQsnJSsmT+iRCuIDcXkKnzZyHJ6RC"
        "BIQ2WR8TvnmXaAvpNSYsOnNyMM1djXz33x+MsDBGCOhkMkjzk8HpJKNXLs6Ijxf7vTJjtEcm9vP8"
        "DI/caI/iv4uwRm6ElmPA0dgB+ARznsCWzp9WV5fFXrQDm8251yKzmSojfqYEUgyplOqfI7RwFfAZ"
        "fP/8AIOKwPpdG1Ju+mlZwpDY5CUBoBeG85OKnNGMFUlx4d7wMMslmYwxS6TsQoYGJTsLmlUOV66c"
        "FOLmRgrSLK60uGstx4PmeJuBkJDepDMXxQV1h+hum41/mdSaXqElEMtDXRGLvr3F5b9bKqR0My2W"
        "7Opwp6taZcmyKS7S/0CmJ2a5bLF5DVqQ+q02IHckzDB9G5rdc0beElEXUaBwHj+xvY9FvJ9lzcsJ"
        "5HwLeARvozEmkDhBdsgmFnEvh6sOsASMiXd3jiazx01vEeA33YsiCCyFEcZyX4qlrj4aaAkxRUKH"
        "T9hT2iCYE5dTKI1JKTarS23dEtFSYRSVUg4S8ho/Kr2FVnWVwx1TVRPtrZRBnWJpB5DJKB0ycScF"
        "LMhWrHIvyOk9ndfy2s/wlDubDGN43fF6wCfkNhijCkxmQ/bAq3B/FMU5AX1KSqVel0OR1v9qgz7b"
        "bNr+QOuNORWWQzr9QYvlvF53wWyOrIiMCERGZUdEZoIwAkXblsUugqRUAGdi0y9hmmp7YkxgqTOm"
        "uAE71Qvm/kbEUimjdEolHRSZDOqQSDsAED7/a4nixdUwZ3H7NnZo2bWBZDHLLoLypCAj0SPwn1Qq"
        "d39jnsTZ2e5WJAjSzWyzXSCMP/99PBLY3dmnsnXQll04BSfFDfRM3ra1ZR+1fLKFGVywlkJNQfCw"
        "Utt+caQ4isZm/uTTfD9v83I32E2IT4jRY1PxtA1MSt1pSujPi4P4TiHZuzcoaI2JRPLuIeNTyfwv"
        "tWJp9e9CzulxyMOfBELyNHAieUnsVdWoIHtmC8MxtHN5urXo2PF49YDSoUwGuwjWRJspjXK+MYi+"
        "g889TKOM63JhSSd+cC/wLXoVysfdUtpcdrCXEP6W70tI5uc8C3eY7BG+sAKWjEE62spU2tpEpmRH"
        "jJ21i8YaYrGG2LTjoDKaXarPp29wow27YrMUxXpsCBbsJGgH5/LYM4aKa2jcHQ0KReEOLq2maWgr"
        "m7dq5hPmJhp9I5O1kU7bxByke0KpHjo9jxqaB7YRSmyuZ17gsV6mIny00JzstGop+jmrOcMaYtOP"
        "sVjH6cyjYJenDTYTn5XsL7qspIOeO15t3r7mjSAImvrxrKQLPF3n2XJFVnJ78HSdZ3PxBzncJQdv"
        "H1uzLwnCs9nvFGj5m1oWocQ71AvH+lEUFPRN+0tvew+0n4JzAARn0T7lQx7ic83tmdgD0tbo+5+8"
        "5cT1TBhjlXjOgNpZo0TP+O8YqPh3B6PfxtlK1QxytWtGv4o8wbBhSPDn7KsXGLrQklcR3/TJ4e+J"
        "f8YjlGO9K9LHsPBFMfMl0rP+VjKGhO5GCkii2Ip9aVSdMpHcWO8Ra1cO3pz3LU8w9njhfeFbbz/J"
        "K9p3a4Siw7sivY1N5oVHk3AkZHdYKM4LWNC8akmV8q1bstUsmZy1OvNek8uiwHovflJNitTRamo1"
        "S+0Nn+VStqF9tHm0admKYoAGyV5XxQjWpMSKQtWFgPJCx5tUqXwVZexJaRUV0r1Vsjv3+Oawzvnw"
        "ThBFElPyTQEoI7dyPiA4Wia2AGlFxjzWXwczivJednfl/ZJRkF5kmy9akZYmWmVbUAS6HmcW5ZZw"
        "H8osTG+Mjd5v6aKVsQsaQcaK8GR8ycWIU/TDS2kFtKVHaKciLpYk48M9YYdf49HnYHM8XsVsgdDn"
        "cA8O04DpMfjLox3ZElYQtuUwXfsN96QQxf3j72+mg8ZVPddya27X5IIXj88WyH8Y+WXkT/GnwneF"
        "irwqW5T9ORt4WxyekIlEup/Xx7EBfV9bsn21J2+vNUaaeHYDasdPb/npcPWAgofgxvhZ5zu9sPX8"
        "bt1npwdqSZlVsMcA8yCWB1IHgvoX9Cyg9Tf9LZFxlwTESKQeSW8bPX4XZlVczpvDSFUqGekzq4Yd"
        "gxSmQuFjHpo6rA/S05VKeurKvMt1D1JZSkUa68FCutarVaeGh6tTkrRfXvNHByepHvhY+j8Np238"
        "IO5mQnydIDveOuJVks+GCcHhgrE2X9Kr+ZSy4+qE8ZyaqRXRB+i6HMHwgu77nC+FYD77fuXG21/v"
        "Ih39QHTF1BogrXZ+lx5Ib07Q5ZWqExwlSkN2AqkrmJvXxuX2u9ndKwOrCEdM1eDZwAnficTc6tKk"
        "yjUz/p1ZebLnj0MmlOnw2wmlJyf1vz07tnCx72jiUe05AN53nU2Trn5X8d218mtDFUNXQcbVirsV"
        "YKvM5Z53FxJc8+fNnz+2F3z8uS7XvDbIuFJ5t1J6uaG1YdQCcLLR1ePeuVV+txwUwE1dC7rmN987"
        "0wkE8L3TnQO7ecqXTgmIs0rw2LPiB+u82LKzZ0DMFdIdXH77yastK+ZNkXCirn4CToDrJ9fNLnuD"
        "BA3SZVMbBqfW1rNr2cB+6PykBFS3cm9SCJ95lBzJoY8BR95vL/+4nePXJQlkqe7EzHuq03sEr0ei"
        "W5bm4euSlIu0JN62C2zFhnCSdv3HDTovIHi5ZaVYQ5rm1Qe0xBiHOIqBcKJ2AFy7dmOW3rD9TNjV"
        "NgzoDfD2mmCcabiRe+PxH6px2xlwb8mkE7k1B+d2JK3vrd6kLS1dqWof4Zhd5eIGIl337CFcDa44"
        "DPX34AQpVfn6hTpqZ5q0IciuoO6ChYL0u0RSIxKHVn7O5VscmSKFM/In+qhQ3oCsJKuhcPKquPqx"
        "29KLV4/bunnLHrYX6yJ5U8e6CYnoUBS35+gldnBUBiFYEPLqd+Am+Lu07jybx+dfiZQmJNhtzqwO"
        "lT91dLgj28LsogjxtzVCn0XKFBBy+AkBu/hpoUoa56RFRP37l/jCj4Gicnts6VgDQGxcbyrX2kq9"
        "fntps9KFt9mY2UwnE7D2R6SGTn4uwBKh8cigjSMVDFFfLIWu25bIdgu32VQcf+3KFxO0ctz5zFAd"
        "qIYhJVHkA2XbO0+z2sTwaFZKzNxQwecyB0urnkPlf8nwp6YE4wmpvYaSEkNvamrmvdZr2I+Psm+O"
        "LU0jLfJ6jdubyGZxS/heY4r4N4PQGJngpkYWXRILqokCj5qf5Aq35OZO8qVMqd2UyXDsyWOYbE+x"
        "A7uZI2LO+iERWzR4wh7vMis0EbmbM1IHa5Y/amCL+HwytwE8og+MrNChArrmgeRIZFWEt9qANCaC"
        "9BmJZYkz0sH52coEuTxBqcrceW29XU2llL2CIb7gOwH/0pPMhVwGYmTwd21w/KFbs/hjNuX4guIF"
        "z4L8ruKuIkb1loBIL3jJMHd0luhsy0CgLYi/SuYtabPjH1MPl9iZ+NULGvZkRWWB624KM/1HLyU2"
        "ZmffJKJ3rEave/xoI9LMpOC7eAKaEqPes2c3MTib6AkNzVNHscCZto42wuU3WpdurZxKpbNb1SE2"
        "Ij61QNCPHYLm+x4Q/FWy/vlgB/4x9dWSrn9+lfBvX2Xqhy+/M5/+6OkdBZ7eFY5vnf99h77wjZYn"
        "V/+0j4eXz0MPnRGXN2w+7ZVgprf5/ThLnOeacnVRsRnbXM/+O+jj3hXliqJqA7ahlnRlwacPXgZs"
        "30kM2YH/Bkgzj34Pw1dAqwwJ19kuxyPy/U6ghvzQGhaGs+F1FpqpsunZumx/di17m+PQ4jw3785n"
        "59773xgTZgcWha3EXsBF4GbhXuNH4R8T6IQcwgHCP8Qe4iLiBRKC5CJNI50m/UUuI08jbyJfJ/8W"
        "5A3aTiFRFgcrg0+GFIa8Cd1ALQsLCxsZdoaWRFtHF9HH0m8xohnLGB+ZOuYzlpBlZCWyylg9rKWs"
        "HawLrM9sOdvHLmaf56A4bZyjXBI3wD3KI/FKeHf4tfzTAqGgW7BDGC/cKnwlEotqRLtFX8VOcaP4"
        "qviDxCaZKXku+Sotlp6W6WSTZH/Km+XPFRGKVsU/yhjlfOVeFVX1jeqKWqxeqD6lMWjWa/4P54ZP"
        "CP9Ha9LO0n6N0ESsiAyKzIvsiLwR5Y2aFHVdp9Zl6U7pefpq/VT9U0OeYYHhidFqrDDeiA6PTove"
        "aOKZtKZ9Zpb5uvmpBW1hW5IsVZZeyworydptnW7dbX0aEx4TH5MRUxHTFrMq5nKsMnZK7LLYXbHH"
        "Yi/H3o99FfufTWCrte2y/RvHj0uMC8T1xS2O2xZ3M+513Id4OJ5891dmQ/xTe6f9b4fD8a1jq+Os"
        "40fHZyfLGelMcVY7ZzhPO+85/0owJxxM+CHhneucO8ndmehMPOFhe4o8cz0bPRc89zxvvaFemdfj"
        "rfX2eOd713kfJwmStEmBpNakaUmDSbuSLib9iyF/brKbf8cv5PfzPyYHQpzSnuIXPhNWC3dTHF/S"
        "1+6L9JWIX4hbxRO+burL0ic7OKGnABEsEFhAnoHbNBJFu7yuZnLja/L/yWlAwyK/umlfJB96LPTT"
        "1Z37b82xHCBYQFUSOQoHOSXztSH4wM4rh7P1VYqm46Odi03uJr4xN6ji3zdpOrRsaHmBB9woAojN"
        "H9bBRD8/Wq1VK5VapzlcRANRzLplIBE66eXw71u1zd35X/A977L927nrJNt1jLDUyH5/Rxb8kL14"
        "7x3gZU+p75sNTPQYpV+V2wwV7drFWz7TigWraLzmysdYtLRdmq5iaNBN3mIUa/DCbpqtVpmBsd3I"
        "8Tgq/VqwDJeUU2AG++LV13iNvzT+u9utJ2f5AVJ6EET2Eo/Xf/R11DApPOMbPFsGoBBFx2MXWWFf"
        "E4ax12/XyDjnZv7Bww7J061OL6YMs8HZr/obqFxyHmnpIcavPpyf85zqG7SwkQGKoHTxSa8IvQgO"
        "RboTpEVFCyoiz+g8Le2mhhAoaFXSwI10uGsHVBqbAUlRgUyRopjKEVShEwcdqMlBDdpet4263bB2"
        "4b95JHTIl4IKYrqeI1mPUK48NrZc2Xd9SPGuKELLsA2j2Wj0eIHuEe1ezwt4vKzRIEKyruVER+OY"
        "E9Ln4RF/Yk6mBS2eLg55qVbj/ZHN9yTk3NvcVPBTHLloSqDAdUWBNMJmVoEkQDw4RY3N7f2jjQyP"
        "fCzCAXf5Ymy1ZBjVhcpgbZCMC+Kd9f+Ltyz/XjplvjUF/xvAG3pclrFONQch9tXNSze9ND2WDeNf"
        "4It/Tn4qjfMIA+XScVFYTGWA96rnog+0J29sLR+gYKLf7bZqldHRSq3V7fEVMiBX9CP2k6Dedez4"
        "dZ3rBrYds3xkZR4kIr4+0lqBNocicBU5wrHJUxKiZDKzvwpreY0Zjfw/s5ejcG3aZYy7OyNnsSzJ"
        "sihIOFusVB/0jsxm1vlq9SF5yczNzlfBi1oAYwwJt96U0Dxisf0ys+jWtCDHmKj0NpnGDB7wFE0A"
        "udVAUi0x/jU/fh98/DNtrRHDYKa6Jy6IUESJGeECfe4ZIFx3ZbISnkineq2YeSxlLqLCLuJOD3oB"
        "1nHL4fB9Neq0grsNieIB1Z0O4ZpyHAJLzIJc4jIEZ7uyTNYrGB/ue7x1djK6cCSJQwfChQ7oOJIV"
        "NskJFV0PXGhm0+HkVxCW9imGiYd5SyVc4KN5KfEkGIzxVNgjtruY6+dmS8/2Zerc9bbg7YTyGrbO"
        "UwWaFXK5VeYK6NkemiG08glc3uFyg6KPlaXJkmyDEUxYjNgnkfXjLS3K+vSoxT0UMf1iVAZH4yIn"
        "hL7YTH+1IlPTFuZAuZIY4g32mmlB+9Rkvnq5sb+G1eK9pPZV0MVUABGs9/Qb5kRBRmfRi3kVXCEM"
        "Nog72lu/EMnJIjPvq9ciiDG/O57PkLp7uvEEUEIhBLGglS2OIRjkUWs9vat6jdz5/1teTQn4h9+E"
        "fVOiqMN757aejLFDKGOkunqZXozBInq5VbeuObTstu8rI86bvyUo0OUTiNLY0TpAzrS9gIkOCmKd"
        "Hr7N789f4lPMDkF4VaK/X7/mOzH+4fKbGoh+DonVx6s/+CqiGWQx19hURhTUphTWMFDyhQLB29jC"
        "S5/cC6bzNxPQekPkPLWKBU9IAwSuBMHSlqVL7N5wcqr7UcnPUq+s8YafOTy+Dhu5bQAAEiOlmgyy"
        "LGqtr1/emTV858VZW95c9lX0q5EavHfsYSo1jGAFzoUgChA6mkBfIs3zyn355ZCHV3ipcFHoth+c"
        "Wlf1Omq/PsrwxC5C7pUa+uRiy2AmdfLFY3iVslv1WSWFrenRUVSqyHAbIwOaOxLehG3VOBgkyf8J"
        "+nAicpb3C0IcBtEh414/92fKAu4JjOQxiypsPABYTTEeEnte0JaT7QTnPne87lFdT/e3ODV+IGPK"
        "P3/x8PI/X1+D90FI2Dx0bifiJlV0AUGPE6DhlwTiEgCNaHd5GfCWE1ia3/coA8wVIAPDQVMMnl78"
        "P4He569RzG3ZVVfLt3YOQR4qAkhFptRBGPAcbJlx51p/ha6aLbZ1VsiYo2et+O3ULT0WxkrSplTJ"
        "FAQdBoWRkWe2R9/yKW436mD0hUW0O2WH7T77g3PjxhrAGxs3QnX269mwyQBoQBMynwh9G+Rleqkl"
        "T8hzUfULoIipRvFtxSYyUjfNFJ5ws+hcpvdY5CrqEdtTcmcU7QGZmIXP5TRdpBONZRsA1FjVD+xe"
        "CTeE+z5l6MfdfjJwgRVgPwM5Rt9/8h5Hp/DgCsyDI9nnTnz75N7BHkxnlAeYQaDK0Bv/iBhwBDe9"
        "TmxyEbM7FMYZOT2/qy7YHYFBLgSI7/0iSifbUEg666a//rJFnFirNcZsc7kfRV64cPn6jZs3r1/T"
        "WxRgevscw+Kwhp4xuHbtmiWT7MNCP25sXrhYr1e6W7p6cePackx6fWxW49jtV6gyRx80KRNTMzMk"
        "DtAH+hhRpkVqg3Cd2bI0GBMbl+CGuGblGex6Dofevk5mW2TGwugd+7PXBMwwKzDcW15+0YZd5fKh"
        "E60+k48/0hwZHBwqH9vLNzBBIukuvyFXaAxWi7+Jv/92br3A0XpMgD3mWGnpJVvWLF++euuuIh61"
        "5zMCJqeGNfHARx/vfP0a9/Yfsq+Xw6Z9Tc1OUVaW4/iZUIVJX2VQro59bRL6rJwyQFh36WHt6j9m"
        "5XLGEZnrZm3j7e1YrUDyq9a1cyLZUUGDpEnymHPXlMSA3DmE4PMGGqe3GbT/uuufaWc5yFa3pVy9"
        "NZnUmfjYVwSqK/O0X9YMTRT84M+6XLh+hLmCM2xbB4yH/ururSX8frPcqqdnq8tT4MWMIwR9sT1f"
        "1sBo9KlqtmEkEf2SKpzjIuMA/LyRzSC4S7BehAVdMyl9TWIKnYN6tNBvd/3DfIPzyRN7QB+zGKGK"
        "b1YXUIJMNzOttruNnk0rrN+SwPbu0mI2Qdudo7RdgFPlxPINrWn2f9SpZO4N+KXiNu5Op+WK0mq8"
        "TEKK/fXkZP//xGvrxyghg5ny0KnMqIeL65/b40U06ZocN6hFXGTkyS5456brPRY6HONGtwvMPNOc"
        "6Xmn596ccKPcfZn6Ydq6LmL/1Xvk3N56gS4vNewhG/InIYRjZY/zdpN2/4edSmQaJ2M07HRqVW9C"
        "O1yHHujpgvUv+j6exRhzAi/EvDHGKqJWGaZU0OGZzpQvMdmp+e/w/4tBM2SttJwe0opCHJgyQayE"
        "JeOdXliJEoZqqL4OzrijOtVaFz4tCLHFFmUWEB9rMp5G6BXMQo9gxea+qDQBdwrgcOjDL5m1IO3+"
        "c5QXoTqc270tzIUb1gsRfLDj9yZ9GgwJDDtVL4q2rGIUNZ4KAatphtnKXkfbFF4Kd+YUNkSBoZCP"
        "2C6elBFYdP48cGZ5Pltp0H8OoqxoA6eju74E8LolGcHR+lZ2buMuzfNJsBhfrQb+dcgGUmAfAkNM"
        "naCwijNUGAK4vqUxHuGoXCYgGsxri1L+X9cmjSSQrv5mIHTueoNEpP0mfKng3FOYJxO/xQvgbou7"
        "HJpJbOfdnXdvAXXdmKAXzb4Q+FluNCRgeC8IYmoAeApTgL4IKoCTLYQhm4TCLBRA4YlEP4k4A8me"
        "Xr1N1KnPpYiRnhBVfz5aIEOsWb0AYdP2udK+F5XZ6U2rde06mLURuewllYQeHcfXdotx432eGTxg"
        "OhkMtGP512B/rm+fWvsTm4OcU/Pgzwxoeaud8sBvzFmZtUcQXMukeVBaYr8+eEi/uS/8qNmG2EBS"
        "pkQbwzNtG4IzsNrhgOikCcNkmOqt/fqGW5II//DQRMTBrpeevY7xcGbLTN9Um8o2N4KQK1Amkc+/"
        "z+JSk5TtSE0JgEbEmIUzWEWkCnGdG6TVJO5e/xI/ihuSpkncoF8vTc+NmfagHXO4mkIqUc1paZi2"
        "h6D6Z/6qPXAvhNbdKoiYyCO5tSfxApZU0wmZsINzoWjEk2VjPzcUdM3idhkXcxLPkHjMGHIDmGK2"
        "uFSNFtnzPCcIKZjp4fga3VW2UliKZATZMwHAzhRUMk1i5syBbQYtSdlTolq6MRAIwWvQ1N9pQKNX"
        "VVlK3gV2HDMPdwaLTyRfS5k4AXcj0cnfUHt15Sr5LVABoiDjErixMOod4vYcprkouOUQAPljyga9"
        "PvnBYoeDJoyixiEQJVrC4u7aJlvdURYeWyIn48z4WOBN3dn/enPXtB+chsi177KamWAG27gK0dfC"
        "+eiRckPrjCbU3jFuYOOjFvuXN3uU12RRJh1hckPVs+3maVCrh62feP4cCFE4qLGn4+nCYrndanVu"
        "LtdYKuX/I+0XHpP54OGodVGCi63mMwhB+zkJJoPtF6/eefrsxa9//z/Mqh0HV3r7cD/fO711zZpt"
        "Zx8+mxIMYapFIkWUwWRNSE7GVtaDBnPlbAfBt6AXWZaZWTrRMdSWE52kg8G4z6k6CLX/ytUfHj19"
        "/vK3P/5+h9966vT312/+ePfhT8+efzm86/Nvr3/56cmDuzcvXzoGjvX24W9cOblv58493525eqP3"
        "3Wd679Hz12/040QSbazTGaeTiSapf/6cJxGLpTKpVC5XKL9EFgOLweIJeDweh8XemC/1LYvNotNo"
        "1BAKxQq0SIeSWWRxoy75Ss36C80zx3yLfli4yIDF2kCjLsjkn20vPYeGrWMe02j307FU33G0xDkQ"
        "fgAN0oZNv/9qe30h+GUHO/0zX4Nh+7rwXOr502GYfxLx35+fqs83omt3Gfy5rykERfO3IhKGTQvB"
        "MNyrKy+vD5jAnGO1jgQ2/Hx2641TGXBjfjQcc2gxeiuf4hwHKufVw/6y/hflqqm4vjgO4c4agfHy"
        "wANJm/4Jj838J91byR38nSV3w/hhI7KmrXRryYQgI8SCwzDg3yzxlxj/e0Lo05cQ/9UUKb4Z/QOH"
        "2ehP8pfL7yXz8y0XkJsNyrRGxK28foiHvhlNhg0zg5H5zzCKx6uon3jO5waUUu1qUfvY8qSUARel"
        "pFIGmjZwLiV+m/8nqnW+liKVEGYxe0zpFDLdX+Jj1dQVy3he0TUs4DA2PrFo8qOTqJwXNGKJ0oB2"
        "W3JTiSaBcxUoTGVdJeFsudrnyLMQmBJu+AeFUH7UpMivqiODx5ZG/87z36lDpPx9owALW0OuWnBH"
        "Yb7ps4scI3+giBfBu4AGyS6EqRuTgNe9GH7ohSnCGsa1CIKqyI6QdvACT+8k/jMYrQpJbAbHNY3T"
        "YprM6JrcRT8dpwdK/defXiTeZSqBfsGs3OGFkRTCvTAbKSqgagMkWE9mfuuPcgWpFkXPIRssi1E0"
        "iVPFJOt8h6hKulJA8uEFogZq47qBRCXasMnEC4Pam+WfMZoZTkxz1sgzqO+5pkQvchu6r+Q3iMcx"
        "C7Rgi6kSCCUFY2O8K6nSDquRFARSd4ygVXViYKLXsX1ozihlPOp0yPrBYKK5990a30jBlKN9Lk9u"
        "hqv+zH+zRMFssx+VOWL7O3sId7bBJfl99i8jNzBrGx+4O240qb9rrdltrpg6W28O3qK6+7v/2nt3"
        "mEwyPSGcW3ltZ/jHMc97BYnYj42J/g7dYn+XNnUw8+yVunmwXJrmfSl4lEJP8zHgk3K4zc/59/5s"
        "g9J3PMOaqrf8Gtgm87M8sP+MYfc2fqD/mkNeGnCUq0GtgHJKUV0cJV6hbfGkqt4u2shhQmstjuZS"
        "6oLbaeg4DdNiSos08mmUFqOju+DvvHMzidmwgzoMl20lOO2RXjR/TH2exySM5AgJo6xS6zyveTDX"
        "dOnEwQjBrZ1mHpo2KMpV1IKaoZ3cIoQfuo9Fa96J5tc5uVwbDMpEuLAFhhDUk943wKDHVRoUxUpR"
        "qRo0ZkgqwLbE7uQGwfmBqEkaCwfHW50DUGqOTZyLyGXWEPzeVaa35orFhvg9DjyfGu0ny12S3j7o"
        "HPQ/Prho93ER677+eiKiW8l6F8w4vqFmsLBXoiPwkHTetUJoseyb3yq8qXpqn7GGL3u4O2S2xnq5"
        "QSjWuQgrSxYtm+bScjYej732M9ndl0GgTRKysNfy1zdBKWd2RCk2xru8royaNhQlRbnJdkeMTq0e"
        "NxzTWu73RMrEXKZRTmeEUNA0ibE89mKVSmuIifPkFAHfyEZhM6l20wlwZGHnXfEdh/7X1qZdzWNJ"
        "ZFs6ivb81kcEsWeZ1tFgSym87zelBstyRWYGHHAaMiEvKriXyx8e5tflS/3xs8Xiwy0XzVCuuA44"
        "bazvDx2pvtfqJQaUMEy17uMJtYuYcIhtr2XyzKi9OFpJfZ3cbdpxI4Nk7+JxFWbnpmtOSBPha5KM"
        "QWR2xS4zOjNeVl1NPQocBSkYxozFEQDf1/RwVlad0Zujs+U6zmK0Nu2k3ZUANaRCWug8skeahrxU"
        "oNAqFM40sWybz/8l8SzOxqnvr8VtcQrIYBwG9Nn2PKWyCetmU/DY7KSb9aIasye64YhB8rJPXmiy"
        "aS+ffka3bW+apOXsCo1FKlLkcG+gZ0KgA4sAwTYgYMgRymUW64n2J+DaY6NVZjBoGWekwwSYeORX"
        "OCUJRkKEVplZu6r/damUzx2rweDfkqkDOLjpyC/JmX8YMlxPorBdlBTTO0x8WphVqxxvxQUHsJdT"
        "ZwgZkFc4yhj6mrJAMCq047yaXuIc7F9W0gljPqAEIrezglcoUFLAwMkAV5T2XVpTdKraMBf81BXm"
        "+EypdbLlfAbJOsxaZrlGHe2dUetX06/gvuOu8l2KUYaSmW9YD/ftZr26ueQy58UtFbsYwxhiaafc"
        "oTEuTPc+XV3KQQSdMGaWtE5aDoi4nGNUQaLpww2eZen/bdi4ectzxnbh7NHKPSfCMNi+0VZCw3a7"
        "Vvz/cXXtMviYMTsG4jhCktKqpuiwPQoZiUOYWIBYMwLVJtaBt1s1adJZnW2kDpvdbKNWQObPsI2J"
        "ViBoqBwmlBPSJEmw3Kqz42Rc+f6V0K+HIYqIGY7BdWfcyUo9cYExZrMJozmT4gdWPLAcjfsiEARA"
        "aEGlde06RhlB4lUBGV3LFPBYd6X7ONE1WYcUyCh6m6G7CYaVhizGr+Zu7SILF23ouP9Fqz58depF"
        "q/9uRKT/gY+t9Nt0kSRf/lJtiujlaX5EMsZkI/30jbB/gaaOBcuvzxQpBg/loyK0rPF391QT2Q3T"
        "CdJieshAvWIUW1CtHQJVYdKlDnkonIwY6SkU6v+MNem9W/zt5Jyz+VvaB5g7m1oTAGBcJiAPyicj"
        "w/061Jx75UWy3EvIOJqMafSP+uXEDS3ih1LSJdnYAWq5bce9q0VM/hMxxJ/lOx7nJosrjDyTnK+7"
        "NVXVW2k20DcfqiFHPyzXE6X5wKNObXdAww2a1wfQ9Es1opcAJUAwYMB6epMCAAms9pZtdVuHmauN"
        "2tn/X3yH3AZS3ROFvD3LgQUBIRVKiagxmw6Hy9uimGXEb9zUkIk6H3JJ+Hzc5UYZJRuBQCVhLWPT"
        "g82wrbh2BTFaJQhePZV+ErIjG47rJtUbmWyhpEkITZql0F3YPTm93zKdaVASKQ8idDiQTn96kd6X"
        "JtP0bLO6U5rogn87U1bcd905TbV0yYCGSLZwL1CpEk5NQ0lXuTXZhKTcqwhGRNjM90mKj0D9kmIA"
        "Xk+HolmTQtWSSAyn/XzCuJSulaYuZkXktOP5Mqu5zufzCs/yihBLKyWOYqna7u2ciULTyQBXHEl9"
        "k5pVdG5Tbdqwq2tO8tAlXv6pbDiGFhAZYNLiebLTJICGwq2TuM8pI4Rr7jTU8Tcrgtt5pcryJKmk"
        "ZPrMW4X1CTaNoj8vAXRNsd2yYCGS/RL6BbSl1atkG/ebBcubey7cvTUkYwJoDzOvvpVPFcsN7cJG"
        "a+Ar9I1IzqSL1SJxYy8ynGR1y4UsiBoKIRlQmVRhJh8MaMJdPCOONZfDwDvQXPlSZ7r4DqR7XHEj"
        "/zNBLdpeMh4giRifDRdBKikPeF2IvI+bVZAH0T0/EH43fxMkAFUrZQGXKRL5G7kx+qPVKj5mLfpW"
        "3fkmDFp0K/u8UnIAtyhfku876Xzr4kbHPNwhFYM3u0kADNuys8elKedv70E++Nh8St5DKQI1i0iQ"
        "3AsgIlI/ypUvfekcI0K478DF3DuQjqX0s3wVkNsAIGaF614la0eF7Q61KBuFdeBk30vCnhwBVdt8"
        "saaCQP3VuqwGQMLkByJoRKJWx5aL8chVj2NeLR+g2S0SRp70b4NV6es+DmeM9dj/wjUS16L6KZoF"
        "bwfT+CvrSRy67wFCOiw7NN7rvCctUAz1LJ3Dm+l0sUMxmq2pZl8IKXmwq8IjkcahI5LdPkwhGxb+"
        "XA7g3/xde570uOx39rOoh4lyY/l4Vm3sIMdK6+0HMLAU+sKqWt7OF7TJeDydv3hOwzTYAGuvNPeu"
        "fJrL5ivdsbP7wwwnzkaHpabXHsxomP06mfTEzF7Wm4ztlDySyfJjeTvWoBwjS9MpNDuA+K1A1Pp9"
        "01td5+H+SoUnZg0/PZakf9n9OZH1EDpBjev6dwxjVE1kOIJhMLWJekM2B48zqf0V81MQtnVnuL6a"
        "VgqqqkTLSKMIhU0u2kQH0avHaBU1/LwEoILDEAwrpcByDjEsKQ+Yj91ZQFhVCe1culWuLcBpp1U5"
        "FMj8zqwXSZCx3vp2AZWGrYVipsaF2k430QISW1GxSmHdBWhPb7UK2ZBp2laNFkzXN9ZPpsCNhYDU"
        "ypnhgIDWnAd+K+EdzvbVE9EnAMDuy6oQ0cmZtd+vFem6az9Ko/JEbJ2Kl+qc4IEREwzxvVaW4JV0"
        "XHbQhHTMCebo5IpaenUyZdUtJykFrXxaYuJqDxbj4TeVIn6GN/nlnOMOCa5Duiv+R9XhEOPX5cam"
        "ctBwIwMkQEYn3Yw+/qtC32KciGQ/9lM0ZtrX1oOwU7FV6JSlHIQG6Oxk9Q4HBI0EQTN1S9cb9TrG"
        "8RSGtzAM9WIyzpTWBBcy8g4/tqYzop7MllcEuV4XArEjYIoUgrlOzXVWiUVhGJdvDuvCd+bkyq03"
        "tkWR0byhwEbUXveqoM/3aqb1b7jk+mvjKAHKnDpqYsgGHJ7d+Y49j1/JndUJnozp/GV430r8vKkj"
        "FtcoGeqF2hlnZxCEYbo0nFlYau1kjV2PVoxOrZ+fFVBl2pUGRIPn8PnJDasRKEONZnBm3KQmfiSq"
        "IoXXpV5WY5Cd2WB540uNB8NzAySvsVpYgASVeQZClbBQzg4dbYf8WiuD59rHiyXnPWA9ylxNl3Ig"
        "X6q0T/JbR1u23+9/4cXBEPjjzRTC/luSAyvgKTOaUaGLOg5Cq0jTjs+NOVsr/tzr+KW5qLXJ1mdE"
        "OW5JosOHaZ7nuMArNmE/Fc0YrW8nobJR+6RMSM8oGcZDDEZr71y1gfm4kzRnna5h0mnl1WlVFc6V"
        "K7l8ZmDsnzu8ejaXLn4FB+0YUVWmv91oXZ1Agn1GuSm7+BSphL4B3HHQDbm2eqcaOTmNq4yjE/Pp"
        "ldNERZEKbVIct1TcEVAaI3TXTedXZPdzMgfJTNsTTQjV2H1amySvswrVduEJjqMFxgJZ7UQHGHBO"
        "qkGBVMYTYYAhSZV28hcIb0ix49ABrpTr45KxnvDl/pNJFOXG1dzuZJsVBQC2ga43jWUNz5x29U9n"
        "NkRC0mM5nRa7ZXPbIRauFyYEG1+G/BC2MTpSK+lM15A42/dsbbkzBBWEqxgp30ofXGn3z6U/Q+1z"
        "V9tdHQv6ciq47klAfilGJfMgfeA8YAnv5DL5CqX4Yn1dryKZxBoyphVhdYwu71HHaI0KZsB0Yf2t"
        "aAYUSuizg/j02CXKnEW4gKVHpTXhAYnzVOWq3u9xWKZ/Nw8vVHDvagMt7Lfici9d7oArjOVzSgSX"
        "WnMM1xoVtUi4s+6cYZpQE1iMAca4ZNITxZgfWiPFzT2+V9W5DjXNiVxCBvmVEGK5klJdMke5qZAd"
        "ib0WT3fRJ1NU10wjXt3VReEs9trO9BoZx+PAcooNP8XlZQwOSMSW5Nw0GeWcEeK2DhKjWrxCY00W"
        "RNUaJYKiEAK9l85ap9Y59xYoZyJdY3jdkKkucVJCAKrdQmGStKSkHilMxHFaN2tWVNjj1kpuVlu2"
        "sKNgNmZEvlM7aAEEGSWKU9xXMRUSrE+0haRnvCOUpyaz0CKPWNDueFMU0/vFGakJaN/Bou2wcjaL"
        "PLNG94viuBAZs+BOzi72bFdi8eTi5HoFqGJqZ5SW40gdyCxilBAsctkzjoFUGlfoMzmSMc2q4hbB"
        "2dQA9HiIDoXNYaeJuaNqjfUySZb1dIGMw0iAImA8wlvP3N4i6zOl9/6x4rqTjcd9968JiGDtcX+h"
        "/J7+ixd92/rVn2sFsAd9jDkOcdve4gWBjcV//qLpeyLYEgYDGIMjD+aQ/8PnajijJVrN/UXlaI3s"
        "ggGfYmhapuSv0MMDRZSlUZ80KKRY9OrUityM2XgZ20xX/738O6FASJT9VBhtbhEANcXxi+3FeyaE"
        "GGvNxAgW3UG0Q8GTl9T+qdvY9F323xC1mTokv0nMWQPArntwdCjyWpvQ75TmbAlLaDirtyg9vA3U"
        "4XwM0cIwMfcNnsBzlAH6NAc+LQp0UoeUcYumU7BooJUL7ZH+NZjo96mF0jlouMHLAAhBapPxlv5D"
        "iuEEUZShba/8dxuuKsjvZLPFarVcyBc/oJbiLm8SxUmWl0VG/G5G9Ut04ac86RTLfi7B0os20AOg"
        "6v+zfov8o26XVnSoO33h/6Xe6J3NHhbqPdL8Zt8voshRBNGpVeoH4F9WkDNd9fL5YhfGmZzAtVo+"
        "j4qR6ssX4uH6OhNQlfiBvnxx//FwFsrpSQvZcoPCYcpS3S7m4+cvXjMw2QyzjHTU4nW5W7dbjXqz"
        "ViyUu2B3ZE4xDE9cGqatn1DG80p1+GIRHnfYpMjzuf6z14twb/ng3SMnjx8/sOdEc2hrwxJ+eP3/"
        "4+qeW2lgVLnP/QstkX+0eyXyt3YhaZi38e8mEAc/ab3enVX3oFNEaV2B4Gn7dfXEGP6nzlpqfWDH"
        "YVD7w1abFGRFNRwPJv9dqTQmqqCMCQn/LOIdYO8qX7ar+VyuUG11eynyTDIH1kSLbadiWhWa6PNd"
        "R2Hg++EnwnWI301J434IMgWemmZsVvoawXAqiNJRrcuIfQ+BSanJcgAu8B0JC82VWTgf1ss07YT/"
        "xtPjq89EpiiuKkUCfsg8Ei66O3BNfEtZ1v54ktCW2IOPRArpONy/PdO021y7FRJVZbl6zDrBgNXB"
        "zzP+9fOPteUXzyDa2/oSyh8GF393KK3Lh8nyuK3WCYVh9BFr+WF66lT1Qp00QwzHsiCpHnkMD9bP"
        "5GtyRJ5Sjfaugk/YMsuLVkFlVUIeqyrjuB0uJd/bq45iN/YqU2QYSLeorRwMbSKf/0FquWqv5zeW"
        "QTpwRJ7Dk9SFfKskN0bHIgOvwDwPXryw4wk+pTQSZUL9/tZ5BgWLMXPaYVgwbTSbPsVwBgaGn30h"
        "Ssp4IAJQNVnzoD9VXsf/8z+1PLT3TUeHXr/+Q965zn1gnqdslNpaoBoaJmt+VvL+PjyX7/WGlc59"
        "sUQGy7HV0dG1hodrNQrFam27quA7J4WTlGDpeHgWzy93iL2eK50/Eugh8XbDKhj+Krs7jGCtm3I3"
        "OMasnWRSs2fOT/nm1ezf1x3ctHHNstLG0s39F7jM8I1Zdp7hbLEdqhQX0c9Av2m+Md8Kq9Mu6/GL"
        "aBd+wFjldomFZwXswUZGE242W7dbIoVcbz4QavOTPy2MhEts4aNz1gr2viDLLs9jF+ayjZJR9JLH"
        "ySiLOnikhG9s48YxL8xsDLwc8xg5oKLLahrWwPcP+xjl6EOfQgr5uxUPAedwgjI2cer8BdYrisd/"
        "jun50obqbVsf6aNgTce+P7bKA70WMT6gvuMDwbZ0gtQcUBuscm6Xc+7Gbr7XmWvy5Jdo691pI5KX"
        "H7MuLFVshihYCm/lg91K7VukRABgYglbCKmhGrMW87hJ8NhzOacliSi+o0cHWtT5TIVDc1sFdEFX"
        "uDgayFbQ0HUaCJ3ukJVcwkw5fm7YDVUYoLEvqxXXkUcr0qzMf4bmidOggIK5OKt8pYVI67wgj0EZ"
        "UVnAeyKRzhNRRk85SOwg7DfRy5MZ2Y4rK1poKrIoGfCqKHTnbUSJW6OpxP+mgqmau9SrxTqchOKg"
        "fy/me3GFTt2OShIBImYuQmyYBYynDBX0+WxqOIWQvSCBYh9Lo9ep0UD1mkEYtktijfZSOmM5wAEO"
        "WzsJRrCKVqZhKd0K6VQywSX2LB7YJJjA2549W2+GbUr8uDFnKqmerUpIiNp6S8jzVHXtlNChU5IU"
        "sdccGACcMZvFR4MeNs5lk52j9rRjcr/kOB27Oe0qkZGv3C1nn6ww5+b9e8a3wnBMX2zn/om+oIBJ"
        "xgQMgL463/NYjwAAGJ1vYf12MXVmRqMASxuHvxWQ1AXyHeY8CzPJvf5Ixzjqix6oqAYFJrNNYoU3"
        "YVCExeq6eLAteiHA/gZMzOgDIF6lz/LrnGP5Ce5G56PRHnOXQBgJm4sqDErs7ab+79bV68WdkdLu"
        "leK9u42tvPheShZMdsvrvFKqOxf8rc9UdxaNx4I8KHbjKrAn0p1LZ8huZ39cGkv8azRKrHZ5V7Qt"
        "o/fn9r2DGMBGLQncVWXFHsbu6qQiNqz3Af+V3nRcmuFlVaNe/pDJvDfZCIcqZCjCQ0FbtaNEf8sE"
        "Zuk5O7tWaqmoZGWpbsxrNShEM4HrNQRFJvLCFCm9PjSnTrTBIzUMAbwmXrpIOq7bjqvKdIB6aA2n"
        "hVQG8jy9Hx68aUawcomedi9cQ8gA2av8Q/5FHkOlJEKlV1MTpRXIMxYrGINQbxTEuHEjkslDpE+n"
        "5WQWhlRNyhP1TY8HLnGh/z/vPC/T9tlGXcvnzO6hnFhVucYgCUIvyUgDOYujG6Va3JbW6w07nVaD"
        "h0JsJkH/Omf32mIu30wZ6SKRlQLFUM6ahnplw69ELiPFMWPEREoMYCRq1KJ2qlxg1PPDlWb/bGYq"
        "Cxhk5NeuKOY3OWii/LLxURySWC1ZPdYh/M9rmN6NyTa8ZflBoCscC0gc+KlCEaIWhawEs6tkszkc"
        "8vpCAeoZkxMoVAFExWqVmWaDel3bcUzzNcEBqZAZeELIMP13696gObP4dCxim6w/Kx1uuQDvZ0u4"
        "7lEbScEE+jdbat7tFIRaBjh5qqwT8Y2edmf933AgHzYnkgzSt2Qkk6eErmlahqxYumnwoh0A6Dez"
        "DlNDz9efbmnqqzAlxGUKvQWdlEnX0yow7di68HZh3YQer8ZM4KjBNTS4wxwwTVsHcMUJuXwVDw62"
        "sn+NnmMN1Qy4mJCz5RXkZy+2s397ZwXJcIQyLVbG9ZKEmj6Tzwzw9U9hkxaYlD3ZBXLQqgcVaq+H"
        "/v6jgMw6Rh9kTLFV0vWz+4OBL4/jfL4hSKWpxGf3VKFiJLA0FWl2WExn3iSXDHma8FxaaReCua3r"
        "QuGQF8lGz0akdZxjJF7l2tSikRaEgXC6KgDkRC6BQWnSWc85Ga4LZPXgyf1NAzdQvhnNluv1VriR"
        "m1QtF4s2x4GkRt4+9PvFYq2jy9rvvmTT0VIlk8slIYE1tQ1ZtqApHJmACaNevd9GghhFMS0MJ2LC"
        "uGM2dO3y7yv02fxQRaXLzQNHUo0OqarH9AhhjDw5/kpcRO+0+SCaD0XtcK0oy7MZeyqFTV5sIbPP"
        "+YML0bgQMerGUXhYot1Ouc3S3khmqRBtWBqPoEXtaDRxpsWnnp7yQKS2U7JIAEpBpiqtRBMnApQF"
        "TBcfogicloX7htUrugyPucm+hBQyG9maJrmhj+Ymd/iQ3KcIQfwSxuhrDfAUo+xeISQcbBcv4F2U"
        "ryVnpY0Z1AsY2K0LvczEVEKYnoEBEIICOtvA+8A/NVNrTjstsRwy60qEj8nJQZIGUJbErknnDTwX"
        "bixPb9W6OlZLpNc34ZAZZJNFE+yMd3tpWhnWB6xiGqIuVRVHKK2JDiCyoMzFgiJmF7eSDjldF2No"
        "wqC7a9LyY3rLkScrzNF5/8T5dRji7njpyqmLpPsO0Ju08BwxgRQTpFPn7vQGmnHQ4w91STZIejRZ"
        "LS7e1QTkw6dI241m/1J8I+me6GpvYXonUx2hCtilYxcKZzaZIquV/n5xNPGPUUu+0uEc0TJ17I9t"
        "ewb/hED3t7n8XNrfz37G6R1v3zXzEZr9SYzSs4foiLB58U/yFzLO55yhyrTtQD4+BAc7/h9Dvhc1"
        "J7/j2mn+zOBIrTM+PpVZ1DL4U4vj8okBuq+qkc/rkRWLS69zy67cdZmBeTX/YrHT8ZMO8gOncK1L"
        "z5YvmZPJS1cjVkBspH9ebfwPU/bhhd51RtZ9rn8ZqcGOvw3k2y8Au2nH9VEJFeWhi2rt8I//HzpU"
        "vUX1aAmK6cbSsRLZrRH2/8NOpSgPcj+cx3JUWezQzUL/RqezHzhOUM7m1Z0Sf1xcrwnJmKnwHOJV"
        "K8yLizsLQD5IlNbNLDkW/0OxU9xr2vHCl34UIXkFjQG/S5GkXKXJiYR88A7peJYg4LQ0pDkqdY0K"
        "rKgzy0N7h5R5+f2f9FYweZESh7//e5Y/Arrfd9I6qSU/xa2wx3OdxWedNuu5GqP2XY6ktFsd0pCr"
        "aFR3s+LsLkF+MEXkiNts6n/UL0lh9/I1GmVRT+EKklorgTkjfOrSFYRSZxuZvx8fEyzQYRvK7zIb"
        "gwkTynzBqFmjWzj5RtuTzcmgXaECiPmsrb051rPs0cZ+EBaNLqpGHkw3kdBKDzMh7K7MriZTV8NQ"
        "g0kNOobjTLQl+rxabSISvselNKphCEktn+4AgAymLu5Do+VOwbasUb1iwrWNk1ClwMZDGU+Z9nxc"
        "5p9NtrydiOqIe15vlgKyj4IJQHST7clWt9nWZxhvqqFYQoFFL44PBLCNxguw0TZkddbvVqaoRBkV"
        "Ciyq22prraQwhSy/l7bGGjVWEBnPcQyln2mL3MSiElbhbDIsCrzVKrdizEbK9dRfS+QOH/Kjp5jw"
        "WLofUKFd368NaPoBwEgY6U6SAm7kByYFvqGYSfBxjR/4YBaRSF6vtEkfMamEkEx5a7SnuGgkVOgs"
        "bvAOyIxsqF2yj7CJVchQglWy06irsD7GhQti3hYHc5d7PztyxsnQgu3dtPR9z4Y6UyWRZ0kT6Y6T"
        "VevK5WKxoSgSx5gLZkBu0Roq5foup4QgsFZKWzCedvY7ZHf4VEEqTDkHzOhUpQl9PgiKpQg9WrC8"
        "JE8kl5ZybEY0WwJRurTeG2ulOIZ1xD8vtxjc369TPfAuG5fOTtbiPNJ64BPsfD5fre4KXI9TsDVQ"
        "yVgoCBTmzYgw8P2++6/JQiK4lTARgv7QZD3emI2onuFrZCQ4X8IZ1XJHHEcWqBuw6CzXqO91pCC4"
        "qOxB4bV0UgEMZBA9R9VpR1TWnUDhGQwvtZ07a1nMLxY3OSdSTH0KH+XVQQQueubEesYmVNvYbTQ+"
        "hJy8B7IH/UxbY7pWtXqGBJ/g3zhj2bbri2LWiiia7vQchT4vYUcadxTbgVvbOOjlIQMIRi9Po8SZ"
        "V7RxMkAyS2yXK44T6eYhseebtm87YR64+VJPTQ0DgmGhHTK4ImgvLshcqeZJUy4wxkzxmOPchjAS"
        "+imY90GTLWm8pfpkJpu13hFGaED1FtbWeyvr3rzG8xf2QB+8I9wuyhITAIwBiHQdfGc6nk7XzRIl"
        "gYAqWx8ESHNRsFjHliXlPCcgh/2O05mrt8bisVBcScUok4zxdofvJAMMU5faXG2I4xa8ydq3vMrE"
        "Atg6j7wTMazcCcxki8FLBNBoRSWwqFJEoKYBzXxFr8SX19ixA3WTqtA1O8Z2CIXQlByrgOpOL7Wn"
        "BggMUhZTLQkIjb7GVhuw4FGCHFEmGbO2iUUR2KQv4kRO9rBW/01ZgZ6h+wdo2ChLCVyXLvVI0qLt"
        "6RaWE327wJLAAS8sDpVmaKV6ZYDRk3Vfx5HHrSVwFckcM+p0VjJ0WVNFRlappljTSmar9WcJhCZA"
        "Kw+lhJlwrA39pUfXIjaB+A1aG3I6/58yINh6HwOwPjQOf9lKb1Nqc2qruj9C5G2OWhX+5pZ6v+Er"
        "Y9L/s6U9wADhvmth/3ndX05+9MtnX0coAvgZRsMMIXLdoRWHJVi7DUOSHbzTNmCMDWBsDXMpNq+c"
        "jdkjU6c7CU9XgQlMJYHOS4kb0sldys3QSPneQAuR29nASu8vByu0e4Mh6+u6puocJ0wQq7PJUwG+"
        "iYzLYSkUgAIja0aZxmQqMFLJU5kC9mAeY+vI93aF+VvV83Z2ZJ56PF5AHtSs1DhGFs+lvN0+wMyR"
        "z+S7a1oTie5RfIStzRbz1fk6Yimzp4vdwwjS7hrGU+brreevn02rmcmg9ToFUz27uiM7rJdemrv9"
        "oPuI9k0l2AgHnTUrB4Okp1k+As3oKF+qkRxY3hwN+VKyBA+PnCM6ynv70wHmNWAIJj36ddniHRTU"
        "4K3nl4HHzyAgPBXArSdDQVimb0XMugZQ3CrmK4j592sgEWo700hoEQSb6vPfxQ6ChDHeWCF9/mc9"
        "52wkIFMhu0ev3swnKLr6Vynus3vnViH8D1FQgEwxGFpiF0V9+LJ7nfvPu8MJwisJUeUWZvZt35CU"
        "OdE/te42b/DUnwG+IFhJnnMJw/+gOCzq2Xcagrj36QtKrO4SOxm/DzpK2HrBsPPiav1nwaE0N29H"
        "cCQ1fx/b1O9WAAa+Q0agNnhPruh50Qt44RQoY+E2AreB5XbJBBrQFnSa4Mfqcs2IuEEdXDvA13by"
        "2JwyfF5fMEn7FPF6ObG+RNaRQi2p80GZBBPGhaSdpVt4/u/jR+mRH33kDrAzw9qyih/+zerVWiPe"
        "b/EbTaiywKN+qfCSOZ9sWMO19FToUCkEm8qQkYKeeUQ0RTARXBrn1nLhzhzCNK5XL2+iWOWjOFI0"
        "/aEkK4y+AVWo65woJqmGZTf1vvrgBfA1m3ZjBlHrrCKC5IUlK1ICTNZpwBiF+kbAXdj3QPVMOC6Y"
        "auZq1R+iVdJFssZqI2+zdr06Mmyq9G6SFtjykr7/6sG4Kg3hWL3TvT+m6dbPOIm8j4XkBONFrRuK"
        "mkyDv3KqUug11BOXlEJon89BGbNn79/Sjs4o8FiVgokcTeDkJGNVJylNo1xpZzs8m+TYa7tvKqqD"
        "q+/r223wNWNTqa5xIk7QVzHsVaslbhhRJnztR6pCFhNa4mreLA6VdeBeBPdMbkATdGfPtLoLDxM7"
        "5/Cjm3H1GfhJEy2N4C8BvGItDAC/HmoXUl20VEK7/5dzXDqhSrw6wEmExAQDJiBPtMSJ5Brtuev6"
        "MqmXdBQ2QFkBhUQqxfw6zn44FQZXoXnt+1ZZx0wkc+ItUS1iuvV235oIjapAC96WGVyp1r4VWRmG"
        "lWi6GHsiteFROerbrSDxLWjU5QNcN/Z+v/FqeNuFPTHGVnMnqhtPPpHkG8+9BFVGxa7wgfYwLYWI"
        "mP7obgUccCvtIgvKhT3WpPXj7Wqa5tdwRcHJVitShUGWj5J4CFKFcMJDkKXC0pD+mA8wVpRBBjgg"
        "y0fc/Lu/wCBbPhi3tb4MsDHBceh+mqc2kiPAS+PlFgBsL1YBTi4/7CUPugiWKwESvgYIzDTS0kz8"
        "Uoo1998tW2Lz0xZ+pdGABGQBuSiQgQTtmcH1lsIZLphmVLOg15MKEGKk/qcVVxxkgzN+GEWEfgAE"
        "sbkyvnIAa2zKbEyNZbJXul7/vmQakpijdcUuKAMMZuq4R52qsiFneGBdhL7Ngtpb3kHscbbiEqGY"
        "HDrfApAOKUxEbEKQPyz4hwuiR8OoAKXoE41Rb+R+H6r1Jg6udG4zTDd3pTuM2KsPwTFWMBdjeo1R"
        "VJlUgh3PNHq2ZZWgc6LzJwSEfsNwGJGsk40Nx+gTjGHlRJr2eMKpS7quyFoUWYq4L12muuhzlrbe"
        "8SH1DzZ+wkpjtZwXUQqwpVmxMy7AAJQL6rREEflgup7dGfWy8tFDh46W30yhfl4YCjhSVcPASqWW"
        "YBpD4nLDoMRa1slBndQUXOjvzAn2wygx5BrjYMk6M3+syX1wPwxJzI1aSKlcL0aI4/16xFMUy9L1"
        "Os5y7LDAQc+39tywY79m0h9MTAkV32ixce6gQKNAwbaSjpKGjFU1AMIhiM0fu//v8eoh7cLffzYf"
        "3hIZRR0OZg9QyuSbzqTUPnmQ/mawTJ7bTI0WzbcEfp7MfAiv7f+ustH1c0+Rn5LRJ+a5l7Fxqv5w"
        "ez42qktLsIY+avincAz0oMs5Qh4DjSEhkHd0rlWtuu6fcd6tu+B7kJ8pkjPRK+w1BN0jYLbZ1qIy"
        "fszFFIU9mRx4D9u6NhkpvqDTNtrq7tnwKStflGxnr8xdG2Df0ErKfhDdrE8OsE3b3Kk6L+a6BGLR"
        "sJJygPH03/zndaly22TbSIZLzvZ6ywY0ew/3LrVJsh4usaIDgi+HuiNGNEzzS6UNg66jd5yY10eT"
        "UNMWiwOMg5OCIBGELOnvRT6c4Mv0wHPbNnX9Uvt9dZwEBxd/JOF37ERsVJbN3KujKzk/QQ6M/2V6"
        "/uduo95qt5Nwv5vZhQx0Cb+6GDj8vhmVU53XDg5TY+6Ay9KhBdT7A4erYYNg4NXFmq/2fFTW9aK+"
        "t3+6k4e8Xn/RMm+Si+CX4PH5IWDEauZCMPLpMPrLspfe3/tyff3NnTNX6brnbxydTJ8cyPlHky3P"
        "gW6o7tBP+0CAkO4W2QVglq0UCZ4KEfNEulKm198J6TVbgAQYF4oqvbx2exTix49Xjp469bySTlW/"
        "NqAmBrGPhHX8PH1mBGntxsV+vyxFYIzVJIzu5CnDl14K0fS6ZsEIg2VXEs+NBDGfHlCACo/AERc/"
        "5JuD5OvEp23+KkUu7dqGocchjYboY+nvUo3GDfMsMtLrlyReE7RFg+PWIinoAFMRWZ+FrTIek5Ym"
        "pp10gkewnayjBalrjVWiuXVpTh6PbaVxQMN4zo6uVYfDDROabjyulJwkjs09rFKHoMCWNrpl+WkC"
        "EwIINqkGCoz7OQwzkp3HidnCxTSWotrWBwE0dzcPPvAYXqgYq6uAMKGsGVqG6JBgXMmOeZtu+W5a"
        "DNTfs4JuerTdjqTNqMqs8wjAyORmu58eArI+t0GyArNb47W+a0WKmm0bssMjsy+o0HYUaUEtSTzf"
        "D33dGA2TSEJcDG0YzEU3yHw4aILqpp8firFIFPjN3J35FBMCd52Z4VQSd2B4CygZDFpbOv2VSpSf"
        "aXZLknN/8L/A7uu0KSKYBwuutvUjnmHGmTvrURoqimHrJcHcqVNiqF494mgNd6adWR1CQ+WZHsW9"
        "YEGFCyWlXrA6DDFzuW5Zmf5NTFXtvo3B9vNhPwxHmzvtKA0O2f77d8r51tjOQQSjoG0ZDRMxLp1Y"
        "qC0e4jbtSM6I0QRCxOSgsn82QN96fDC1j/avqSOGICQaQMysmAUd3mEeiTChdBv6uh/A+OZ4aK5d"
        "m45fpoDRsDVml/t31e6lXFr8FX9xvcGguhXmvSlu0wuwWK2Km+1OpyfFrhb1YTbb81xdH4ijfomK"
        "3e/9U9cIyMNmTXN3ojumpID+ZawpGgwGYtb/0KRU8qAppkwHhMmCsNDpgsuiYtgRgyYIksaZUs7J"
        "LTEHI5HJUCIPIA2FbKNZxrItwqtlP560Xr5+7kO47dOeHVS95/rLwzlioXS24fVzf0vvxTr8WZDt"
        "yJAwmcqeXdNI+Eiqt6cWlceLji4f4feDPCkaDZ2PX+FJP4cslHmcxztasN1rhZhoH/M3+GYaHWRA"
        "huOOk7ceVmBVIlpg11OM1l2n7xm5/HG1Xc7wfLPpvWmAgSoN6h0XYonW4jwlf9BrpXcbE2gbTSkb"
        "rkzTQ+EVc9SDlOcBgJ0sCtrsgfh0FPbQ6hYx90MvX8yt0ajR8H6FoB6NZbLrHcCE1UMXgWNxWWRZ"
        "WUY2AgsSytgB7HqZXDRrgIQb8wqAEXcf/KVfqi5Ez1k+9/8Mwmp33LnfX4bLnQ8BzPTVKGp9pKfy"
        "9fQQKR5nYOagIzpMbp9H+ws80n3XCb28Ju79uLESNZ72k42OtDIG29TaM3Byf9U9ifdn4E6fLveX"
        "B53luV3BHmLE6rdhe3FqTDT06C9/tBswCVPD8BzBF4xJ97vuFuFq54MjV/7CpzzYX2i2sfk0/+08"
        "Xm7hOAyi9useMpeGy1vbw+sQcj9nNF9fAWGH4BaohBqC9oTO32IwBrYJ9P3+4Y/wk33pCK/qKzDv"
        "AEYs7M+Av2Z70/5SvEBDqO+jEFDtX+Xrx98++/GX6AR7ZiPWqb8AtQR08wcdzMBJ6mdjIJLvy+2T"
        "4XryOVcYrILG952LbimGZT5f4Jv6HBWhK3C7JpCSeI2gZ1GKyeOr9DgIh5tPZSXp182KbzIAlKcy"
        "DJX2MuQVGBXDYWrJCt9vo88sV8H52LcfUemgS04wV07KcK1jKgYo7JMDCqHcH5IgGAiR8hFcku0P"
        "z0682J59X6e2c/tXvFklyGgmHhjXj7+qW4LFA+n55Ki0E9SL5TacReBs+PC+/qjv9NSQg3WS05cu"
        "tf+qdqJJo9lQwrLpvbhMeAC0Mf5LrVc9nkqvY/b6ocn/RDqahybVMf13cm8jyXCD8bX0H6Ecl2k8"
        "0p9ovnZcG0VSXMQEDdTAdJnhyU+yEwEOQu9LjcZEWnOG/Uw1yys0THFjwBH6UEG6l6KhOwpShlYq"
        "HaEC1mbTQ85ZKidmDQ2jzqMR99/Xk+xkvXCXQ/JX/sd81X00RVyJ4N1Zi+wsXlVakDTcAWP8HEtW"
        "kGyVh1z6qRyBhTQuq9nktdsVEMXUgzFCsRpVO6rMWpriqDFoCEHyroQex708ErHf9U3pWyJgOZ/0"
        "EAwVaZFKa69AjjVNoAFjqrUWQ1FbsmubJoLN4YMdrsuXfdLTtGaK1Ac0vZPhmZOwPUdKskwAAxhB"
        "Bzfp4+5jq7YTJ6hxhUQ37Lmz7Vpgmqcbnt1XOjTVdRZoBC7BpXDNpOvH0zzFcAwqvAar2EEYuGxb"
        "lczEot5cPEZed7xW3l8JJSFBBC08HTdmXaT2cFHpDeKEVIIxYaPn9sryMR9cq/ESLQUcj0sum2kJ"
        "KU99xOKsN6G+W9okIDSrhZkPOYNaH8OQh7r1f+8MFsS+1x3VGIeivzdaE3ge0T+stynZ2G7jpt5o"
        "1xFcKtvLA+XSpXYrgxrV79a6uDpkK1UMM82jj6Gug9UTETingcECTJQX4ShV5Natw77nXlcXGzSF"
        "1CbBsODoQ63zdhRFYYgYk0IblwlAmUwU/y3KZYaG99wi8AU/ZsuFHB0Hx3troRC6lzNGzw0ooQGK"
        "PpXa+s4YeF3LBSKkWnL0uXCMCYh2tIigGaaHi68Ed+hsRNP6AJUc1ijlFSdCPF3tEbVLgzJ37gkY"
        "xneullHvoeA3Qv1XGhebKbfAn6yEGfhcBJhp0uBgNFNrEtKJQqE3zwkf0ZEfnl//3r5+iM9VHM5f"
        "v7+fRCk3M2nGcBgMhVXJN/obE8As8G0k8irKyyoCFY1bXWfmIo+1tFQY5a9EhfnFNbUV/W5wwdqW"
        "PcIBaDywg1XuS4zNFY40EWO2lUHeKz1Af64ShnFSNKPEJ0lKJBH0C55Gf9x9L+5UBCUoB6lDRILS"
        "eLKib7aq1cc4ioIysTBxnTD/vJ6g6XTklvskFVT2tCyX33zz6VNR3LRAO6sAGpK1vSCM4lv5NUGG"
        "y3ASTg9bFyPRiGwaew41Hw+aJys09MSuFUwBZoip0nV7wQ3WCboYV1n/xUbmN1ydQJmbdjxWQsno"
        "a9Jr+wsEu4e7rZ2Bi0w8OkDNHYdZ7S1Gg16V6BacTzQHXfSRShdRsGYrWtnerJxSDRjGrj8bjKiX"
        "8MgkdyKgXHH80WLAMecEvTyD88u2IUvifsQzooZ4biwysYXO+Y/wJl46DNFQkrhm0Mtrn2Ar09Sy"
        "b0ju8jO6otzGvGDlVzgasZyUK5aZyOVLFZQ+TiaJh1zHhEF6T1mBXAf58sZJqlvQl9BXIU27diFo"
        "XVimPXhJlVPENRiAhcNSm1CK/oWFYtiQTkjRjMIo6FQu2ja7kGs35VK87xohaoCsUc02tJPOObLj"
        "gHricfq5a9b1lCXxYOjxl8UsrGxQFjQNN1Q6ss9fG9+2jUFjG9JUKNNsnVLeiRsnREsASLs4FCVG"
        "NcqxGijOfNx8FUc6OF8/ASdPNDkwvGHrzoG5RTY2O9Gn6AHbKyDUnUiIV6iWbkuNw3ckfKz8USqR"
        "TcIjaDkIJvTVBRQTjqAShSw+BHehFiBU0FK4lqDGRIh1yCT5GqubZs7aZDUde5DuS4bkpReqKgrC"
        "MsreNFz17HL7HTcTw6yNjfFft9qNiihQEQs4s2xlsPfgte766JHZ3KQpnsr5VMgymvBv7pM3Xg0p"
        "Sg2PJxhIo+ykQDCZPAG1mN14LoqoIY6YBoJ8xB/rd3kK/i5Di15Vbifabrvkf91O+9+wc/9/TB5+"
        "nNo9INkvo593YGOlo+Z1IJAICN+QN07Z11vOl9LnG1vx/697PqvrAQIvM0MD/Gr6omm9Xt7Uy+6m"
        "OusmIR9yY5rktkgXkwTcWryBrtPR+O7jUei6MCaduyaug5R3r8pWbMmEL0PWDTdKYs1mQRopoXCJ"
        "5/MIwA8KbIdo2l6AomwK9QWmAAvHd7nv1b6QsjNzCKgxl++hqdNrYAEr1009kaB+PNGAPpOzpJdr"
        "U0XH+pZ2FpwbnZk7H/fPfksh+iSBGgA2J9ow2j/tm5dYM5+4oiHIjmZunSRqBlzCLYGtmiCwP4hA"
        "HIMPZpHtvddt9QU2iGrcjqkSPZMHAo0FDJbrz8m0ZU0mtkTiqABP8NPrpGwNf6ZcIH+PPeIInyWr"
        "2h9j72pUEM5srMBQlBMFfKFdmojqV1L37r6pi0G4N5Wb6c3nl7UyW9vhUGgN9wu2ymcdRbnQ/GP5"
        "neIhIk5ccohfWPXia8JZsjpNfoPnZ1HqmnL7kOT/qUb57DPQ/qCEfBEo1rhDBd5sxH3z4qIN++UB"
        "cPDRSgznKyu43zMA6Jf7p6fqSoOOiPtRo8J7azrdQ+8mHgNDQv8zzAXoY+VGkivOVxhGth1dVnlZ"
        "Row/FY3NnKGdDK9ISqndNc02R0RiQ+EI98iBmNIYYp0Ykn5aR7wz1Ce7BuImOxPeFtJ95iE9Q1eK"
        "5XLnI3/kg5ZM3Ki9a/Dbm6WZanwPEMUiekGbhOCFDQkd65VRnOUCoUUE3TAQKinBcc/3rwVMuZKM"
        "Dcz+cDEpAw4QRt8OjG0meH5T1CTqG6pxNrGTIBgNAxzBK+Hw2qMK4yZSYkaukc+UC01OIuI9pEpU"
        "9VAJAG9SYCR+AzSsEGYrQL4ZT4fg4yXEh49HsNxAsI+WL9l3+z+bzVdyj02H/O1Sae5zJhuYuKBl"
        "wjjufvZpI7SimgsQuiaNoNPnklZwY0+bhI/1hpoC30OILmrk0G8SQbhYUW590FNEBUEdM00d9lFh"
        "JjgIOTEhGKdy5JaZ6QKWpHbAmCZqMbNzSwlTBqdaHGcN7VmRDUdeeDZz6Ga7mPDE/NxsorWYOVyx"
        "QY125qIitMR9w+E5mltzvBrnWzI3k7yoAHpsnG/IXrXNvziwqNXedE7gqXYf+Z8WF/k7o+lFZpPz"
        "nN7gzKweiHEF//F3sfX/2fdrRf+C1qAKSQagMZocMNxq6XXy9cxKdNcUXnyNO5zmrUa8mclKxcEH"
        "bc7SGaht4B4+QEt0RluXwNH/BcEhOPxPdFjBk/Qv8bQgptT3kT16g2fuqWDry7kj8ns3O3yrPAKW"
        "4QfAz5MTKXVip2L20TCfKLmrXZSn4fsHtVa1ODmE5zquKruDi630YlEXe1mAD+7pNYBy0VsBAdNx"
        "Xxa/DTxNrzd/gGgRXODndS8DDDcTuChgKgXDQ0A5LuQNSEOFPTISjOl+AICCMcyFiSBiCYexGsl6"
        "j6Suw6hyJpGOweENl4c2JEWl9bkuPAw0AzJQPqQjvvgsmwZZBUADjiAIyBouTw5qIYmxECXxPpZ/"
        "sTcJ8qF0bPWCrwBlXcIM+VAHZXrijHPNITf0yj/794NuwWd4gP9wMo530PmmuOakEyYlx9q78mTN"
        "UQeD3cvcV1VzYelaVAJ/WUAwTiyA5wfQlVW17iy9F5WAIGbH+Ul5zJ9/7ppECIDh/IBuvVV6MfY3"
        "bIR4BYAP/83tBgA+OhgfPIxPkaEzhADIgQGAAL0v36zetin8fydGLO5HsWbbTHx1FtRW4L+kd31U"
        "1n+DcOx4F99DB3Y1PlaeN1gY62HPoqA5vYC/Cj/WTUjqoIM14MMn4/4aZBAuLOyK1woCe8iQxnBF"
        "W9af+QaYdRuvbVkJ3o/k2Q4Ith5CXxfcdT0ZxDEtDSIIY+JtlB9HiZGD/7GtJqKikL+N6CFbOsHl"
        "xeH/hcU2Nxnhw2Ht8aklpIpPiY1itivvvctFrsusMA6gFMX0yVPf/3RzUdQoUmKFZB5sOLdgUPYB"
        "hInA+wpuR19gVIBULLMmFbInYVuLuEjNQpapiCoeXdkpF+iHNOWAv2ZqQ0MLkSFVJWDIUAR60IAc"
        "tGCFaIjaWZUqsIMeIkABkaYChta6ROOUPBub6XmubAsioiF3QXr81PVVjrOkJaQgWFU4pPE7kkpN"
        "NpORxYjLAyMqAFQcrw9NGf+QJtNR+wJzsmhaSE8qipZ3AP+uWf88eCdJ+Xke4zoVg2uBKQFcrU0Z"
        "Is6HnS8A7OV+2xi3ji2DvlzI6tvngmnnz6hY8ExvvHWTudTW+FDY5DETcM6NlYJjnGNE3uFcGoyX"
        "hNc9jJXWUz3S/8M2s4yP+DMXvXUk8ep63vPtfz1cQIsQeR0prXAsQWs0a57J+o4HFoZ34B1Yq+0b"
        "cFHkPI1QnwRoeK2kBsqCyrq3NJAuEEABBwA3D5YfghDUpxAM2d6EELhqUwhJZHWEULCqJIRGW5E3"
        "JmPI/zcHARD1ZwgCeL0MwQCrxyEEoOZiCAnwOlGDkhCH0N60L4QBlKwDbNNgCAdCMh3wTT0hAhCl"
        "JEQE2kSGSEASYogMFJ6HgoDMsRAFlYUseDutoRA0ElnodkQhOkRoGsua8Bq7/mABf8hMc6YanK1O"
        "R5psWrNQJZAe2nD9wI9Net8RWYPqdUIZYp7am5pqmtl47H2ulNCX132iIyJI0FPnD6ckyKmDmo7h"
        "1bpp4po22JiwfdDKyUYhWmNoaKMU38sd2no0Xsq2PC+ilU3rzbXhKKoncRPrBScRb+GpZo3mmj3e"
        "0XPaP/U0gjbYPpEMKx6orLDyimolNywmke+esYp6EMT3eexV085qaeaPl9GMJHNRMdagMgEa1e97"
        "8szSC+UbyGasKnvw+iqLlp0PmWN91bDTxlxpw9RBtOiu6ubpqg7uROibd93QWgTV7psZd627bpy2"
        "S9+zEx/LW9Dcmx5PGgxPD8c0eL4wEobB94HBeRW2q7TDXFIyAXK/UqhywUWXKKmoaVx2xVXXXrv9"
        "vY9STee6G2rcMs9Ou+j9zvBC7h/ObT+o9SMLqxixfmMLAkJCKOB6Afe51GvWZBW3RC08XvNCmnxt"
        "j5IkWQqfO9q0Gxs0GCM1GJAmnV+GDpk6jdOty2rj7ZblD9ly5PpGnnwT9Og10QgFChV544jiYCHc"
        "/9vAhZMgMjjhpOVWCH3NePkV3X+tZuMkCKIoWCEKFVVhookuBqDvCv4JK7U0CpdWEQx5570PggXB"
        "xbMVkrVE1jhtKhJoQsQnUlEQIFKiTBw7SnTssZfTGWfts98BB222xTHHocCDkF4GGRXNJEdhZGKy"
        "gZgh89afDhEQ4lug3DqOWMDKqhjEcEwzxQzTzdSfWNko9SpxipddDjmVIJfcSpRHXiUxW4JZ7nrk"
        "nvseJ1kp8ilVaUqXXxnKVJaylaNc5SlfI1SgQhWpWORoOYiupT/W3VXP1NSmqSJxoapqc1u322RW"
        "Z0XBPWIXXsgJzrkxQlAs6H5W1f9siTjh5We9kb66bLxCvdnX0FK/3V/JyfZon5g6NwtkmN13mIau"
        "E/aTlOHywDfudefKfGCcHD0u3+l09JQcEIhn8iYgnpPGqAPD3R+6FEJ3ESWQEMYZIjLcRIyI6iER"
        "iOQkkVwRiSATOiMCQQkEQQYRgRiBgKCTAiICgUCMPuhlCBmOm9AUdtf/gKa27sT4XtMUUdheQA83"
        "yuSmPQQtfYiKpkx4kcrtcyzDssuudKb8ZagvMJTY34ZqWeaT+YkbvREYcXiGMOJwj6D8bUiSFG6A"
        "IaGzUq5FeFvfpn731hNKp9Ozrvt7IbPr2aNpT6npw5ReR/jPD01z4mpBpJXneqbtYUGylI5p8bWX"
        "Ri+b0a7P749emIx8kWfEwadlaT0fU0b3++uvzJIoev6PgCnjzFjylcYh1F9c7aElq2pNad3tSUO5"
        "Eo1O6Dk7+z96yONYf00yrFn6pS//vD1kjqAEpuDx+ZArnkK0YPiXMhkYAAA="
    ),
    "/fonts/caveat.woff2": (
        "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"
        "OBcAAAA="
    ),
    "/fonts/newsreader.woff2": (
        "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"
    ),
    "/fonts/special-elite.woff2": (
        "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"
        "AA=="
    ),
}

# Real photographs (Pexels License, free to use, no credit
# needed on the page; credits kept in photos/CREDITS.md),
# resized to WebP and
# embedded like the fonts so the Sprite stays one stdlib file and
# nothing is hotlinked. Served at /photos/<name>.webp.
PHOTO_B64 = {
    "/photos/mum-alert.webp": (
        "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"
        "OPeIUV5D+a0wIsPNDnjBFP3oVbx9mgAAAA=="
    ),
    "/photos/mum-sofa.webp": (
        "UklGRtRqAABXRUJQVlA4IMhqAADwXgOdASpMBLACPpFInkulpC0xo5K6EjASCWlu9KhWvtPwPfWP"
        "9s5kyVSve5PzjL9lb6XHZ5Jk6HQkjOit0PJ1fyH/M//Xiz+c/nv/X/c+z//pOJedL/t8h/13/a8k"
        "3qWyvvKMannMR+bJf+V5+THkGzfAIwSUnQnY6blrCL4dY9dOhOx03IzCT106FJSvTchTMzMzMzMz"
        "NkcW8R9W7UCx0IDbl/iNB/LDL88slLlDA+I4hzuGx3lPkKZmZmZmZmZmZrFYEADNUJofAAbYJgAu"
        "LXPLJXyEZmcyTEBh4Wyg8gGDsPmbobdjpuQpmZmZmZmZmZmisLsYLF1fybpcRIL+SxKVivaTsbtB"
        "iRtM1IVGkC9CZUN2nwnQnY6bkKZmZmZmbKDUZ2LBsG1akAtVMtOCFXCmEhODm5mcKBqllfVyTCPD"
        "Gekw+2I79ymAZPXToTsdNyFMzNJdgJrkpAocuFDrzh2OSMB70Ks7X15qMAe316303j/NKmmA5ddA"
        "qEBrOLyIbrYQsL+eJ7yEZOYyUUBfLpzB+5yijn7kIAUyBBNBnZwobUbYJPXToTsdQMPKpua7iQWU"
        "N86fxFPwwMIKAZ3Vve9LdzfpK/bXLi4oMeY2k/SVU5292v5eS9+Qgew5WOdVsJCseM6IiqaSkxqE"
        "DnbzWl3ot8qPR8dxRuw5Dwla1mD/KmpAh66dCdjpuQpmZkCRvh6fbUGkljGdCSz5rrl8rKRWmfiP"
        "wAoRHjIGoLJX87aq6qxTCMsA3yu/jNKMLUaRilYzSmAxhvvJ9c6C9mC9Ic1kqnDt8GSxkuV7G0DK"
        "GwapmMfIRU8eYxmBiv+hPmf9x6mqgh6tGkxSmyCUu3GS+/26x8hUm7qDlwobUbYJPXTp5HnrWWIl"
        "+XLtZbmxsn9rQRADLrvsHMFmIIuQ81DDQFhN8qX5FbKVdQTFMX4R+lH5ggXcC3s+NzEvjwM+hO4m"
        "G/aehzP5oZDqNmCDkklUHD3hwbUtAQERh1ZMo2QL2mh0hrAWT9Lms5zUv8QedNd7/FAKjQHUuuUH"
        "LhQ2o2wSeu0ZV9Ho5Comt3MsBmgb2HaJ8rNfs6iu9mjg/TQm2EKK1xKi2L8E0RC1VTyLX3qUUVhf"
        "/vkCcZe/oagX9u5mHmwcSeU6Hobr7/NPDMrY00eBz4Z84j14c7awDI0w40MUunSAbJXI51zbqzQb"
        "tpFDkI0qKs9QTEX2GcChNUz92E7HgeQpmZmZmZA4SdELpJT0uPjAMoH2jJAjuANkqATLBmqfxpXZ"
        "XF1+Lu2G0w3ANEwdSase6cDyddkXDrjITIWJQtfEuoiN393h6N4iUX8mOP7PDkZEuxAjkVuUaIqg"
        "/gPvUpEF9vPg9NKd6dbThpDGAFwNlR7Z/wDjuBiHVchOri0pRbjfcDhwWO7fHrp0J2Om5CmZmy9h"
        "WBzI5GKsx4uyt4ALPiPeB/lEWYpvCTMmITDslNnDAnKiaf+EKGJyb5RidcizR90vrLFrgL8yAB+Z"
        "ENr+uwZiB80lazoKPUw1u3JtfbSE3goKPnlXi3RzPq8EzHB5g5k6AWCuA26d/URrtQP1Om5CmZmZ"
        "mZmZncnjXCinhuPgrRNOQTobRVkrxTgNJAdnzTMHhdcTQDR8GVdpKIEXdIM22WqcCXsv1Fufz6jL"
        "EOR+TiWpEFPM8YSMQ7EwxFULyvHg2WlAjP2SkTxFJ4xlSpAlC7HKKPcXPILG3UbYJPXToTsdNyFM"
        "2Uom1Hpr2x3TmDX4dO4Tak8BGYPuXbKzqZX5DrusqBf7JdOxfP35PaDvuoOkX8lcMWLGfafqzZBZ"
        "UDwx7FeXIN9QPDF7G81I0z3aNmo/vHuM/vg3LCA9lfKkkmtA++oOrfjrSgzdKBgzbBJ66dCdjpuQ"
        "pmy9B0GvTcqSTfGw79t9jDm+o7za5khNzYGxWSioz5xVlz8z41zwwhMc8cIHHy2N9oeIpRCW02CJ"
        "kQDfxn+TzHeIR+r5UQrHJC+WdBpy6YcnI2izFe9Mo0FAI4yJ0+VHfUZr8uFDajbBJ66dCgGD7Z//"
        "//OuUSMVK73g6/cqTS+rs+iao2wjxmrvayeWJzIJyGckQkpe5juWZRjVg5PW+1ZqRJYeph4iK7wf"
        "/u57bNEW7jTe23iRf1lEXGZ4aJlT+FlsE9PSJ4DZ5hXY9qRrc0V30ThdQ+O06bkKZmZmZmZmsIq8"
        "cSuNm5hGLxbZ56lo6nvXk3uE913zgs2KUhZlvzqQH8wq6mpkytE8QubmNHRlGPorYw0mNsokR38D"
        "4tag66bj2yru+Bs/aWiB/munW+Z6Gt1ee6nToKpF2Hu7/UO9Mt0GIfYfQ438sXYUfC65QcuFDajb"
        "BJ67RsIdMcfEPGKYvK2stXlApguvrEty53Q0Aal09b0tqjmOepnRPBA9ZlmvkGynMfQJjuLxN0ao"
        "O11xIgVryKoXH2s6iIuvR/3HkBb/dn3R9z8NTmIc6eBh1nky82otStU1AdOhoVrJPXToTsdNyFM0"
        "p8Wrpj3YZo/heqJFWytY6KdmeZISA7cgeLJ5nMJCihpgu9F82t7+SaAHzfJg8cIpGvJpHNjx9+iN"
        "Ygg+xHRTnQYY7I38PVJEqnw3ehxFyUY8yJyN9ZiYWNudmxHNB2fi4nder65TQc0QU8NVtq7e5U6E"
        "7HTchTMzMzNJm+0tO7CEFOW6mQA4d0wt3yhro+0gohTDgJs4/Wj77XBZu0/sg+AxgP16PU7GCznA"
        "PlPOjAMRXLPxFnzqeO/RuXOTK+RzUY+7tUTWY/JNKTkrWWt9VeDvA6pYZEdVnteinrtfk3BUrIxe"
        "92obUbYJPQ/aW7Fbl1JikV1t5HjpyPehi5uPz+LkqwsrKKc9l8dgjVrg6Bv1fQxoYCfRbty6kE20"
        "1tNhNAp3C2Ok0+n+oXY9vO7/1KnnpVijWzBdOlwnCI9mKDDdBs3qqG2NakVqbuRn0muj63+WL8VN"
        "tNzrXpwHfbz/o8AycSNGfjjJVUoquBRlIldTxPdlnFjDvm6NuLyCjbkwjUlpb5aWvcDWnGxoLRkT"
        "EXBO8K5amaPqBAe67ZgFDF0vq/O4qjdAh/299a+0MPjl7Q+uyuyJ1iFW3UUDcf0MW/9fQXVsM9XU"
        "FVI8vNjoNqzLEcwV7ZwxjV3nFgsCVgQp9g3i0Q1T7J4v9bpGMZA0So2ysV+NOe5r6D4IauzfeU9p"
        "h1Y7iOSVn6Br4DUa9x8XtajnFwdbWTca87AtjcIQg6Q010GfP4VBNu2VTP+Kx6oa8AFzi8vnBO31"
        "FuqvRUEowES4uEW8sz6IWomzajpM62EDNPyPxojbgxlW+ovnuBsXns8TsYID5fFw7zxOXpRnLObF"
        "sDEQmFVTdkttCwCDQBB8c+w+h5FtL6AgKGH9Y8mmGI5XiUNWoP3/C7eOqAtQpJ8GfzgwGOVFX0qB"
        "J+y8ztxIeBYo7AdTAcuW0/JnlmKn7+juZi40Hd0FDfEp9SK3jjdaetWImgMhiQrCAMXmugMN/2yZ"
        "5mKTi21HSqoPbN+vDVZFEe5AugQcyAWAkHkW8+3WjIn0zNsEkDBdE+NQGgcL78Y3N2cOjdgUEnPF"
        "NnafW49azqzEzt7AuxzSdakMn55HuO1rokppXNBh4OUfCVRbL0NyxPHDhxrZWsGuytprNVdtX+bn"
        "9TUg5cKG1HU3/C68JmKl/vdpGW/44Nt4DLYTCTX7SVJlzJOophHExthX/T1ymWmhVXhDy1bizbzu"
        "S6Zmxsmo1pCRiFi4rlf6NLgmj0+aKmQTd9E9pNDcg5kpL6FxWh3wz/2jrT+rqCOita1DApicgbry"
        "PSaUWGm6mB6xUh3gRyuZ80Ki5awAQ2pJdZ2jOJve1CoF/KotvJkfQl7/mcfNRaLM+jg/LqAi8PVb"
        "JwSeunQImXAGIblhlkNNcg4eZYKhrojEFydwm03MuUmRD8EPs6faC4HSQtIY4YIyyN5oHpTqjNgD"
        "tNE3CkxPb961mHIlWsRz3O/aN1XkealrR2nOT/2R54TcffCLPgGGq2pDmukRUz1/aDx5r9+rdEb6"
        "R1TSQsC0Hv6sfzKPxVkBO6zVEgtmrUyJfSRLCpOxkrdEMOnG0UGHDQtfZKqp6adi0hrTpcgGvqD3"
        "wpygNN7rYJPXUELOUPQev8rqjfFcO1m9Q/R+jpGN6slDKbQo4VfGS0SsZy/dOGOToTBMZVFPZx7O"
        "6yUkxWSNRoajDEhx/LWVDVhZNfJTrQ5iRFfAobh+T8/1MRRF8NlI893HatJYRQYZVhRU/uCEElNi"
        "PQ1WoEccvNo9HNC4zNsO0qkJQ4PBBcD5/gqnWfKOZ5NgUI+13qu/tj4z9DjKVSq7TcezjbWN+Fk6"
        "e1UNqNsmsQfP+5Ogwxh44Ut71RvBv/N/+JKoC01xmOZgTfi8CYkJQCb4qzLpJuJ3lC6j7bUl7rj0"
        "Dx4IjOgiidKSl89glYpLtv2/Zra3myevPvKC8hHF3hn5DiH9lsXnvSFgSiRm7dtxFNYCg6URRfYF"
        "WpbK6hHKz4mttvqNzkA/nXH5HTvu6EDNvbmmcu8yjTrKH+eXLa8yMvmnc5C2ifh9yqwI85p2tJLt"
        "c5o+FVm/kd02FDc9Qifx43488BUOshUBVv7TeDRUlylT4a+XG0STVzQRlnId4pP4YQ8oZWqrzygy"
        "MMzPg3ArqBep56aQmlGJPFaBP9nrgwlJhUmOEOI00n75I0Icer57rXgqera4o6rjg3bF1vodfOOu"
        "aoJ8AXp37umGeiG8Rmq2tiU2pK3a0WIWxwvgIEDmVA7Lh73zZwmf0bDqiIZWy0RbmDRjTzIn1Y65"
        "9VqDLVhCNLCwaJp4WIbnb10QrTlNag25JNQLJLshLCo391DJXmwX3Zh9WpLCYN0aXo1gBgqpJalo"
        "O6stP2BQgM6UVVYGbRFZeOJ2UX+A3Q4UdH/RBiLG24vyVTbunZUw8gMnrzMkzyQVWhTeYJNlKZ3l"
        "vPSFoglBbx2+bCPpBdsPJsWjt4qw7MMvwkAWqb3ZGjKQPOTCFIfsymR2jle6T15PdKRzvRroZr9V"
        "upkD5YAGpt+wEcpyqm28ByfAr0xyMRfjV5KtOoCwkwRF727Os0u8oG7E5YZlQSOOjMZGKwWrWAkJ"
        "PhZ/fmi3P/xhINdgYXi8al5/LGNVUo5nSXk1IbS5B95Mx/1VsgUqcCF6L4kc4fK3zouI4pL5e82h"
        "uvQIEj+LMF+9OLPdTI5tLKO508hXrFlKuhuVcHLZWUZ1CBCE7GMvApZqEcWtPAPAoZd+4zJo4NqV"
        "OoCVWX1e0f64fJA5rm/fZO/nMAULMBoY59J3KoOU1WokLmAwHoduP5U6TMp5SA0qCoRRtc0OhPpO"
        "B6G3Sd4xBhtzXxOaDdDGjmV0d+WAB5+dPwIApk13r011CWoDahl6bdQaW24KWWjzCRf+xC78H6/H"
        "/6OCUpQn23vFr9Wd9qv9HqCA1ooyVSuzB6+r0p2PTwtv/2AaSsUyLwEY3Ek5pgbgCYBNKwkTvvi7"
        "9TMDbDSnNfGKqonoWnkXZdswDZQWx/Q72x43y4VuEletzHsvvJlPjQnrblA1FW27AoPlrfNrVH8f"
        "Td10GUL0kWf1kt4LmEDu6wl7fhWEHOwSoR5UBKT3umO3wisMfrAGFHwuMpsMT6nIDlspfTWXeu3x"
        "333d6bkzy2zkUVcqnicQl/OS4afDC6s/yekEhVoaQLbVv2AsfUITlVhO8etKMt8+ajTRi7+U98uD"
        "G3FbzJdjUCexB2v06w6bPWmXHGjgFq2zgFxceECvuRp7amTSluwsUMrbVaYrdevmeNsWCePsxBK8"
        "+sMM9BEoKeFnf85FZog6bOE8V1hJq5Jt2iSrXC8qTfxQjDS1Zyi1ewoc13uoXzRa2GgtM4Ur4OFY"
        "D5XrBS52+JLc7g1bTQPs0ZsXyx5h2DrETz9z7cupNwohUbPJafTiApf/4CUzPgznb9dzJQU03mZ9"
        "ZA8528wkhubxOv51dlc4uGUP2QsHTS5Zgwmfc5h4+JwRcqaj27K2ZPRQwsMF/51VBIQikDygGlYW"
        "9bdF3TU7kGDr5G+zmqGXTUhhmUFeYMNLwHrBllTv0OjdDCCI0V1FJSxdFT+yWtJDEQyCip1IeKUc"
        "vvg9i9FIE5v1w4m9VIe37scfdIWcJOlq/B438/fHtqdwxU8onQhoCJ/LLaexN9NqdCinSfrxjaQx"
        "Tr4E5FoIz75UZolt4ARPhOKpv6k7ydFVl9GwupnFe66QQjNPnh9vubOtxXDtsGfe6yMW4PYhO7mT"
        "nFwHF/IyeCCiVyf5mh7v6W7og1S20Ej1tz6Ixan8voLJ88dS4+ByXYkTIv5vj6IVGFTHOP2aeYET"
        "EovL/kePnXfPFADGM3Wiy41FS4nS077Hz5kJ7rtJG0sugA8lqVuviR42Mlp5VZrryo1QFoYbbmRF"
        "0QJloC7Uo+bEZlGNu21m5fJMVJK7OCBOKydntNZHhIf0QC7YUCJLGnlNphyKhglAZWBcSDtzJ675"
        "QQzyJ2fj3MIC5vMEoH/MvswKZpiusQqrdF6E3FJ7G3X6yTqhGxoFoxnSPpHirwRDa2yp1y0FOExK"
        "TkZ7ngY/y5DcBYTh2k0iCFEo0MdEqnnO16ztcxnX24YZZbOFu4pw2AA/bZea8fJ32erLIIHzujaR"
        "jSeSSrEhzcJRn3SImvh4u7cC+Cjq1veo3wBRMC3QWhjfqlq+t1QGk1y2oiBGw5vM/s7/HP3Qq6w/"
        "ShP2XMC7IpRZ+qvG0lCFM8xzoUcUXwVPju/GMlywjJhFJpdvcKxNtkHA5K8ZvkojXSZuYv93kaFV"
        "LQdcNNnruCH7jaDRHC8FLcUh1UFoubaaXuVpvALSpdqXgeJH/hSUQANk8hzdfNyd6MB85uvWpU0p"
        "1roHdAmItk2WMVuuTHgyQd72mYb/zY+2gww9x2THBDfjQgx+exXFRRu4Pgw1QFzTbP5a+0Ai63Ff"
        "MGI4Ci8BzkR6HIb5mr/E8XcBpAeOVycrYKB4ukOBunTSfz83PYmZ8qC8tULovWIawghYk/CHVLJp"
        "nUsERpZCOs8QQcPfz2YxKeijAeHooXUhZ8T76ckBFlFinGdWMK6E5Z0172zx9Ju/VeMzBtDIE+xA"
        "7GqF3mcOq3/pRoQWuHzmNBY61vx4DsMWQPyLwwqnlZ2LGX6EHdzLchfpexIVkD541sCVh2EMOcYB"
        "JxRzCb14e7roR6plhdlkLyzvkkw85mH8P8l7IbWm+peaXYeLjh0WnJpKvpX+n0x4BGUybiJwKF9c"
        "M+Y30dMK3Lc83ojg8u+TLw4ocYQoHsgZh/FUYXS/lsMYIslMtuXNSFl+o8A0K/ntVj5RGbe5VO4K"
        "8ZM4WO1pYLvg90heBL93iMvvqqqIBVNztrSFyKUDd/m871Jm/lKj/WotmyawNqa2YVN7evSX06Tb"
        "lkzwF6GGPMbkjpp1+nQJ2fOlt49qz3XBo/tvQ4zIEQVnSlD+xt5lvbkIXEDJP4h0oyVOJPhg3mns"
        "MWVEiCYWotk9z97pfBsXP83gknLJ2pBha13W8Nb2XsyxW2OXgh4YKe4sqUH1+foRUOrX+a07tB72"
        "ouLD4/41tvgSdppc/YGZZQcoripQlnc46QdlWCi2Ym3MzBocYqz6kSYMPwTaZrqgAwsJhZWa/dtO"
        "OYtDR02hpwy9Zew4GLgc3D66uzadpVgNd7eAQ6ask6DSAweyP3SQ6mNxG050gg3drY/enTJqPLnk"
        "3eE8SZbkJZmqVZuGy5+BFkpFDn2qXk6f7pYvKN6HmGkv+56aX5/TR2ueL12KB2DDobDth47HRIUx"
        "irvf+sN0vfNdtLOTm47h05aMsUHq0TxOKspC9pbafmiLDHvU7HF420tQFSk7p6xv5XKwUtFrNswQ"
        "dH5olzRjgR9euvTbkOg58K6xQyiWeQxpqxc6iWsj4WATD4LnusINL5kLza3aaYT8IKzj9QSUqnbo"
        "P+7eqBFyAlhNAmYeYzMXSv0mp2KKVNbwzcsSqFdeBu6+nBSdISnb/0MQBjonsN9OuAVEbcY593s4"
        "iYVIqowIStKXGedLkGXI6krUAT1pphDIv2jbr50w9d2JOwzssQ7aXN5aqFGDe8jmEplow2TKvG66"
        "FDTaeupd/9ztwgJJTvIjniOUDOnpk4xt+eTEeWIWYTGBDb0l0P7opB1LeU/fpimSoHujyRv5H0y1"
        "xD1B+ayFqJdJ8litKWSserKtI7mMi9FbtHym74sff6MGn3pdxNeMAKperjoD00q2nuueyw4KD7Vp"
        "2OuY2zA0vyoyl5+BHzNT91MqxfxfB/nS4WHvn0jU+zeKLnqTrvY799BTaiQ4eYeOibdIAuSLJN3D"
        "EYsaE/Pq9/b3UN3StT1Xo/CbNqh0zdRu53Rc8Tvr29wZ9pFQ+cDzWuQV3ZjSjqOF/TJ7ZfgaA+k6"
        "0WYM0XrylaMTWsPmNtKTYjQMp+o9DdXUaGxMl2zG6rYbeui4d914NDww7zrpopYvg+u2uiSXGFKB"
        "96y12jZPD7LIbKjmasVOWaCwj22x5roRAIA0MLasBqt2YRKuywY+PReePm85+L1mqe2XG/cOF5pT"
        "MWl5/oqVGJk2xK5BDwTx4+hzEy83jFguHjxCPSk6Fa+6ET7kHC79lU1CDzg3zyC2uUNLtMbRyDEu"
        "HmhlZfQ7sYyBDLXXXXowBWeBKHwz1aOE+kI7mfwe0klV7E2ZXNglqdmjbiD/1owRJlsXoyGKt7rp"
        "ZLai5HHeX5/k/5NFTuT4ekl+qWatxsLkyKayBJStTBqB7PRnx8Ljo8y1CCsc6Wz2CLKa/EmAh83e"
        "zc+/KG4Ow0wL2OLXRYlFOP53JDh+LQ2E2vxvMAS/QuMRNScGrh7+W0GFl9i7w8pmZDQq26Tuvsv6"
        "J67ACjDGY2cJHqPDuKOD9Sr4TUd7VHcd9YxwLTGkmsaJd9SQFMYkJU60grKZnJpzU1AegqvIJJAM"
        "JnVX8pByAjAloPMvS7evjdChJj9ITj6m0r5oOfmKdtcofesMk6wndXJVYJ5215XJHmPPbvoQ7RaX"
        "q+ILKaGaeGlgiM4v4sM40zAtasBiJ0oT9luiVqMTZ2HdfyWrGxPOV20Y7ZIBoNvDdJSrTiQVQbWA"
        "9aarKVOJfnqng5jTiTrPWCxyIilOjjrHUJ7hrEiencNCHqp3kbiMq0dNL7oLy8iFmTBJU5n62bCZ"
        "tFrJTqe+BfgabRLaiVxMn52lTqVp9Mb8NlEbNCO/8sKmKDUv9em4RnNtFQNmXYtt4XWN4dW0Chpj"
        "hG8F56o6bQjEvDALnQ5HSYj6K0gPMZwF5RZ6y+Ev+1nDJgAA/r6MHEjf6Tdd1qFvg+9oBxoGAbpH"
        "Rbro2t2eYoG9TZ26g/Tm6q14LTNyjB3WxCCMZwEFhoLhDADZgMBlX93yRn7lUeZuq5FMcYHgCxHp"
        "w4wMkKp+qH1cWGfIabjU0kgU3gAr2cijC/fuqgGcjyucwCfxfRf8HPy8ICtZzmSzEEAAyur3Prff"
        "KcPfMtxGsSltOpVgmZs10s5sAVshjE0aANdE4gwI60r6CfhUXcAPDepyDWvv3HOqYn4QAAAAAAQ0"
        "zUR0ZrPNJcJVOf5M8TQOHsAVY/EJYF/L+eqoYFlRzDlh97DpZWInfdgAAAAq0Q0AFohkRpegD/0P"
        "WKVKdywXsHBgCFDsQVZ/zhAKytURrtXv9DssQtSnIcHeN3JRnmcnDq5TQAAALtoMPVsSugAIOgEY"
        "cTdZiD52hFxME7WqR02BDIYVeXvcYiD0DXOMkktQnmjDOeMPKdLz7FnkEWCBWOwIxdyAAAABQZat"
        "kADj8jwddOBMofeeVgcmQzHPnH2GkBfVAoqUi3bOX9eZN7dSaxjZ8RXpEBjexXlW5kAh1Y2eM0sJ"
        "1DqOsdDGRVukLqrtUK+SlcnvnN+rLzroV9Ykai04Qjnd2Xm3rO9RQ/K389AmA4uAqDx+WNj/B6qY"
        "w2GGyJ778MlB2x6IBS9Ti07Ql2jo31r3snbX9nDbfa244wFnRLwibIi98HRWD/hIS1eNNm0XhKjt"
        "5fNwIURCq0sNGzbgJHONp5AAAQ1xRI8oqc3ac/hGvGfkcMTlI42mjlgwAPBQ6GLYAO7n7ffEYeCL"
        "FPQwJzCYtGic62Frrb55PhdWpBYFmVgvTc7FT2DbEoZ8cbjdb8RkRuVbmwwHSYXN7/FuMi7ghvqA"
        "+dIveJfx6wsUPzla1CQ4mW6Sxm+7XfEgoRKnNwjgQ1BJ5C4YrxN2ZueXr9cQ+eF5GcUpEWJA917R"
        "YswNRcqb36gjDT1ch9J8c6zylYrDuLF0ApEMuKMbjQ1yu2HssHhDA7znkwIM4OI0Xo5K8Qe5iWN6"
        "intrwqzxNLE5mDHQtmJU2PjKY2PFFKK3PfuKqxVdf17Da54nlLIgjyqxOicrP+/wBNz8xxzDsZpT"
        "IKsHgYqVcni+VsKTNc223KdWqvB07B/o7PBdXSggQ/WTJFFRSrjLhC1i+pfzTarArmGojL678Dri"
        "WbguIHICVYpTTUx5RlMWd2EM7h/gUaoYn9vQ9kUEvwVjcJSHFEmJ+2NMnrxWjlMh+2GMQoCkNTpD"
        "FwzNnjRAOL6OZUC/23ZmohK+1x3UwqNw4NEckGflAmtQgJXfXnwq4aReRIFBTzs0Re/VECz1nRJT"
        "UmN2NY0p5CrylePdV9bzso5Vy7DWaAmwZUCBTR/ONCft3u1tf1nHC8v6hV+sTNrwzlJtZDwtNJiO"
        "AEn1qGgAADUysFtyFqwhRGq7qeAKgAmqMxeHxmpkVQ3dZklI+wEowPnbjeKxiLYLOzIwa0x5+PIH"
        "f6OL0uLThaoIa2qPg9PiKPUDRER2wQLVDBYXmoapWlSOefwxhePqikkBUcUds72kQp/jJB3oQSzn"
        "ihiwdtwndqHaU8Q6c4CAfUqcdvLXRUe1+SsO6VQR5kqaUzmoybsSSqXdCjkBsL3Zosq/KMNLCfDr"
        "ISrMLCPdpvLMRCNOQa2t8JKQ4ZZDYKqx1zgleIonlUc52c03EzViEYcC0ClJ+d8naQNWmWDgOZXE"
        "vKW6KFVlpG9nMjAyap5jvQmJypirX08PH7LNb6Exd1Bh4gwAFvCXX9NoJoy/GTVQU9yihdgh3Ef0"
        "oFqvlH1qL1aMtuoPG0JWEj8dt22Br7OBd26q3ZWPrhBF6ih43Q50UKSEQxZm5rUEVzpMzfvQIQNk"
        "ENg5sAUoQ9xwSG8+nUJ5T5lpbamrkWrb7ZEt0mqvs8WCFdwLURNVChs5g3BcOTJ+Xq7Z1Fajzs1V"
        "sO3fWDid0lI5Ir7APtHb104nWXBahDtmyGJ/u3jSXFa7QkdeCsfzzpEHH4ecbapTWbJyDzKvNUdC"
        "Dl3fGasJ3zOWguYt344phdq8TIvZBgv8Pcz86gCqWh6uZ+570QKKwMhtLinYaN92QAAAtoHU3Wd3"
        "AdYwgCZZR2QQh4thydxqCNw8iR1+dfqdnzeQvIMRlJl9/AdgziAYpsOHjM1ZqwhPdNcxavadB9og"
        "9dD0ferRd7OFmzXS5srdOBdLO3IbR40ekbQk3KjYVBDQytPeJYy2QxguBeHlPFUx8egTTFLDTge1"
        "A+VuxfiWbu7iEnUhRLj4DIkxDSa2t3xkGV3ulG/RsLiQqkhOtZnqskZ354ySGGfcPv/uFiH/gGjN"
        "zSfw2+SDoLZ4O9OlV6lIgVVy6ptVY2WIgaZWcXVS0iksUCyPKELKrtkUvNSOsF9ddkW8CKk9qc1M"
        "P2y0dxw0lSGJxxaENLI/FRKvsvTTsA+0VCez0tDJgIldX6zmKB/gUTXznplAEVGYoqHtO3Iqkqup"
        "jUAmG2i1EHTvHZDXTs5bWqDySV5iSjJn17WEmXDSouRdHXHNTBvaTtE5timDFxbEX4EY8pWRdQ1S"
        "Oo8uG+9aiRLQnNvH353KBCeBY3WIyvEExg2Y2EmNN3wDKk93qJLpJT6vyOtgYE3ccgpikNILurym"
        "LwIM4hPzYURxVjkNm6n3yT7ADLn9Y8lIzgNaOTMWFDnXySJxwD3kkra0cuWEV1C1L9g67ZnHrrF7"
        "eukWrrGE7j/9jmXcTo+0iHkNVSGinoltnFx2AAhmAAAACb0w5wAAABCKH+MrFraHONQz+jNJlOUK"
        "06AoqimWIKfI+MQ5RggetStGSSfY6ZMMt9DIgLMKtFMijE43XZOBsEJwtMe9SNivyy5Xab9odpgF"
        "BamzxTx7KMAYtBfLnfcP691YQkTnnTimAp4izX+PSazaElGsJ09TIcI6yUVBMVyFGx+MYlqN2bnP"
        "kwRFv97l4I0pHwM0p0YSbCt9eHpN/b/wiBi16wXtV3GgblZtQkw7jF9/H/I2Gk4DXOlxEG1rR06g"
        "pDAERksLYMh3Vayjmnu4uR3QYfjt7TNMYsTNjTNrVhXZiYIcrcHn/eQWvLCjyhon/m7dVWthvI/s"
        "aNw36+t7JLnGrO9GkpY43auSFaE1XeacMHXLzpJcCd03KbojhlYCILgX6X5kIMAJ3ghyfW1Z3627"
        "s7OlF5F75SFqnwpRhD7uJsNFktSYo5yogB7R4Z5QbAkqE1H7vl+qHMG+z+WkLBsNd1cvTHbtYTXs"
        "+LNGrfaqlpwYXFUCPyH6e6n37l6eTSMETYA9nnJb+SmKeJ29YHacGaIqt8RePCrQYqbZuvW+O8fD"
        "7/pgOyomZTQvu+bw0LwAE4jEo4AAANtf13MkAbcx2VcYSyKjVPrbWLdnZ/Spuab+abQNgl5O1ssn"
        "ws6KhfntK5NCksoo/55k5wSNscx2wRiScg+T+FJ0mXvpSTLh6u+huvfUwDGckXK5kF5/Gb4GQrEu"
        "XQknkeTV8c6kABkqJSRj2Vcxwybr/3EGpFUJopSx7gd3O1Q122RK0OQH9iiqLbjyJD7u2miRwqly"
        "mIPKzIlTfJdEydfQMIwtdcnEMTCIJ8XCtRtkvXeJDWwjED9ymWVfnhaewM4XF2IuzaNtL5Rozz10"
        "v8mWV0J/sRnDIIvj5ncj6CoKTGGphtytqGbtqEAPuSBLNm/Lh8VvOypeDAc6DNtIdgKQsAcclQm4"
        "EIMY54b9nzQKECy9LsBVNYDppYW6n7lpdG+CgdSBDTTILCcr4IrhjmdNOeMmltYM00GyyAkkaiGu"
        "ty9rZYlA81dGUx/v3Bxg6kwLfz4CKVTITDrtBa61lxQqGMjpxaQjf5yKA55yUO4FlV49yoeMpL0E"
        "KjoNb994I3GHxIzsyAAAMTulNg8BPoLao0aFOdoxrmgbmeJ4fD+egRor0HhZ4fcCYxe6QBvBBJRP"
        "mWy1RKKZuY5M3jLAYYpD3Oe0QeXKjcso7f8ZO3Lry1qGvdfMSQOq+UjpRsNvrCAIhobTVVEkAiGJ"
        "pf7UivkJiq6nGZ4td/ECPHWmlHHRb4Tri5LtxQB+oMJXU1ohGS9E2jRtILqYtBBB3bVcwG6dNFDg"
        "7ZGxDq/YnDhcbeMBRe969jFqDIdJE1A33SZPppph5ChLbkleINf9eaMbXRFp/k1+BWZbSgZHkCEV"
        "x/vtUnQs8f4uoK5ZEcT04OnEiOBApdmrxCKrS4ynEeh2iakplwLzFSwJWq8ZvDTIR45SF0vv/oTL"
        "515H/p44nDVAIRQ6WU5oy2lWHPINlLWGJeD8g0R3/UyRAmqZcBcp02GJBSBSnO2/7W9DTfaZuDmv"
        "GT5kWx9/fHuSUK9h0J4AClGDffIxF1n7n6ymc4BKTUNC8EtkdmZaHA2+7fyj/ki5FPD/wP1DPbeS"
        "/bn5BBh8yX5KqkE/UmM4rixA8cUtxX0xsfHcH/Bt9/o75tGgrvQmd90zKvXvVU2FYhCKUbwAAAm1"
        "iong90ZOGoHBv+L85FgAAZTJc6cFfvGUVAKVL7vWy1NAXajxLmn5csA150RaGPTwayf4Uryc71B/"
        "hkM5s4fdI5vWt/MtGBpSo/SOMue1Jn1ZKRnDzyqL3qF784Z2+rnAvgrHvNC2cPmOgM4r3Rz1GkiP"
        "DLQIpNsRNAF6jBKEkVl/QfDlljTU2YoazOYyTXeGquUWgqQxyx6/UTneUckKdboB3bVsly4Z0o50"
        "ZWllwXpmG1t+3DkTPu7JlangkhgpR1a7oXQDl/B2rft4EuKgs54stlc8vRGDbGFnnZbnQBL+C3LW"
        "6REAAxYYWnf4JnJ7iaoKjqZx08du3dqxDDLtqhtqlvru0krBwYcHoHPa3HPBW399DScWRqdfNwQG"
        "JN+mYnos6RTjtYfBlqutvWajh/8JkgSpToKY6kk94Hy684IyYmhlEZ1SfGm+QOG6EkPJR1iUgrXM"
        "9K1ruCpiXkULwKlp5hTuzu0e5TqPhEtwcos2ygJPrE4/EyaESlD+rNOyVlQPecfvHfZivmJ6SRpB"
        "LLYa/3SBPEr9YF/eOjEpurCghK9CqzZZmpbMlgBTYwABhAAAA9bBghrT9lows5wAPU4ECmTW+9jJ"
        "A6OVxp25nXPj7TTpO01DCRVUbanYznyftuycBNYG36xAyOFJxAUJwCwDn6yLOyV9FWYbt+QqRMBK"
        "eE0sntggmjbDJacrlXbWcSvwHgUrfSPdV/rAakkqcHZN030mKFgGfkKNqQncjJcIgXNSqM/ra571"
        "Pg96N3+tHaYscq1lCvHBF+6JhsCF4NuXuKQX7e3pQUtZpeOA6Wbj5RnwOUML1tx/jYXQ1U7wAauL"
        "7GyqF7JvFZriu/6+g+WMLc5ghb012bLHrkX739NqIdsJ3+PD11kl7w91sMTIIe0tO4B0xLplt010"
        "kXT1KshfyZ+7m36rW7RRYdMUTyXM4cI089zxyQcIlSrVa6JGqQL16aQ1L1XSUJGGhUIeiUu2Ng/R"
        "z/EIGOYB2ucAQqW4b6h9wqMuY9m7z0zr0Q4VEwgzW7xKq+ZgFmCxQdPFj/ME2jyFZIDXQOEjAq9j"
        "ZBghibzCrKI/5w7TSXZ9/YEvfPxRXBkl2+BQAAAXKQGJNux1BQoSt47GIi87VWHOHYGUItrtcukv"
        "mQZgNAP/DxWBkfkSlV6MjLuZsaCWWmLGuXc/vK24GkEzAwhJxbx7RVMhSVPT7tbNG+Q0wlmpAv+N"
        "id9aCV2NJkkFoHcBrdnVQ8wz/X9mrxAXIeZfXaX/hQBj+/B1mZHokAobjLEEaemi7ojHT0XUcMgT"
        "AR0IGw8JLkeJSZaPiYijnmFXj9mRgYGqqXezk9mTmsK4/3VPc4d4L32It7Hy0eAi41PAtqM+sgXa"
        "SPCqnE2HYt10zpOIOhFdz8ufNG+ZG4sEdXW7mcDoRRz259EhCbMmQ9uLUtzxrflaz8W5A1uWN1B2"
        "CUxMCZ29qnAOF+D6WvbR3QhuL85bw7WhwzZemWz+7eVE7BUAq20+0bcMgs8Vooygec1pRop4hhOm"
        "GxCwdOjVMMN7ZK567jVQdv34pTTEmNJFLyzh5gxIjVJel4WjG67SAAAAAAAvOiPqAmUqyQA5tytK"
        "nn9qghDKBpVJVwFkdYzKwMZKJJ9htx8H79tRbs2RLfj6/T/8qVUPwmMmrEGcZ++j/pJ/PpndBOdw"
        "bc6mLtepDJLmFD5ig3IOlcOejLfiV2+JrlZro13/FNn/9Q+Pf+0u57fNWnAkq3FfdulSLUoUzr25"
        "cSdrETvP4FBmnsj/ifeAhNaDvvLrBzfuzo9lW/9j9JgB4SQ/uqavDNELu5708v0pF2slHkXv45D9"
        "UwPulBgFF7/tB0azeMrv84Swuv4yuqD2UZ0szLi8zvFeqIpQFrXF1asoKinwbkbbFkNP0zlHO1y5"
        "uj9EHYcKVX5LiR8JGPlpOUVN+rwrxc94tSK3Fs6/qm1TIGeqjJxOY5YX8FwgAZ1tOfhL3yGaSFP2"
        "GVni/XVhH8cL5ZnRvdOqdJPRySSl83WLN2B0O37QgmR7ItC1Bgg3SVZHl8eJzN6QPCnGwhRWtRg3"
        "zzSzJG+Q+wQdwAAAA7fYpiytMg6+uAVEwNxpq91/MZtqZzc/3HIMoZPeD9o7MopNiM+TZdKe1gZk"
        "r38UopujcWcn7TVtwGQSC5E5Rj7aUNX7d8ebWQWIHVQVIh9MBpbJd4nbA+bUCTBbQsPf15i5zeRG"
        "jsiPxdqzM05Pq73lJqCB0WZcP/oKrK1eZT5eBSpEuozPtb2Cu3ayXdnRzox7HfRBm7IF2itQlr1M"
        "NnfuoSos/6IPR5HrMYjABjQ57vzv5j9MddP6wYpBB3birzezj8NGfK6A16zBd0cRhSlrpN6OABB+"
        "Ik5KiJ9/eZsMLBacIcOaScZZvB4o+8tvnv6muQuJLGd70JI3oumVL4muCIgp2Xw6thqO5QOcwajA"
        "vUvUbHSq2nBafVKHfUH56aErp3kBXUkywIkFOYTK0LDA1N9bkboznvqU7qA3iPEbTxo6lQVGwCKU"
        "XpAMPJuwO01KOYZH0/punmcegeWcqas5pdX1wCSCAAAAAVdjXT8UQVFLW4XXmX0FUdgAOCWwi1hJ"
        "P6SzgXI5AqI0EATvrkLH2qQ49b2bA4WLoiLkB/Pbp3q31sPUZuQHhvDxERS6+JidphyavyZ3KDmT"
        "h2raAXBN9FSxhNIvtqY0n9pQd/3qYb1HcaRMb5F7uoF7Ke/kLNwIp1Ry9yk4H7HrUxV94/74PVmc"
        "VHirNVfhWZr/iCvL+BbQMgZc5L7M65f67nm5LYsKX1mxEOK49em4vkaBf+MOPQzdEkAFEP9sASx9"
        "GDsh7N+PqvqmG5Cig9GjozQDN8ZOrYIYSB9S2YRK8Prxa2gQfmSHxc3E63M8I/h4Kjbbab8Kgtot"
        "zA987LjlqEMB9yCRElGSdJiRt0t0/L4Ls1kAY8UNlTXZGlUpUt5T8Ll9gNBur4kgSrGkglohWguJ"
        "9vNlYaTp5pb/ri8IsrGwuZZTnp+G3rKgiFzWDDoUT89gkrONbOWo+xWYoDJlRTsoMaWwzKH7toGb"
        "xCwktsylHEOywySqL5I5xObKrpWi+KlEam6O2QApYtejnVMQx2g8l/m9mYAABNouZgIbTxptR9AB"
        "hxJS9KXdhCVeXAjEeE9HesI72p7R1oFn8GoyFjyjyMGq91GnIYhedEe4iJWQmSd5qVQEocWSCvUs"
        "J2kLz+F4UsyXX5afWmwV1LoO2cQOs5tfh7drsp9k0q76GHLHBSjfDDKCBVU8r6M0Jcsm5DOH+Gdu"
        "yEKdP1EgQQgwidLZJdP/1Mp97cXeuSiquDD06Rd7serWh0iCrzN/Vfh7+EiRL0er1dAwKqJptthN"
        "uHhPpNBpGAjvysQq6kBgs8JzNhl2k82QmyI0pg3ywxjVimZ70OaaloYtCZ3zHRLlP+QmCHQwPbl8"
        "qUIBvhR1FtqVHucgoI3KhPP7BZue39TiYiFjIkSoKjcaFasJVJ8h95IYx+4o2yKc6Z7lYqmTaHco"
        "kwy/ja3ApNwnCL4m9nFPTZXkSu8kUfFG3S8hJagTSvZ4iBcU9nw77AsFaIiEKMoMCEpr0GIsmrBJ"
        "qaTSTSBtc1Rj4B2wqEI48nwI6CodsLRK3QS5G8RXxSCmoDzI3mhwKyAd+fsEK29PwAAAYvoXQmUM"
        "c+JnJAgSJlbtDMH/elbN8CdfDzRpXwm0oJ9vrsnR/qMgGS/aggIen/fMwKri4QS+OiQVCzTio9/z"
        "UR2zgIhm0Lz/JlZwSMSBoIgyPkC54KhSN3xRh8IqvIQP2fy8aBz1knGR+3be/1nq4nWgTGfur3UG"
        "B2I8dRAAYvbvKFuEg/B/UuMkzuYr25bcJfy9bQ5Y2IWqTy1Onsy/LzZw5zI7UM2TwRpsVpvK1sL5"
        "Vo0WXhFt96pqrjwuOJUbKmNORM/EVHBwEU4A5wahMajOzmAGjoCHml9CkjBEAuRdBKO5XfIzI/YM"
        "VOW8cS31dyC8NKA87YO64C0r9iwQZILAggqBCxS3Z5f5/uuyuGqtTQpkExzmnddT4Rypro6ZgQZG"
        "8IoLB3qc0UDV5Q94W03KYo0Lv+M/ofS4tglYWrxBuKBRXfgU8b2KvsL3p5K23uNfUETDg+8ThW3a"
        "bxWw+AQADjBBocz94TsXc/yuKqbfnLgKSnx7G6/v9Y63mj18Pf9PUACAy2QJkdhrm51U2WFh0NQ+"
        "imenHTl6nKs0tGymEc1eW/kx8bdZjy31cOjOU6IqjTh/8/f0rx7XhW+nycqusmJ0JMcSGH15F0Fq"
        "pgatN0M1SXtxacTp9VI9AyKwKzN/hu6wqyTWxBU2wmYK/xrO0Wxg7x+/rvpCJ6VtTXKdUGShRGne"
        "8pmkMMNh02g/pVAgXTF03jhh6VmEttPzYJ3GRuPLvGLWPW0F6s/OyjtyaXXpRW7HUSSPOdPayJTZ"
        "FL7oKpPbaRAQk+eOGsEj+4dmE9Ge6xcnj1EXrUHS6b33Y8zWcWFYYt1vIDZXxYEznt+KG1Stv9/R"
        "p9RX/8cgC/yMfECUqiSlg0B6/8rikiYlaIz/ncZOnfaeA5wNK9EM6C/SLGOdC91/KBMsFHNaWJjv"
        "OfzGOo+DLWf4nFovsguLI2W3IpzFscqShXKEHXmoxiq1JTJ1yhtufeCfNWmuIvEP6+X7oBEr00+9"
        "ui2jETft6rYgUMkH8+mr1SF2QrmbQZNpvjS5RMhqhYB5OhV5buC0UFmGZDoTbDjyeCtL8OCCOsNH"
        "yA3cjt6ER9TOhtcz9GF7LbTWPdEc1ISVGew5mhrrvxs6ms9KV569fV+h3fQUvsDUuDf2uiQWuXwk"
        "yL81G3GOnmQ69n7w9gVZBbCiMIi1x2GNlQD38us4NBWb4Zm8AWmbD5v+bSHTO5fq1V/Cx7tMK33V"
        "BTtp6M+Sx1X/dOfEve88yW+ggx6kXsivBwUdsafHiMCiE6B7dY8LV4I5TvGTdxRkqaZzGXTsb1dB"
        "Gx6OA3wUKBD9tGnCgPJUQLSLPlfijUH76MP/5JTS9kMSzBmCiOip/7RyVrITeye6KUWC/faC+t7u"
        "VMrNGuLqkT8pTGQV8hE8lj3W/X3MC+xniIdPidP7I+34mlfH6PXmVw+ajsJKHqmlN98v4flWv9br"
        "QNtIe+HyweyXd8HAWc9I/Qt0WVQS3H2AjK1FQDvKCZpJLmf/UrnxyzxGrya4a6/Ui95woTu1LNa3"
        "OQqsJwkEHt7GhHi5o73UfXyWkLAAIb0VhgOOUvutFAmOrB4ktrUQOx5ZAWOH+N4tILnM3HgAqTxk"
        "FVBdBOEDY6QUkLvkLviEuOa+jkf/Ze+SHY3Btm8WhxiEq7y24ULjCmhoSCpxUu1Wnm2Fdm7Z0f30"
        "qKDRPdjJA7hleA1g9R0nPqrImrJUr6gqyTw7jf7SCWBIwhhFHducs9qz4TZAxnsJB1PsUCPGxyvn"
        "w5itncMorQupvOIQfQikIMzVCNmefdSq/bqqVZSAAYWUESbGm6quIX34Snqc0huWsNPmcyQ1YaR9"
        "jlVuIpJnOOtCtnXiBBKFfqCenTBXXt6VtxkDcPsAPopMRGOw9IsDgCbyfeQNA8VEQe+wrK3NZYE3"
        "bI33RnBPSMfqyJiwCdoR80I5hXT3s3Y/uZeKi/6ylJUXf+oZcgwTvmHhuBm4f5bAf1E1PhRmaNe6"
        "o02iPabPASCWRCKzp/kkHBx6vcyUspU8npTcDk+7M3HrF7IGu8DQnjjknxTANok+V/4ZbHmSESki"
        "HC/a4qU1zmmLiHaagHJN7GPHE8D0c4Fmsmm4SyJXEFzmnx8xoJjjaAyHScftnmB0lvhksaK8q8pT"
        "2MI9o0BTOxCLXSIWNOlErYLxp1X4ahhUJRDm0c+wFjd1uUFSO9Z+QXoVoxbxmyAnRon4NRgjYKME"
        "6gBAqOACvIS6exXcLHugWdXFQTVn7N0Ji3hWVuVu3XPHTjD0OQ7xUkRq0fjoDytx1a3C1DWygl0I"
        "UzMMNgwcie/QoyaL7OIhHxV+rfThw27kuCyS37pcAbObsOFTyz0t7RvI/4mDMWOF5tJ6vjXbyz/M"
        "dQkaCm1JK9Ko7Me32IQAE9mtcyQ0mDdKsQduXSwlcOZRayPNdmWehfzWLcsemyMUC8JyI4bCWzJS"
        "ljVwEovR0XUP83jzwZg0FM5C+YpRnfoUZlIwoOLYNFfaOynBQQ5/EOTUfFf3BXdjSLDXpnckOsS4"
        "FBw3F5PBE5KFvPzuWupFPw9QU3/cEzEHNdxrr7EYRHFQBhBL9tIE/zA2Wbcd3NeDj3CkVb+QumKZ"
        "d9hrzurm+PU8rIB48k05cYU0Ptvqdqy4PahFl/X9Wan/sx7pui69arznJZCc7Ct607I80WMXXPmM"
        "ovn8nrTZqtXMMf7euF0VMBNI6DPV4s+Du6z8DYOYV//NBCojluJGwYKrq743CzsygshjbiEAvsmy"
        "IYmTQ5obSCmlXkl1KTJYNgVuiejosWcqaJT3k/c9fls2G+kuXg54If47PnqDVKjjUyqhXTcnvvK5"
        "ptkssQN8/WLEkvhIGYUj2C0OFLgadV5OtMCk1U3DKvyXou86dsaIPjh4I/yh327dkZ7SF8mApsez"
        "7VBHcNgdGAGQ1HQeL6QZ0I+T7LHJqdlKEUIUBF+KywvpTCXoQiRH8dSdT1bYQCUJrnZZxzAzYKUH"
        "x1fqnwp+EIG3koNijIAp6bScCdV3cqCgCH+cEYYy3xyWMmzQAD55IeHvoFIYDk5EHrqO0pqEaCiC"
        "w30dFgy4/MogtCo+J+efltIgOBQmT/Mk3tSFcl9rCOXSfocccXn7UBzK/whp8RIH9YSeFB/5srR/"
        "7PtGUfaynArd3JSPuP3O4vCvhbSUdnQQwohgEY6SwniR4THyo7ERD57Gis2AI1ac3RWczRSE5qoj"
        "jHz+1N6jMyr69dGqJq4ZbQwwSxBuz4XEIBwg6zocj+i8eG0bWPkwucpc2CO0ZgCfoEHOtfYens2/"
        "I5tUwPd9UkM/uK9sd4KprPKMROsLox1Zzv94Rhx4L0ICAD0avkIY4m7ViQhVYoVcdDQoACPu1flw"
        "gSvKvS62y2CbfHTmaWGMKjeDmYUJ1zBkS0kaS1t8u+1avqonkR+41EShb7w4m0JNQOz7KF+RkYa6"
        "jNUZ6U8hMooyrY9lXxQqWsW0YtIyKfCqN10Co+0gHQsQeuXXxUZmh3Q7t+Xk1sISVjikrtMJO4i8"
        "HtuuPZP1jTK/0HXj74fOLqSlcoafmt9Zc0W8HNhUiclOTo7C6uEtwaJb5I8HP2P10VgNa484MXWI"
        "VjExr3qzKG3HbjYvpmaUkzLB4Ozyd0LlI+nJ7lA8AI3jrKF4H3mfl7ktqkZmg7Yd9Q58zsVBOCME"
        "uTShQysjLI5DSkMWgAACJEOGLKoHEeZASxpQoLkfSRKoC/olIzBVh/WSwdxDUkWEhSIg5+xcga/N"
        "09MbaXx3Y2QbtYnK27eZWI2fSfFMIVk4XBdjFulYAOXoaHdVlqYCt+ZG3wgsx7zMeUCmH7c+71i0"
        "6eELyqb/IOYS7CSG6OK1+7qnBIWNQTCMYt8/po52ACpz9CKQf13isa/vN/pezqRXyeUL88Us1i3Q"
        "yrTYrNi0HU9TaAFk75ldtQ9bc3WG2CHjwCflj5qjSZCH/nTmKn3Jz7//SGvvpESk2B1nUk3yOwPy"
        "SbzTv5QdmSKFxjTsxh7qZeSF9LfCCndkJm1xNxUfbc3urkh40zdl5LoOl04hart7Zckek/zmFckd"
        "BD6qDh3L9FtBGT1vQA8dcslkYpaD1/Sj5skcIKeQbqW/C48uGsjpLQAhACU0KSXP6VjfdgvHlAHI"
        "nw3lnvtVNhysdDt8OPXHGXtQ7Ld03SqyBbbQR/LIv/QCxTopc2Lf1iP3o1blXUmsyGrCGcsT44jT"
        "9a7HlwvNptMBL2da3DxlVZOuMoyvoN8y8RcpfFgEi0o0o1KNXkKbAmWDBBXyJazNs30RPQeMAfnT"
        "MNqVuh/IBDQC276KBFEK5bE3AwZbR+Vbsjkn5evXLcw1mG4lIoB8z19LSd/ofrhnya5OjY21mVkw"
        "uLHKC1NiGoDjnHAt6rvzdDptbh3f+GWnpqcp7u6FW3bVwVQOLlUd2hWZxkaV6+qd6vcxvuJQK9J6"
        "L7C38mb/hSkJk1hf4MrnbHnMjFY82RSBOXMNDffemUa3YQUgbYmhyOI/vYGejPOVAbSDwJzuquU5"
        "budpVWMvzc0GrSz9yC6WIAE6JL0CWgAkjRM7lpXKemioHwKpsa4W412xSNF9JHZwa1S0jGkXbU+b"
        "fuYV+fMpGwh1q8V98mjTkgKHxBFfS/dCUtZmJXcvybdD4DbmKNcAgh0jM3BdLnsgrK6MC3T+jmt8"
        "xMi1HhqDY8Ch+IuJag9UI9macrmPe0k4G4D+NeAGg6bS8rNzb4O/A8LXZQWfvZlvECve3l9tpCZG"
        "U8vPr4eg9Gkbvnnf+mKkgEWBKqxe3Gexne0FznOKfIhTKSjuZnicUJb7baGusNOi4DsWVG6mmf4B"
        "Qwmy3O9Pm3dLxuGcp6Gjd/K0X/f/Tp4py+9guJYGfKKhzZyVOjlvxCy7qhNlgP4KOQYpsj0xg9ti"
        "1qYk9BMaeYFsdb4GGLUNCyP3qs3bAQW3rpFGxK06uFnGVIp+3HKrsRegjz+vl9GrbRMmuGhChvvI"
        "L8xeBMunl6E1ZUt65ALpinWK1EctMikkp2vofkWcYeDyMLrVIydZJXTfS0Ek2pvu05oVBHpZjS5m"
        "U3d5anv+Gs3r2oYCmuu9EJlJ4rV7BsYo4kPqVPqm5UxpspopPpVvWsbw7QSN34NoXPBhWXzDDJA/"
        "pXQ/S7yWR1V1QgHg71y69uSAo/ZfQf6I00ApP03RqTleynoeQQF5mA8IDjQb2BVJfnY0Vmmn/sFD"
        "PDqbxmGqBTiOLiyMuACxSFcemFEWJVPd7ktzflTCuZHKOeqMhyeYL4c43KFoH+NmZh3GI+Ob3D/i"
        "YrfRswJfsyPupg6G8SxiMBZL5f7hXgjoSsdvvmhWhGwtl15cy2myMBx2+9HWp1cy/kompgL4kQtX"
        "XiShgVqxLLHvvi5HmX9dLkhbYeB+UrVKShEpf7+56sgjheL+9blaP+Tb+rr0mPYwj3vSxsnH7t3I"
        "26qTfwWE3dxqRSswFQ3H/J8PL5xiVzxnLACy+rQ6QW/k+mRNWcjMQRnveL78Kkr2KF4hvg1oJmkx"
        "GHJoKBWN/ExC1c0t76IEWFtgRDEApAbYzunwTVZAmvFeEnWoyBTx2mC3fDvpm0+fDuO7C8WeN/+T"
        "Fav8zRvLbKW1IdlXX558Kvwk4aHakuZEru33lipwfhPqYKqAS8ERr7Q1bBU1fVV6eJB88XS+sO70"
        "7rbC7xjjJHrIQ/wQWzS1tY3LJ6tVTp1O+0aBTb44yYXcs+c39EMwKNKtxkTUZR6L7e/jH+nUBbCl"
        "jQFnof6Oo+4b70CsCecrv5Ea0D+FKPIuM9FsSJm95An4+GeGe3KALtaEtZbSSbb8LcIfqple+XzP"
        "ShZLKU9eWDef8nJ398O15HUM4Kw5B5ea6pfDTiKI5OSnWSS7jG33uCRJG/qm8+crX39EEnToJSoj"
        "7pqIn4cgyuYyG+GQTDyQgtK9+jRzoweSQpIhY4AF7MU5fmxM/Rju2KSyT92ViXvBrPSAeC4+663d"
        "K1hv2j+xuTC9CxMByvro3t9X11YNe9IjD5CMyPJcmKTKa0cV9Egr8++GFgVIIQJpijmyt8SPI3zo"
        "x1GMPELrSEdZX49D0Wucb2ep20SyDn0/3yaUUJtix0x89javIw8tWuxMhHo9jyD22D1tkzWcmYo6"
        "92l1aKf1ljPnIStHoUYedy+r1MPDvsmvjUJlfwIiuC1yQyCCp2/ENNLdcOouuCuclvWeEi8oNiuZ"
        "9K0h+2eN8dluaTrf0KU4sTk/n8mN1XLhJLnY1K8RC6TaIHZhrY9AvzmhUmkQJHQCkJbDrWIObQZp"
        "Ks+RvAgeCi3cj1csJCV5tBYpmaIYuXsqYI+VXyeJmAjRTrS1v25TZzozEtWaFkTOstD6YNH1VD4s"
        "5HW09x+AJxYvodu/h9DLEN1vSu4NHtubRLcO5H3pc9EcOiRSjV3obhiBZQRI2ZgebwuWN0X4SJkb"
        "4eBZC+dI0i86L8JDtqiNcpTXlCCC4AMgCgtrkmGO7Q4dlMtC4f2yNlXfw+czyEBycvyf8bP8cCPJ"
        "NHnPiJNdUKzgf695w6pg0tJEa3m/HZ+46ZB7b8rG3vnw5uy+HYLFVGTwXYDB9G7OgyuVHPIXw9H2"
        "m2M23ny2+YRv+jMrrGQWmB/zFSakK5XxjyvdSX0x2zCEBwGYSUnCFpEMVYrSpyruPclwsmKC2Xwb"
        "y1vapFDvaOXM5qiENG9TRZ4Usfluzxd9CbFz+MO+iRmezy9nvJ7vGkj1CJvUnYuDLhIrrReeWUbx"
        "vicZCqbltEMQukGQ23olRTZvpDKCpAtkN1XJyMGa/Hm4y5yJdK2KHLJSnxXzKIxtV7RYYnpHJKAd"
        "uv/c6kSapY1QKHf76IedROWshuSpUpiqj+7KMSbpURHSZqoghrznFnRl4jvHIG2cmiL09fbLqflg"
        "2TnLItzZ4AtPAcU3Po+ZOiHr/t1yvyT7tLeEWGJqseUAqABg664d+fe8o1zOI1CZaEO+LIJ6sI0M"
        "mZsuu5F1AtaBA1cW2jpWzMCyQgFSkxanQGWh2RRiK4Gfjecw0sEqW30/7oijlukD5mBMMd+oE7K0"
        "dcRTK2wKo/ffaEFxa1/CqbL4GsDu/A0hOyygSriPFhZOMva5SGcT1vCo3OG5Yh/WgGEku6jlEpuZ"
        "fzBrAal79VYxsOWomdRLNxWiH8GsF0OqxMLBzhkfdfm4XgYAZsLYPiPphtlJXcog009bz6yOAllr"
        "ssD7zmpFg/Kc8XRcFk5Pz7V3g4Xh1xGj2lNBUP0m+cDOn4pG4jjXm8Dw89Qz3C27aWloCFbEoGI7"
        "Nl6Da7Ao+sZPRmrOHvGpgBMZ8pkuqZ623KJ04MzK9BoiLB1uJ14QN53eGrFdisPv4G00DkdmsE87"
        "0/bEwKOk6KNtcugODEeJhxIFxndGmRp8lvdDK9hFjuEvVH1F0MGy4ySChW6+udyupo4glRJMZkCi"
        "sB8jdXR/xkHlie5BDKfdg4C8xTJpAmTPrGY99lR5pQCx4qlGL5khepberyuZKZJBrVyYiVaxlJgh"
        "xseqkcfwfzMxmIcT/CzSHr65MO1VwZYViCS0Sv35iB1m1QaDcUOv9NJ/G5jGWpj2AZj30ur6SkaQ"
        "k1I3uooo+YJwl8LSOuS/0eBEocDa7mkPTUC09ikf6A4l1MtKMJs6kzarmS4BN9sxz6B5943XRdHe"
        "TQy0mBdC1uLeC+db7glp46rGFUCikmpkrtsPWiERFaFkU9NRR0wvZpd3Two8SjvAJdH5jjssBvDm"
        "cRt5Kh+kyjqrf9h/JRw9eZyXp/WVVc/RqLYqkAHf8+hD3aAfLXa4OV3tTJBaeLL9rOmeo6qsp6A5"
        "LyIEuK4W70Hm5ArkiwJjSM+cIhMFilWLVad3ISUsOAJKo8cSZkTp3lA1IeqtmQAgZiOoTmLr28S2"
        "1wzJ4CQTeeWdgT6DuTbz2EjKZoch/dX9pKw0Mf/L6kjxoctv62MbiyhOt+Lh7A9FF+wrBSEOIQQ9"
        "VlDyZ4FQRYgUKKjfun0R292xYS4oY//pEIrxmbBNiShYTK3D5uq74NL0SuGcO7PjQXiLoElXIlU2"
        "duIHwNssMIFlvO8mUAK858mNqp/3T05pQmF6ZOWzgUlQnyLbTMxXIxR8NZpZpjZ87U2ce+d26QQ+"
        "5DJRcvM3Qkt+nMg/TWnhF+WvLBgpiJqylQd1l98oUqwQHapbKDs1qgvNAtc7kwwyshR4Ld7L2sd4"
        "ZiPszJ9jbqtO4Y5zx9mTXV0BGhfzYVAV59VPH8uEZnP/VSt1FtCTcVI+TRJiBuzKGcYT8mJRifve"
        "1rtTKMupBjkGXmIMGPwt/8L4+1j4zOyo4QOtkvPsByt+cpWxralZKwiHkZ9QLaLv28B18UfRG/Vc"
        "rq6ONVMnApZWYNRBF/HPU84pbQWYrV7BVctUd4IodAX8c0M4RG6GAalRgppF02SgS0deIbyC51lS"
        "TUVMU1NRdbul8BdFFIwR6t7yWGvIThMAYcgbT85bkG1/vo6mifNk8/w+yjGjqhJ0qTDGLljLQas7"
        "cUtHoxK+jxWLDCiQ/w1tplxxU0bfFe86zQDdyWkB5/ZUq9rcdX0tdhg8mRRxweJxHMVtghb5OyYW"
        "1w42PwZoJscCV5QtGubUCIYX5uD6R5c/buk7kGw2QKaX7QCvE9zUhSpsIapixw1Si12dMNf93/JR"
        "8jDFCaRMtvomGLbu9Vkxm+NFhr4B08+ZSW8RjufnxXjTj2eoIrRag1LVZI8vTQDrPAadWl9hscqq"
        "0sStER42Q7Ts1xNfStmDSqxm4h1KatNUk/2f0vmecp74BpFnW+h4bGiHC/xQpBDpyPfmiQI96/Bx"
        "x9Je8Rm5NMHBKL3pg3pXLr0BeXHiuOZykHDByO4ZjQpn/OLSDs8zBEiigGuWOa5rLSaOE6j90VEH"
        "40fkpxno2KE8Qk2b25Mm+zlh/s0Sx4LoLYYgJ5PKnQzmLdWshrrdu0uZioux3yYyrwYkXfjHmVL8"
        "7Zn2St2WWd9eWlaCI7BYqhomHw+HWO7MRWaudotVqISf6JnniT9TMRgtroJ75e8WvVz0Q+WJ9gyB"
        "006sYY6qkHjUzgdkOvftZSRpd6hIypvDsFqpyHFjEJqR9pL1v/7sIdP0J28mfDV5B3+VSVlomwSr"
        "HHsTzpkBbYv3TlmCHLHJtIvVwfNgfFl+cjH8aiXGt2hVCu8UWhLPV1PYqQK6Pr3cm2RrBd8pr9X+"
        "MfUfS+YEf5jU3P+F4Gd3G9zdFo7LBmPRt1ez6tkm5Az2haFGNcsytreGskhfr3iKCQrRBJsIP7Ei"
        "WvYKaY9CRmmMjR3FqoTVH4q8Ty1Dcst2TIbRMRLJx5G9Cf1utGILsk0kX7dB/xppJO4a9mdt9Vka"
        "J4HmVsMLJFGazLt8EjZfUYrr09ZZj1X4VLk+73EeAHE7ydxUJNWjvVU2uJBI1WvOLVZM+LcErF22"
        "1uRftD0eHxDr9QNU6kKGwKSJWAiZlLhmfBpNffJoJoPMNecKaqLpnXdo49AFzpb3mUQne/ig+TuW"
        "a2/ExMdViWjuwPfyy4N3SdXYshU/jfXfbAa+tBS3LsUAj8hGff3ek88YKUOWmr4pfehcfgxVBwIh"
        "laN4GdL6MSmlbx4mhRRhGcWEoLJDTuJHldBXtkCoM6U/JMgSBgfmHe/KyS49cHfv55/X3kwURZyg"
        "WpK/Ovr3O6ggxyeVlHR7OZ0CUpE6O7zzFNU3g1YnHBn4PfxO5ae1psrGl+MNUipo4E4gW4UL7s17"
        "8Z2hm5d9jcFjkaBGfvI6Nge6Hc6jCfDsRtkSiPeQql/0lHovsvJ+UBxRP/0qvKb3GosqDn+jx+Bu"
        "ufmua/XgEG4xBBJLyYg+cMoMGTrmxxNaIRziHTTah0gQ5dZdI9O8voM7ZlCMoZfaSnSAT830+g6d"
        "WezlFzi41dJ5aQZ/OS7XRYXjlJDAf++arwBfaY1jGhZx4eQyvprh7PILf7SvkPXTSEKvh1f9auMj"
        "brujCxiLZjUtd2RetrqT7ds0jAWXsyMr0CCaWNUufm1v9UF40QnbT/LyImpNFc87TVtAg8CDJUWW"
        "Kd95BNRSeGS7Ip+St3Sf1k1Q6ndFCjjHDbUSUmbxnO4OS8EybfP+G1yQGi+olNx6da7nZK73TPap"
        "4hzR5DjEngZGQN0Ukh6Vp8H8oNjSD9aKjO3miG/ZGxIfR93qa9OqN6hwIhfl1OCT8ANePDBN2qvD"
        "WZVy+KI49nr4vD3glTZR/5fgWtgjPTEvP6nF7qiAacKobrgsQgVzbUs4jvWf/naWfWzaMvN8Uk3z"
        "sy1BSfV24Qs6K7fSwEALcETXzdIsujvhC7YCq13259Zcm8PBcSrnLUITdVsfo7hAS9Ga+wXx8W36"
        "5SsTS3iMUNz4gDojpsmjPh+B14IS0n4ae9Logf86mOkK4+BJDEFqbfZHEPxlncAiip1uYSB9OgwH"
        "wL9RcvIi5RvuuxUq6oQQiKn+R70incUD7U9Cfkjejo4MLVV9RLX6YncOZoaJgBNxmivk1Fmho4df"
        "v/RZFGlJ3zvBIRhKYBDoqP8OqLc1yehslHxYKIbA7aXIHrS2tsEZ6nPSE9ptVGZ3ymnMBA0G+HmE"
        "o7rP4TOqxM3SFqS3JJN4ldFDuCiynowJcAjUb2ZupCX98ta9PzAW9cM8FwddujZ0sI1KOjkVx/1V"
        "j4KamMscGg+09hKN8mpcXRiJoX+SChKk1BRZU2BLaF4NwtekdryNlbCPbGCRGB79KBaqzofPqsz+"
        "0vN+OrBj3Y4d8huWaKFcXq0RvUErxvABnPn+BgDTl56caHgcPIARLte+5PqpRoF0lhSefn92FE3g"
        "V9jibTaHQDTQKLzz92ZvbP0CU0I43CdoEZC02yfkdvVuxQH5+CmosJ9cPjOmHJzK5NDT1mh7ArXG"
        "HdQ0mnVGa+M8p/G8cSQ0QIPDvm3Rk66AguKdg8cnmokGM4Cz1rH9f7fEVJsi6Dyz/LlGyZILDHuG"
        "JVMtTRE8ZEO8VuKe9s+eq5D3QTtYUacDuWhEJfcR5l33R/GWJKp3wRMFhZe7Db9l3x1xWKsvASK1"
        "R2heOgyf2+7BswYw5ZW+mo7Hty7+0JiP6ZA8esUajGjEwvHHxtMUaUzEinZdpjK5MQnu94sU2uCF"
        "11TTfYtsl+8jKdho9/n/j/FPUCEYXGpmnF4pXW5x758fVdS5614+3JGLwlO7ITQEC0PaUTz658nz"
        "u2E9v+XVlyp8HDfwBBG1QDwFaNegJcEs1HhuIt7JewTjStvCZm+yrTG/aorWgv0tXMEuDB+NLvil"
        "P6Gn7TjWyzVBA1A2L1+bDYmw/jY/GB+g2MD3KJjUp+Tuu2YUBJyiOl4SjZmsv+0mWpuLJLcOK7vY"
        "71TPBUWRqZ5VXu/bg8Z+I0hv/wkcunlxX5PGrAH+az3Lk4+n7FA6RR7mPvV7kVnzuifker7cFN0u"
        "D0Kdcwgz9xRRI39GoRdlz/WmXZwgumYRGQldLYbu+iWoJTm9w0kiSYvdRLjEAng2H3Afqh3HXNv/"
        "AYK30WKroK1OSHHt2jR8duIzAZ0mcoiCH2em+bxfpt+9knr7JwBF/j3CWtvB0hs1f9DJu1be07Kd"
        "oRG9zbNTy50T98wHSw1Y/taDT1EjQj6QcWUw0cROgyDBsx/Yk5a1bT3JVVAXhFk4qMfmVhtQy5/u"
        "u3BAMKdHqDrcykBt3e6qN/OiF930cVNybDc6WRkvmaIKJyEHw4GYRG+lEp5rZdUp9kMnxCw8w/9n"
        "spMi5ampdZM+4VqtogFUQMQPm8fMtbOp9o82LnisYN0Uq0kv+m4KXNkNPuWhcQJZVx9H+B6o/uNY"
        "OMeGVTv8jd1HZCffXfhCX8GaRTj40HOCoy5PYSL4IcU+9EODF14FdniCMJTykCcgd4g2UKuI9PBB"
        "oB8IP0mJx2coHCxgNBAYt5MdCLxytbQ8hTLtHrybVCWaTUG8Mc2BV3MZmM95SwghsdeXc2IQ3co9"
        "RtE+56UaYBh2W4BY5xoJoYnKKHHnzloVArJOm15dIuqcP0GDaFUD8Hvk+kKSQEoYN5DPmj0PeTOC"
        "hLJ23fof2dS9eQ+ZzFdYLYBZLHXVDsK4DEEpGboqw2RagUNPbJvPOtGryT6DWn9JcijMYeUZxsGs"
        "BQKUL8yiq/QXR9FfFnxM7aOyQlTuepi/rmO7K0YMnns3D03cpYnL2idhtuDGFjyD5VVuHEzk/edp"
        "iQkNfZyuN9VuNUeuOxoRa6DI/NUrWzD9Jil8eP7gRQENo/uDMm6gCvFbwNjPsLXMwEgJvdvz6Nwh"
        "6KX+Z55pcVjdrojGmKwGoSMWwQRVNZqylTg/Q6pl03MNBJQdL9MGcsQSY4eD9KfyXijiKAi0zptq"
        "muuGPOqFEX5fnrPGGfXLABu8fco8503192w6hdx+6U7zBrgMgX23HImIu0TVXTiuhE+gsC3HvQc+"
        "2/ajV2rHWnOMCk0G9qVmIawoJl7vMmgRZfKqbtBSovCekFlppzIiPSeHOPUlZPQmqC2mNkYs7u+7"
        "jylLEkkhjqBBaaYswInvmqp1wOB94ZNEkSuNxVVu4SeI5ggZ5mHpVn7HSWaIvv7UOoKPBpuOfsvU"
        "Rv0rsY7J4Al8ZBDsP3uBIDE8/Gt9WDBvSty6r4xVXPSQAwy3k5e38YlU6Voj5F07xv5XB0stSkmC"
        "UOYpBrZBC+pkywN2lXOy9Zq9Gi0O9vqaYIzm5feZXTxeSvoU9MI3smD2x3jYMQDs0x+ikIt7hqgU"
        "LrV+xlDO+SNmQMlhizkGUucQV6mihxg5J2luIpTxcQPUVnjLx0pcN+RFf2C02Z8poTN1uZsacTLw"
        "64EFgdnOf6/bQoKgzeOxm/Ql1Ev+nteqyU6biwrAgQgZMmj+18WvVaDYpIvFm3eTvBjT8z98wRrJ"
        "5O1PTnnRLwmBShmg5tWlIofwN0bYctwqGFiKRWZSsCPf4BLEg4P05OInS8n0BYwRiEvzB80MtFQQ"
        "FMi7UYLZ8I56ezBtfWzFRfi8XflKM54x4Qr9snWmMVp2fbRQidziYQl+NzYXfDTJTz3lH9f/QF3u"
        "wbRAC0pDbx2MBht60HJyaNsQhREzyfwH4KoYfsM52GDYfEQH5tim8qodksslVCkZOS4M+J8T+2kx"
        "2t9gAnJlCjO61NKRQ6beXFpyE+wyxiFYdhJHSDcAAjJVNG5O0uDtigOqqaJkUanoc/sEL2GWs7OA"
        "FF3J9w0RtFC4zbNibyJSnHG/e3IGOlQHXfcKGJAWUnMrwN+oLZ6iT26bvY7VzjPwT59g+VNdAinT"
        "c4pGW20Kf3tjOljOYYzxXnoWHg67Bc7ROHaNM+FfVO6oabgJxxsKXo+OIVAVuQm4oxbysS5x1xdC"
        "fxEcDI0fYbsscqlPpvKflIFcOQwO4CxSTENeOYFDXAdG6uVL0N3SoseMAyXBpJkOyhyASww9D9sv"
        "TefEKVbaGug5v+GQrcrU1dUg6AkO1Gi6CzvyUCdVPVRrXYzTRhR8XE1zbVB6WNPTnZa1P1LSk4vN"
        "ZbDo5h5klvJPsG/FJQ86twaAccfn5/dC+Pm4+3LJ7eJ17zmZAGn9nDvEt+YZC9Khm+WCs/AMq8dN"
        "9vpIWUF15S2KtKp2rfTNElwk2tUJdtJRXuz1NBxQP31cguemlRJNhcno6v8DhCxJdifhXklACGp1"
        "NBD3caBLOiRAxdMHvbbmml56IDdjpydQDnmjL7nE0J2hJ4s87uDZD1N/muxaRRhfKPtH5fg8CvHZ"
        "j36HeFEnS88oc0gq7Xk8Z8VYZRDn3tP5xptbPnoVry9z9BMzbtgR1K4c9oikY1+liO+lJRNatJcy"
        "W4KG6W86NviG/OtViQQe0d1rqhmc2n0CNugUuWRN2udQB5r54S5pUd5BcZJSZMo4QuOXzJSzXvQk"
        "YxxPc8ezv66LlbPTcx5rXw0/6tZoEYSVeSWUCrvJntLEd0Dzxtyq5hnMbM2zSf+VLCypQuT1cLQ+"
        "cIpCSbDv/YybauOD73cAGB4n38R39eUtJU60G1RalxkTAozcDRme4KRpB0K3altfNBZzzXteaNCj"
        "KI9CBrvPjCMNPUH3IxA1ZSlr0Xpidv336wQpmdFb1Ta3tc3gB8jkKOwsudwn3n7R2Xc9hXAM8lz6"
        "iziryVB+hUKkML3Ut969Nut1r+gf1nrw4Q/TrhtGPLlqUTq5yX956RzDyloyNFknBOAbltxjwaK7"
        "9kNbkn7yV2kR9QFElh5uu3ywexsFIRJW8MWEDfoezsgLgREVLpl0f4InKzWhd9ygyczz1Y0mxFYm"
        "cG8SFXo3IWTBaVX6STWPN8nqxPLyrv8HOks0yNpDxHO7472P/bN5nU1NvjUdOkBXVHD421wFLKRA"
        "XDGmVGitymhi0piT++ref9Yh2qyDRUERH8oS4j5k6Rxlrv6nIjU2KHUOvpci1HbIWeeWeTGymnTK"
        "S+YrSI0yOuWp7xrctiEC0dDUo6efVPYJ7ufQV5bBWtFvl7UcxEItLes45yvTDqZ+VIutXYijkORT"
        "ntAc/1ELWTVwBl9ACMNO/3mXuNnsELkZe7IFJpy/T/lG8DW9Q2+pMy4MMb9kaPbUI1+XYPaZs+Ux"
        "f9gIdOywo+1oZitG34V6Ld+XWJJq93luWdhPK+bHWr0JhJ8c+5hK1AuKsRGQFZgOoSaWGJcgP42/"
        "ir1jjVJ9ZgpmTSt1C91+fxXlAc5NxGmsjZGI7v9Kkp+XdQa63uQoqBmg+Q3fQPTsfUHByO1JvBqE"
        "CYJUC92K+L3pOAKky7Ib62kZ3fLFL1uLGnP0+X8+KiBE8roOXmH32iCs8hSn3HlKJBzTpxIieHQI"
        "ViR1C0HTSh3YFbCqAUik7mBvwUuMtK6Ey6gKdDtDf6MjYIMrAiNNNO9ndpbDyWXA0+2lUN6PV5b7"
        "VcMcPTZeTbQXuWZ+eX8N44zs4ooaIxDZLDuV7DP91m7ofBbi6joy/TXToYQkTB36AE/mzAfn2Q4r"
        "LDk+j9cm0F6hS8dOlHXOAWOMoHA2Q0Dh/IFQkj1dHlYa5QwJy1g2Y1SoABKMtM2ARJDYC3MrjwYS"
        "E+rlenyDYwc3FBy9qR3oOLZU3TOk/crGDrMimmzDcvk7kz/sTEo8b7PvsQoVaOYBDh0SmDjrDx97"
        "L149pNM5AXtrvT/TcyyourLcAqoiZ7I0xMn9MqBa9C/3SXtRlzH6fiogIVRHlxpz81lFkRXgBR45"
        "YidOC79CsnN1Wb42MdRDshXNQWhSWSn6eHmqRxJK13VRNXkQ7d67vKf56P1Q0Orf2ab3FL0KNWsU"
        "Us47jwSjO6E35+Fz7ZPWIDdB7rSu1nDG32oxU1Mz4wo09UZzlOk9/XR7KT82ABpUmzwSXt9rm+gW"
        "wl/NFjisgRPAYQ7ZRKLI6xjcsPP+ChmN3Xng+p8BYgi2lwdB2p0XsXfd55uoUMAuURkrcIaK5YQT"
        "WHIV0IgMdPTeO6jDW6Vu1Xy2IK34npbc1lLnF09IDHpvEqU/JR0VuVFqwI/l0zid4Omr54F9881Q"
        "VLm5EbDv8Wmlqp/NxHOi+5z55dkfeMJ1uzuS+xsbOrYX3VETgsczmfo/fJdYelf92Fu2uLPRMwRE"
        "QoUfMy89er4DPRx3Ul2RMIl3r1S8dSOkbpZoqpbhIaPliQygLq0sC2cYG71iqe45x/P3jmnVM8VH"
        "e8M4l846QCIIhkLKZwIEzTZyqtvbhzz1wgqF0f3Hq4xfn1r4GFBFIaWmM9Y+vhZAx9ztF7suO7b0"
        "1Iv0T/PIdWD5yu1mZ+gzzMut9HspgiRiUuYVDq+pr6rSfFvyLTQWEeK1kboBrnpwnDriVFRxFTlY"
        "KS6a91tV+tmQOr9ZD0I6oRSqpDW7Cl9BwMNYPau+Mna6Url0JUWGKk19m4GU+AGNJPkfVBs4b5Ab"
        "Q5J21ugnagpGyHi76wOOZjMkbK0G0xNaLkAOVaWbhcOtbATz+/0QlI3b8pXPSFWZOisC71Mv84HG"
        "uqdoWVl4KVgF0hSEOieZaLmPpQWQRicoCXT+kivnhie7NBAECN95Hvd31+dfJuS2+3+o4B0ySYxu"
        "o4AoD+0Q7Yo2nyUiffhewKYIjC0wu5REdhuC0bstjB60YPLmA5B+3+jTFil0/XdLYtLg6HvGoM2P"
        "WiM6cr9ywwWJsa8pCEKLA4ok/w25cR49B7tEHtD69/eSzxlDIQF63tLjeL0fcj7UkKuuny+jza6v"
        "Syyn26ypfHcksKhZWEYBnxBzh7Swt0DQ4ovBykyi0NPJ2NEfudQe+86fSZHVXWijqrnbXhWsq7Rf"
        "eCemIlqYROtzGb8o4wa07PvXs/cqYMh2XHrkSZkh2XG1CCPoXevEttfEqCZVbkxUviD8eOPXA5uD"
        "y1HjwBy0+LL0FQSGLWHKZHR/m8AzK5vsch8VGYTexGnBaiD4S4W7l/qas4mXfmPTzarUZr3CsBKI"
        "JZLyR1k12zill+DvCf5zpsm2Vxt7M67jp9Fdb0x/ZhSS2vAajGc13IlhAWo0c2YMi5AA2jTa8SXe"
        "BsWay6ndMc+FkI56wddMney9rSEPBFM5G7v71E955h7wzyOsCGLw22gs7M6w6cIoLQY4T60EZE2D"
        "gjpfCCyVXb/yqHcRENWsZdl3miGDY5TqDE3DO0XcYxHS3RHipVOZYjq0OjwIwEPFBMlhn1ew2zIv"
        "V3MPyAhJ9+LjrSxCROLaxSxlCo7gCDi/8CAdMTL5HV2WVlzYXdIuyQzqCff51vdg9RlzHRxT8LTZ"
        "GSyYz/TBjK4K2ijC4M4ca9Nq0XIFPw4azDUBr43fcmLwOdzUzWRFWCcTirzG59NLwcESKGG6uhrl"
        "+8ge/U5s63sZX+xmN5thqt6BdO4v/9hsnWFqwZdHO8MOK/mpSuiaL/Zuusyl5VrKFk9IRyMkGpX5"
        "j/Rka5W4BDICUJws1IvHI3AB0KBsi0rxCjq9Ou+4Tn8sTH7lsL6QP7hPEdLvgjWdYJik0b3VMTSA"
        "7qxbqlR90P6OqtudF5Xl04Ys/fZSOwbGfI4bnMlz1i1YeTzUsFFYP3DWSHSGsMqIo/1It/cWckFx"
        "hdypsTYYlFROSy90NcU8EkU4ZpcY/nPYU1MW5/Rq0Sj3+2WjQeW2aF3UQIILH0QMPAHoxqUp5tUn"
        "UfT+S3MpMX7SLjnKhG/E0g333J8l2K9qHDCAHhVH8OOW2NJHuRvr3EZnW9OotkePKqCiFy+vH8cR"
        "PFq7v1QyJrD3JTFuu3vZqFgyydL5GqTRGPlBqN3PR9fJ6dG9MAfVrheSJ5K9vQOhhntPfu8dBDjI"
        "vIGpm9foal2qaN6rG/s/QxcDmk+1N5MmLbbWvHdjLDuIHqQFbH9WnDTwq5BmjkiCRozn6ZFo365c"
        "Mm1EOI2QVBSIboJDPQOJv6WwIaV3H9NtpkrDNLdm/LL51H6wUjbabz/tYTuxIgTXhyGTpULBw7+/"
        "gROj8ZlU8okXLnjI3pzq5rUccDslE3KN1ZMC9DeLCt506I0GHnBaKMP3O2zPwZ16Sw4foI6juLnj"
        "+CM6xdSqhD0vM1zAj4luC/hrcFRuIIl8SHrtvGGxdde2BLFpuROKZVE5dXG6nmQDuf8oIULyV7Eh"
        "AUJ9gSKVvI3wXnGwJVGzarsuXZ4jR+dGSAqs1I1DZgcOseIXCTRwlNTExvdfqd3mJo5lk1+XqxwH"
        "LjGJrNiKItZdUXyFNeL4kW+WqIHrVwEIKlZW/dMkLbVnwWshVH/BMPixinxzoHf/m4IaSNKbwNSd"
        "5Jc9epGetVHIeQccCKd+efuKK7100Si0GDBJPTEXZU/SzqWVfoHim7Reu/un920K+UjF70IlJo/G"
        "DQQTgJBRD4cmk8YPu4wPyFLTuDXd0nSRVM36WjWB6owtxNQ3zgzU32T0BB0DH3Bilz5zddEoE+Qk"
        "MNqnqeFzm6V0FAAj6ZrINKarpvBo33SBM34bU+RFjyzfOWr7VNlkaAS33C9SRS7z9RWSo2mAKlTM"
        "+usv2cnwKEWXzDCufQJCRsqoI63EniHrD+AvNqV0pNMOpIhWpGqWb2OCkFtK5pyn0+eLbF8W3i6N"
        "AqSi59Y4HX3t4jBU7PaRECn0r0aVqR3gem9oxqmDw7l5IEtmqkI668JsyN6MNEmgvsNwYYVDLIRL"
        "dB2SmLQkoAuCYMnvnHdjblHGD1ngR+C5jcqXNjt2I7DFW12/ginZLXnDzjookXg1UVwnTYhUIlmz"
        "idNNQ1t2bui1P1UyeNc5f4bFwYcV7qMZsAENHrAqpXuf5UQxfhUiMVTK9Ocf57HULt+xJ5E9xqyF"
        "d6PIhtKV4oO+P3lO9p3crTYa9csj7FyHBmHbU2r+QKh1Fg4OZjQdExzaMFyGZr5hzHfVHtRtXBS3"
        "4caEwfaCgJ5S/genXpDzshxLIowlfeHlLXwxFa+4HITAWp4cgD2cbVwmoMH437kKsXFYPQ6drwux"
        "axMoQu9FnkN0mktqnqG7itVaQMpGZcXD1Sf3WCgSTpea5IyNKJ29AgzrVUieaVRDjPF0EASNbTq6"
        "3I2dyDHrx0H9LpmzpJUPgP5eKG8K97frQGRJK3MUdCZie1/YE4e0AgOynu/z1TotuiwTILjcUgfy"
        "bm8mvNQI+QpwmP23+yXz+XW3ngXKdmueURTWW4F7ItOwizv0feX5OCAzDisle4vY0LjV1ITQiEuH"
        "SzojOzSSCi2X4Y4nSpw5/H/1P5DeOxxekgdYH5z43yd/x+pjwHEMqaQfZ4luJfBfZ7BGLPsERkcY"
        "g+4X7iSBXU+ECp+VJFcVgAUa4ej6v6LNCGV21zMisxldGdSnqCWW8Q8qREKPRwT35U3lEPeWkOjc"
        "xZEOYOJGija/cxUkvsAWki+bBgzxG8dCbPKi8D9v0YnI2ffpVYwMIo3Pna5bmNMcByMVuzbaeE0a"
        "x0n5Af5sf9YwtSppwJMGkW8NAwp13n8MnA/+D84ghgKDgq9OWhcM2o0nG0JKKLEDttlvY/E7Bt8N"
        "hPZEccD4GQ15Fi7+az9PXwoFyFlLiTPUCk/4WY+aLbeY+CzfQmoxg+y9RBSyC22C6wzTaYuEKq2X"
        "LNYhIfqnipm75iEMl/CfW7ouqEdwnN8JnAijk60ApOLYy8QJw82rpM7UVY4HIm47pu6KC0mAQ8c7"
        "nlWBC35ysXotThwvhTjDmU/keLMi2KIC//fc0+lfM9em1QXY6VUD4M2vxNZtq8iEfFZIztpu6xrv"
        "6LYBHdyVuwrtMb9vTja+aT7MtQvGPv90Z58wKKH4dtV0a/Fbeoo/SjRryHV1FxCjKI6t1LOeOfEg"
        "q/GLhRx1kyW0IybX8FTIR2urmlGR2P/JEOcE7D5SDdCFKwtrBiF6a8tag5er8uRYf60BAAA="
    ),
    "/photos/evidence-board.webp": (
        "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"
        "AV6UvvOTww2ijPNNQAA="
    ),
    "/photos/card-phone.webp": (
        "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"
    ),
}

NAV = [
    ("/", "Check", "check"),
    ("/forensics", "Forensics", "forensics"),
    ("/haggle", "Haggle", "haggle"),
    ("/warning", "Warning", "warning"),
    ("/evidence", "Evidence", "evidence"),
]

PAGE_CSS = r"""
  /* hallmark · genre: editorial · macrostructure: corkboard evidence wall
     copied from Pinterest refs: full-bleed cork, map centre, pinned
     clippings, red string, yellow sticky notes, newspaper columns.
     critique: no dark SaaS cards, no eyebrows, no tracked caps. */
  @font-face{font-family:'Archivo';font-style:normal;font-weight:400 800;font-display:swap;src:url(/fonts/archivo.woff2) format('woff2')}
  @font-face{font-family:'Caveat';font-style:normal;font-weight:700;font-display:swap;src:url(/fonts/caveat.woff2) format('woff2')}
  @font-face{font-family:'Newsreader';font-style:normal;font-weight:400 700;font-display:swap;src:url(/fonts/newsreader.woff2) format('woff2')}
  @font-face{font-family:'Special Elite';font-style:normal;font-weight:400;font-display:swap;src:url(/fonts/special-elite.woff2) format('woff2')}
  :root{
    --cork:#9e6d37; --cork-deep:#8a5a2b; --wood:#5d3a1a; --wood-dark:#3f2712;
    --paper:#f6efdc; --paper-bright:#fffaf0; --news:#efe6cf;
    --ink:#241708; --ink-soft:#4d3a20; --muted:#77613d;
    --red:#c1271b; --red-bright:#d92d20; --amber:#a85a06;
    --neutral:#5c5344; --marker:#ffe14d; --marker-red:#ffb59d;
    --sticky:#ffe45e; --sticky-ink:#3a2c05; --line:#c9b586;
    --tape:rgba(255,228,94,.62); --shadow:rgba(43,24,5,.45);
    --pin-hi:rgba(255,255,255,.8); --green:#1e6b34; --warn-bg:#fdecea;
    --warn-ink:#7a1a14; --white:#ffffff;
    --type:"Special Elite","Courier New",Courier,monospace;
    --news-font:"Newsreader",Georgia,"Times New Roman",serif;
    --sans:"Archivo",-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
    --hand:"Caveat","Segoe Script",cursive;
    --cork-grain:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='240' height='240'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.55' numOctaves='2'/%3E%3CfeColorMatrix values='0 0 0 0 0.35 0 0 0 0 0.2 0 0 0 0 0.05 0 0 0 0.95 0'/%3E%3C/filter%3E%3Crect width='240' height='240' filter='url(%23n)'/%3E%3C/svg%3E");
    --map-lines:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='360' height='280' viewBox='0 0 360 280'%3E%3Cg fill='none' stroke='%23a68d5f' stroke-width='1.4' opacity='0.65'%3E%3Cpath d='M0 60 C90 40 150 110 360 70'/%3E%3Cpath d='M0 170 C120 140 200 220 360 180'/%3E%3Cpath d='M70 0 C90 90 40 190 110 280'/%3E%3Cpath d='M230 0 C210 80 290 170 250 280'/%3E%3Cpath d='M0 250 C140 220 240 270 360 240'/%3E%3Cpath d='M140 0 L180 280' stroke-dasharray='5 6'/%3E%3Ccircle cx='180' cy='140' r='46'/%3E%3Ccircle cx='180' cy='140' r='86' stroke-dasharray='3 7'/%3E%3C/g%3E%3C/svg%3E");
  }
  *{box-sizing:border-box}
  html{scroll-behavior:smooth;overflow-x:clip}
  body{margin:0;color:var(--ink);font-family:var(--sans);line-height:1.5;
       overflow-x:clip;overflow-wrap:anywhere;
       background-color:var(--cork);
       background-image:var(--cork-grain),var(--cork-grain);
       background-size:240px 240px,97px 97px;
       background-position:0 0,53px 31px}
  /* wood frame round the whole board, like ref 1 and ref 3 */
  body::before{content:"";position:fixed;inset:0;z-index:60;pointer-events:none;
       border:12px solid var(--wood);
       box-shadow:inset 0 0 0 2px var(--wood-dark),
                  inset 0 0 42px var(--shadow)}
  @view-transition{navigation:auto}
  ::view-transition-old(root){animation:vt-out .16s ease-in both}
  ::view-transition-new(root){animation:vt-in .26s ease-out both}
  @keyframes vt-out{to{opacity:0;transform:translateY(-6px)}}
  @keyframes vt-in{from{opacity:0;transform:translateY(10px)}}
  @keyframes rise{from{opacity:0;transform:translateY(14px)}
                  to{opacity:1;transform:none}}
  main{max-width:1280px;margin:0 auto;padding:18px 30px 72px}
  main>*{animation:rise .45s cubic-bezier(.2,.8,.3,1) both;
         animation-delay:var(--d,0s)}
  ::selection{background:var(--marker);color:var(--ink)}
  :focus-visible{outline:3px solid var(--red);outline-offset:2px}

  /* Header: wood strip, brand on a torn label, paper tab nav */
  header{position:sticky;top:0;z-index:40;background:var(--wood);
         border-bottom:3px solid var(--wood-dark);
         box-shadow:0 4px 14px var(--shadow)}
  .navwrap{max-width:1280px;margin:0 auto;padding:10px 30px;
           display:flex;flex-wrap:wrap;align-items:center;gap:8px 26px}
  .brand{display:flex;align-items:center;gap:11px;text-decoration:none;
         color:var(--ink);background:var(--paper);padding:6px 14px 6px 8px;
         transform:rotate(-1.2deg);box-shadow:3px 4px 0 var(--shadow);
         font-family:var(--type);font-size:22px;line-height:1.05}
  .brand img{width:34px;height:34px}
  .brand small{display:block;font-family:var(--hand);font-size:16px;
               color:var(--red);margin-top:1px}
  .brand:hover{transform:rotate(-.3deg)}
  nav{display:flex;gap:7px;overflow-x:auto;scrollbar-width:none;
      -webkit-overflow-scrolling:touch;margin-left:auto;padding:4px 2px}
  nav::-webkit-scrollbar{display:none}
  nav a{flex:0 0 auto;text-decoration:none;color:var(--ink);
        background:var(--news);font-family:var(--type);font-size:14px;
        padding:9px 13px;min-height:44px;display:flex;align-items:center;
        box-shadow:2px 3px 0 var(--shadow);
        transition:transform .15s ease,background .15s ease}
  nav a:nth-child(odd){transform:rotate(-1deg)}
  nav a:nth-child(even){transform:rotate(.8deg)}
  nav a:hover{background:var(--paper-bright);transform:rotate(0) translateY(-2px)}
  nav a:active{transform:translateY(2px)}
  nav a.active{background:var(--sticky);color:var(--sticky-ink);
               box-shadow:2px 3px 0 var(--shadow),inset 0 -4px 0 var(--red)}

  /* Type: typewriter heads, newspaper body, hand-written tags */
  h1{font-family:var(--type);font-weight:400;font-size:34px;
     margin:6px 0 0;line-height:1.18;max-width:30ch;overflow-wrap:break-word}
  h1 .hl{background:var(--marker);padding:0 5px;
         box-decoration-break:clone;-webkit-box-decoration-break:clone;
         box-shadow:inset 0 -3px 0 var(--red)}
  .pitch{font-family:var(--news-font);font-size:17px;margin:10px 0 0;
         color:var(--ink-soft);max-width:58ch}
  .pitch strong{color:var(--ink)}
  .sub{font-family:var(--news-font);color:var(--ink-soft);font-size:16.5px;
       margin:8px 0 16px;max-width:64ch}
  h2{font-family:var(--type);font-weight:400;font-size:26px;
     margin:40px 0 8px;color:var(--ink);
     background:var(--paper);display:inline-block;padding:5px 14px;
     transform:rotate(-.8deg);box-shadow:3px 4px 0 var(--shadow)}
  .count{font-family:var(--news-font);color:var(--ink-soft);font-size:16px;
         margin:6px 0 12px;max-width:70ch}
  /* handwritten tag, not an eyebrow: sentence case, marker hand */
  .case-label{font-family:var(--hand);font-size:21px;font-weight:700;
     color:var(--red);line-height:1.1}
  .case-label.on-dark{display:inline-block;background:var(--sticky);
     color:var(--sticky-ink);padding:3px 12px 5px;transform:rotate(-2deg);
     box-shadow:2px 3px 0 var(--shadow)}

  /* Pinned paper sheets and clippings */
  .paper,.flat-row,.verdict,.empty,.legend,.details,details,.script{
    background:var(--paper);color:var(--ink);
    box-shadow:6px 8px 0 var(--shadow)}
  .flat-row{padding:20px;margin-top:20px;position:relative;
            animation:rise .4s cubic-bezier(.2,.8,.3,1) both;
            animation-delay:var(--d,0s)}
  .flat-row:nth-of-type(odd){transform:rotate(-.35deg)}
  .flat-row h3{font-family:var(--type);font-weight:400;font-size:20px;
               margin:3px 0 8px}
  .flat-row p{margin:8px 0 0;font-family:var(--news-font);font-size:17px;
              color:var(--ink-soft)}
  .flat-row p strong{color:var(--ink)}
  .pin{position:absolute;top:-10px;left:50%;width:20px;height:20px;
       margin-left:-10px;border-radius:50%;background:var(--red-bright);
       border:2px solid var(--warn-ink);
       box-shadow:2px 4px 5px var(--shadow);z-index:5}
  .pin::after{content:"";position:absolute;top:3px;left:4px;width:6px;
       height:6px;border-radius:50%;background:var(--pin-hi)}
  .tape{position:absolute;top:-14px;left:50%;width:118px;height:28px;
        margin-left:-59px;background:var(--tape);transform:rotate(-2deg);
        border-left:1px dashed var(--muted);
        border-right:1px dashed var(--muted);z-index:5}
  .tag-note{position:absolute;z-index:6;background:var(--sticky);
       color:var(--sticky-ink);font-family:var(--hand);font-weight:700;
       font-size:22px;padding:2px 10px 4px;box-shadow:2px 3px 0 var(--shadow)}


  /* Real photos pinned to the board: white print border, tape/pin,
     handwritten caption. Aspect-ratio boxes, so no layout shift. */
  .photo-print{margin:0;background:var(--paper-bright);
       padding:8px 8px 6px;box-shadow:5px 7px 0 var(--shadow);
       position:relative;transform:rotate(2deg)}
  .photo-print img{display:block;width:100%;height:auto;
       aspect-ratio:4/5;object-fit:cover;object-position:center 20%}
  .photo-print figcaption{font-family:var(--hand);font-weight:700;
       font-size:19px;line-height:1.1;color:var(--ink-soft);
       padding:6px 2px 2px;text-align:center}
  .intro-grid{display:grid;grid-template-columns:minmax(0,1fr) 168px;
       gap:20px;align-items:start}
  .photo-wide{transform:rotate(-.6deg);margin:0;padding:9px 9px 7px}
  .photo-wide img{aspect-ratio:16/10;object-position:center 42%}
  .photo-wide figcaption{text-align:left;font-size:19px;padding-left:4px}
  .page-head{display:grid;gap:18px;align-items:stretch;margin-bottom:8px}
  .head-sheet{background:var(--paper);position:relative;padding:18px 22px 16px;
       transform:rotate(-.5deg);box-shadow:6px 8px 0 var(--shadow)}
  .head-sheet .pitch{max-width:52ch}
  .head-list{list-style:none;margin:16px 0 2px;padding:0;
       font-family:var(--news-font);font-size:16.5px;color:var(--ink-soft)}
  .head-list li{padding:7px 0;border-top:1px dashed var(--line)}
  .head-list b{font-family:var(--type);font-weight:400;color:var(--red);
       margin-right:10px}
  .page-head .pitch{margin-top:12px}
  @media (min-width:861px){
    .page-head{grid-template-columns:minmax(0,1fr) 400px;gap:40px}
    .page-head .photo-wide{margin-top:6px}
  }
  .fridge-photo{transform:rotate(-1.6deg);margin:10px auto 16px;max-width:520px}
  .fridge-photo img{aspect-ratio:16/10;object-position:center 30%}
  @media (max-width:640px){
    .intro-grid{grid-template-columns:minmax(0,1fr) 112px;gap:12px}
    .photo-print{padding:6px 6px 5px}
    .photo-print .tape{width:62px;margin-left:-31px;height:20px;top:-10px}
    .photo-print figcaption{font-size:15.5px}
    .photo-wide img{aspect-ratio:21/9}
    .photo-wide figcaption{font-size:16px}
    .head-list b{display:inline-block;min-width:62px;margin-right:4px}
  }
  @media (min-width:861px){
    .fridge-photo{grid-row:span 4;margin:4px 0}
  }

  /* Hero: pinned sheet left, map-and-clippings board right */
  .hero{display:grid;grid-template-columns:minmax(0,1fr);gap:36px;margin-top:8px}
  .hero-left .intro-sheet{background:var(--paper);position:relative;
       padding:16px 22px 15px;transform:rotate(-.7deg);
       box-shadow:6px 8px 0 var(--shadow)}
  .exhibit{padding:15px 22px 16px;position:relative;margin-top:19px;
           transform:rotate(.6deg)}
  .board-card{padding:30px 20px 20px;position:relative;overflow:hidden;
       background-color:var(--news);background-image:var(--map-lines);
       background-size:340px auto;background-position:center;
       transform:rotate(-.8deg)}
  .board-card .string{position:absolute;inset:0;width:100%;height:100%;
       z-index:1;pointer-events:none}
  .board-card .string polyline{fill:none;stroke:var(--red);stroke-width:2.2;
       vector-effect:non-scaling-stroke}
  .board-card .string circle{fill:var(--red-bright);stroke:var(--warn-ink);
       stroke-width:1.4}
  .clipping{background:var(--paper-bright);position:relative;z-index:2;
       box-shadow:4px 5px 0 var(--shadow);padding:14px 16px}
  .board-card .transcript{transform:rotate(1deg);margin-top:16px}
  .board-card .matchline{transform:rotate(-.7deg);margin-top:18px}
  .board-card .nextask{margin-top:20px}
  .board-card .row{position:relative;z-index:2}
  .board-card>.case-label{display:inline-block;margin-left:52px}
  .fingerprint{position:absolute;right:2px;top:44%;transform:rotate(8deg);width:64px;height:80px;
       z-index:1;opacity:.5;color:var(--ink-soft)}
  .fingerprint path{fill:none;stroke:currentColor;stroke-width:2}
  .masthead{font-family:var(--type);font-size:15px;text-align:center;
       border-top:3px double var(--ink);border-bottom:1px solid var(--ink);
       padding:4px 0 5px;margin-bottom:10px}
  .transcript{font-family:var(--news-font);font-size:18px;line-height:1.55;
       color:var(--ink);text-align:left}
  .transcript .from{display:block;font-family:var(--hand);font-size:19px;
       font-weight:700;color:var(--red);margin-bottom:4px;text-align:left}
  .matchline{font-family:var(--news-font);font-size:16.5px;line-height:1.5;
       color:var(--ink-soft)}
  .matchline b{color:var(--red)}

  /* Rubber stamp, Swiss red block from editorial ref */
  .stamp{display:inline-block;font-family:var(--type);text-transform:uppercase;
       line-height:1.15;border:4px double currentColor;padding:7px 16px 6px;
       transform:rotate(-4deg)}
  .stamp.scam{color:var(--red)} .stamp.suspicious{color:var(--amber)}
  .stamp.no_match{color:var(--neutral)} .stamp.saved{color:var(--ink)}
  .board-stamp{position:absolute;top:52px;right:16px;font-size:21px;z-index:7;
       background:var(--paper);
       animation:slam .5s .55s cubic-bezier(.2,1.4,.4,1) both}
  @keyframes slam{0%{transform:scale(2.1) rotate(-14deg);opacity:0}
                  60%{transform:scale(.94) rotate(-2deg);opacity:1}
                  100%{transform:scale(1) rotate(-4deg);opacity:1}}

  /* Paste box: ruled sheet of paper */
  label{font-family:var(--hand);font-weight:700;font-size:22px;
        display:block;margin:10px 0 5px;color:var(--ink)}
  label .opt{font-family:var(--sans);font-weight:400;font-size:13px;
             color:var(--muted)}
  .bubble{position:relative;background:var(--paper-bright);
          border:2px solid var(--ink);padding:4px 12px;
          box-shadow:4px 4px 0 var(--ink);
          transition:transform .18s ease,box-shadow .18s ease}
  .bubble:focus-within{transform:translate(-1px,-1px) rotate(-.2deg);
          box-shadow:6px 6px 0 var(--red)}
  textarea,input[type=text],select{width:100%;font-size:16px;padding:9px 12px;
           border:none;background:transparent;color:var(--ink)}
  .bubble textarea{min-height:104px;resize:vertical;padding:10px 2px;
           line-height:1.6;font-family:var(--type);font-size:15.5px;
           background-image:repeating-linear-gradient(
             transparent,transparent 24px,var(--line) 25px)}
  input[type=text],select{background:var(--paper-bright);
           border:2px solid var(--ink);box-shadow:4px 4px 0 var(--ink);
           font-family:var(--sans)}
  select{min-height:52px}
  textarea:focus,input:focus,select:focus{outline:3px solid var(--marker);
           outline-offset:1px}
  .count-note{font-family:var(--type);font-size:12.5px;color:var(--muted);
              text-align:right;margin:6px 2px 0;min-height:16px}
  .count-note.over{color:var(--red);font-weight:700}

  /* Buttons: red Swiss blocks, paper secondaries */
  .row{display:flex;gap:12px;flex-wrap:wrap;margin-top:12px}
  button,a.btn{font-family:var(--sans);font-size:16.5px;font-weight:800;
         padding:12px 18px;min-height:50px;border:2px solid var(--ink);
         background:var(--red);color:var(--white);cursor:pointer;flex:1;
         min-width:150px;text-align:center;text-decoration:none;
         display:inline-flex;align-items:center;justify-content:center;
         box-shadow:4px 4px 0 var(--ink);
         transition:transform .12s ease,box-shadow .12s ease,
                    background .15s ease}
  button:hover,a.btn:hover{transform:translate(-1px,-1px) rotate(-.3deg);
         box-shadow:5px 5px 0 var(--ink)}
  button:active,a.btn:active{transform:translate(3px,3px);
         box-shadow:1px 1px 0 var(--ink)}
  button.secondary,a.btn.secondary{background:var(--paper);color:var(--ink)}
  button.small,a.btn.small{flex:1 1 30%;font-size:13.5px;padding:11px 9px;
               min-width:0;min-height:48px;font-weight:700}
  button:disabled{opacity:.55;cursor:wait;transform:none;
                  box-shadow:2px 2px 0 var(--ink)}
  .try{margin-top:16px;font-family:var(--hand);font-size:20px;
       font-weight:700;color:var(--ink-soft)}
  .try .row{margin-top:8px}
  .try button{text-align:left;justify-content:flex-start;
              font-family:var(--sans)}

  /* Scanning: checklist pinned up while Pinecone matches */
  .scanning{padding:22px 20px;position:relative;transform:rotate(-.5deg)}
  .scan-steps{list-style:none;margin:12px 0 4px;padding:0;
              font-family:var(--type);font-size:15px}
  .scan-steps li{display:flex;gap:11px;align-items:baseline;
       padding:8px 0;border-bottom:1px dashed var(--line);
       color:var(--muted);opacity:.45;
       animation:scan-on .3s ease both;animation-delay:var(--d,0s)}
  .scan-steps li:last-child{border-bottom:none}
  .scan-steps .box{flex:0 0 auto;width:17px;height:17px;
       border:2px solid var(--ink);position:relative;top:3px;
       background:var(--paper-bright)}
  .scan-steps .box::after{content:"";position:absolute;inset:2px;
       background:var(--red);transform:scale(0);
       animation:scan-fill .25s ease both;
       animation-delay:calc(var(--d,0s) + .28s)}
  @keyframes scan-on{to{opacity:1;color:var(--ink)}}
  @keyframes scan-fill{to{transform:scale(1)}}
  .scan-bar{height:10px;border:2px solid var(--ink);margin-top:16px;
       overflow:hidden;background:var(--paper-bright)}
  .scan-bar i{display:block;height:100%;width:40%;background:var(--red);
       animation:scan-sweep 1.1s ease-in-out infinite alternate}
  @keyframes scan-sweep{from{transform:translateX(-60%)}
                        to{transform:translateX(210%)}}

  /* Verdict sheet */
  #result{margin-top:34px}
  #result,#content,#haggleBox,#haggleResult,#saveResult,#memNote{
    scroll-margin-top:110px}
  #result:empty{margin-top:0}
  .verdict{padding:28px 24px 24px;position:relative;margin-top:20px;
           transform:rotate(-.4deg);
           animation:pop-in .32s cubic-bezier(.2,.8,.3,1) both}
  @keyframes pop-in{0%{transform:scale(.96) translateY(8px) rotate(-1deg);opacity:0}
                    100%{transform:scale(1) translateY(0) rotate(-.4deg);opacity:1}}
  .verdict .stamp{font-size:29px;margin:8px 0 4px;
                  animation:slam .45s .12s cubic-bezier(.2,1.4,.4,1) both}
  .verdict p{margin:12px 0 0;font-family:var(--news-font);font-size:18px;
             color:var(--ink-soft);max-width:58ch}
  .verdict p strong{color:var(--ink)}
  .verdict .channel{font-family:var(--type);font-size:14px;
                    color:var(--muted);line-height:1.7}
  .bar{height:14px;border:2px solid var(--ink);margin:20px 0 8px;
       overflow:hidden;background:var(--paper-bright)}
  .bar i{display:block;height:100%;background:var(--red);width:0;
         transition:width .9s cubic-bezier(.2,.8,.3,1)}
  .verdict.suspicious .bar i{background:var(--amber)}
  .verdict.no_match .bar i{background:var(--neutral)}
  .pct{font-family:var(--type);font-size:38px;color:var(--ink)}
  .match-note{color:var(--muted);font-size:13.5px;font-family:var(--type);
              line-height:1.7}
  .flags{list-style:none;margin:14px 0 0;padding:0}
  .flags li{font-family:var(--news-font);font-size:17px;color:var(--ink);
       padding:7px 0 7px 28px;position:relative;
       border-bottom:1px dashed var(--line)}
  .flags li:last-child{border-bottom:none}
  .flags li::before{content:"!";position:absolute;left:0;top:7px;
       width:19px;height:19px;background:var(--red);color:var(--white);
       font-family:var(--type);font-size:13px;text-align:center;
       line-height:19px;transform:rotate(-5deg)}

  /* Legend clippings, safety sticky note */
  .legend{padding:8px 18px;margin:34px 0 0;transform:rotate(.3deg)}
  .legend .row-item{display:flex;gap:16px;align-items:center;
                    padding:14px 0;border-bottom:1px dashed var(--line)}
  .legend .row-item:last-child{border-bottom:none}
  .legend .stamp{font-size:14px;flex:0 0 auto;min-width:168px;
                 text-align:center}
  .legend span.note{font-family:var(--news-font);color:var(--ink-soft);
                    font-size:16.5px}
  @media (max-width:560px){
    .legend .row-item{flex-direction:column;align-items:flex-start;gap:8px}
  }
  .tri{flex:0 0 auto;width:40px;height:36px;display:flex;align-items:flex-end;
       justify-content:center;color:var(--white);font-weight:800;
       clip-path:polygon(50% 0,100% 100%,0 100%)}
  .tri i{font-style:normal;font-size:21px;line-height:1;padding-bottom:3px}
  .tri.scam{background:var(--red)} .tri.suspicious{background:var(--amber)}
  .tri.no_match{background:var(--neutral)} .tri.saved{background:var(--neutral)}
  .safety{background:var(--sticky);color:var(--sticky-ink);
          padding:20px 22px;font-family:var(--news-font);font-size:17px;
          margin:26px 0 0;transform:rotate(-.6deg);
          box-shadow:6px 8px 0 var(--shadow);position:relative}
  .safety strong{color:var(--red)}

  /* Forensics: newspaper columns, marker, sticky next-ask */
  .original{border-left:4px solid var(--red);padding:6px 0 6px 16px;
            font-family:var(--news-font);font-size:18px;line-height:1.6;
            text-align:justify}
  .when{color:var(--muted);font-size:13px;margin-top:6px;
        font-family:var(--type)}
  .badge{display:inline-block;font-family:var(--type);font-size:11px;
         border:1.5px solid currentColor;padding:1px 6px;vertical-align:1px;
         transform:rotate(-1deg)}
  .badge.seeded{color:var(--amber)} .badge.yours{color:var(--green)}
  .diffbox{background:var(--paper-bright);border:1px solid var(--line);
           padding:16px 18px;font-family:var(--news-font);font-size:17.5px;
           line-height:1.65;margin:12px 0 0;text-align:justify;
           box-shadow:4px 5px 0 var(--shadow)}
  .diffbox .lbl{font-family:var(--hand);font-size:20px;font-weight:700;
                color:var(--red);display:block;margin-bottom:7px}
  mark{padding:1px 3px;color:inherit;
       box-decoration-break:clone;-webkit-box-decoration-break:clone}
  mark.added{background:var(--marker-red);
             box-shadow:inset 0 -3px 0 var(--red)}
  mark.changed{background:var(--marker);
               box-shadow:inset 0 -3px 0 var(--amber)}
  mark.removed{background:var(--news);text-decoration:line-through;
               text-decoration-color:var(--red);text-decoration-thickness:2px}
  .legend-diff{font-family:var(--type);font-size:13px;color:var(--muted);
               line-height:2}
  .nextask{background:var(--sticky);color:var(--sticky-ink);
           padding:18px 20px 16px;font-family:var(--hand);font-size:24px;
           font-weight:600;line-height:1.25;margin-top:14px;position:relative;
           transform:rotate(-1.4deg);box-shadow:5px 6px 0 var(--shadow)}
  .nextask strong{color:var(--red)}
  .nextask .note{color:var(--ink-soft);font-size:13px;margin-top:8px;
                 font-family:var(--type);font-weight:400}
  .share textarea.forward{background:var(--paper-bright);
           border:2px solid var(--ink);min-height:200px;font-size:15px;
           padding:14px;line-height:1.7;font-family:var(--type);
           box-shadow:4px 4px 0 var(--ink)}
  .warn{background:var(--warn-bg);border:2px solid var(--red);
        color:var(--warn-ink);padding:16px 18px;font-size:15.5px;
        margin-top:20px;box-shadow:5px 6px 0 var(--shadow);
        transform:rotate(-.4deg);animation:rise .3s ease-out both}
  .warn .case-label{display:block;margin-bottom:4px}
  .empty{padding:34px 24px 26px;margin-top:22px;position:relative;
         border:2px dashed var(--muted);transform:rotate(-.4deg)}
  .empty .tri{width:56px;height:50px;margin:0 0 14px}
  .empty .tri i{font-size:28px;padding-bottom:5px}
  .empty p{font-family:var(--news-font);color:var(--ink-soft);
           font-size:17.5px;max-width:52ch}
  .empty p strong{color:var(--ink);font-family:var(--type);
                  font-weight:400;font-size:20px}

  /* Evidence index clippings with sticky tags */
  .script{padding:16px 16px 14px;margin-bottom:16px;display:flex;gap:12px;
          justify-content:space-between;align-items:flex-start;
          font-family:var(--news-font);font-size:16.5px;line-height:1.55;
          animation:rise .35s ease-out both;animation-delay:var(--d,0s)}
  .script:nth-child(odd){transform:rotate(-.6deg)}
  .script:nth-child(even){transform:rotate(.5deg)}
  .script .when{font-size:12.5px}
  .script button{flex:0 0 auto;background:none;border:1.5px solid var(--line);
                 box-shadow:none;color:var(--muted);font-size:19px;
                 padding:0;min-width:44px;min-height:44px}
  .script button:hover{color:var(--red);border-color:var(--red);
                       transform:rotate(-4deg)}
  .script button:active{transform:translate(1px,1px);background:var(--warn-bg)}
  .kv{display:flex;justify-content:space-between;gap:16px;padding:9px 0;
      border-bottom:1px dashed var(--line);font-size:15px;text-align:left}
  .kv:last-child{border-bottom:none}
  .kv b{text-align:right;overflow-wrap:anywhere;font-family:var(--type);
        font-size:13.5px;font-weight:400}
  .kv span{color:var(--muted);flex:0 0 auto;font-family:var(--hand);
           font-size:19px;font-weight:700}
  details{margin-top:20px;padding:16px 18px;transform:rotate(.3deg)}
  details summary{font-family:var(--type);cursor:pointer;min-height:44px;
                  display:flex;align-items:center}
  details pre{white-space:pre-wrap;font-family:var(--type);font-size:12px;
              color:var(--ink-soft);max-height:340px;overflow:auto}

  /* Haggle seller transcript clipping */
  .seller-price{font-family:var(--type);font-size:42px;display:inline-block;
                color:var(--red);transform:rotate(-2deg)}
  .signal{display:flex;gap:12px;padding:11px 0;
          border-bottom:1px dashed var(--line);font-size:15.5px;
          text-align:left;animation:rise .35s ease-out both;
          animation-delay:var(--d,0s)}
  .signal:last-child{border-bottom:none}
  .signal .dot{flex:0 0 auto;width:25px;height:25px;color:var(--white);
               font-family:var(--type);text-align:center;line-height:25px;
               transform:rotate(-5deg)}
  .signal.on .dot{background:var(--red);animation:slam .4s ease-out both}
  .signal.off .dot{background:var(--neutral)}
  .signal small{color:var(--muted);display:block;margin-top:2px}
  .chip{display:flex;gap:10px;align-items:flex-start;background:var(--sticky);
        color:var(--sticky-ink);padding:16px 18px;
        font-family:var(--news-font);font-size:16.5px;margin-top:18px;
        box-shadow:5px 6px 0 var(--shadow);transform:rotate(-.7deg)}
  .chip button{flex:0 0 auto;background:none;box-shadow:none;
        border:1.5px solid var(--muted);color:var(--ink-soft);font-size:16px;
        padding:0;min-width:44px;min-height:44px}
  .chip button:hover{color:var(--red);border-color:var(--red)}
  .typing{font-family:var(--type);font-size:15px;color:var(--ink-soft)}
  .typing i{display:inline-block;width:7px;height:7px;border-radius:50%;
       background:var(--red);margin-left:5px;
       animation:blink 1s ease-in-out infinite}
  .typing i:nth-child(2){animation-delay:.18s}
  .typing i:nth-child(3){animation-delay:.36s}
  @keyframes blink{0%,100%{opacity:.25;transform:translateY(0)}
                   50%{opacity:1;transform:translateY(-3px)}}

  /* Next-step clippings */
  .next-steps{display:grid;grid-template-columns:minmax(0,1fr);gap:18px;
              margin-top:18px}
  .next-steps a{display:block;background:var(--paper);color:var(--ink);
       text-decoration:none;padding:18px;position:relative;
       box-shadow:5px 7px 0 var(--shadow);
       transition:transform .15s ease,box-shadow .15s ease}
  .next-steps a:nth-child(odd){transform:rotate(-.8deg)}
  .next-steps a:nth-child(even){transform:rotate(.7deg)}
  .next-steps a:hover{transform:rotate(0) translateY(-3px);
       box-shadow:7px 9px 0 var(--shadow)}
  .next-steps a:active{transform:translate(2px,2px);
       box-shadow:2px 2px 0 var(--shadow)}
  .next-steps b{font-family:var(--type);font-weight:400;font-size:19px;
       display:block;margin-top:4px}
  .next-steps span.note{font-family:var(--news-font);
       color:var(--ink-soft);font-size:16px}

  footer{margin-top:48px;background:var(--paper);color:var(--ink-soft);
         font-family:var(--type);font-size:13px;line-height:1.8;
         padding:14px 18px;transform:rotate(-.3deg);
         box-shadow:5px 6px 0 var(--shadow)}
  footer a{color:var(--red)}

  @media (max-width:640px){
    body::before{border-width:7px}
    main{padding:14px 18px 56px}
    .navwrap{padding:9px 16px}
    h1{font-size:22.5px}
    .pitch{font-size:15px}
    .brand{font-size:19px}
    .brand small{display:none}
    .brand img{width:30px;height:30px}
    nav{margin-left:0;width:100%;display:grid;
        grid-template-columns:repeat(5,minmax(0,1fr));overflow:visible}
    nav a{padding:8px 1px;font-size:10.5px;justify-content:center;
          transform:none;white-space:nowrap;letter-spacing:-.3px}
    .hero{gap:30px}
    .exhibit,.board-card,.hero-left .intro-sheet{padding:15px 16px}
    .bubble textarea{min-height:74px}
    .board-stamp{font-size:16px;top:46px;right:10px}
    .verdict .stamp{font-size:22px}
    .nextask{font-size:22px}
    #result,#content,#haggleBox,#haggleResult{scroll-margin-top:170px}
  }

  /* Desktop / tablet: the whole board, not a phone column */
  .haggle-controls,.add-card{padding:22px 20px 20px;position:relative;
                             margin-top:20px}
  .haggle-controls{transform:rotate(-.5deg)}
  .add-card{transform:rotate(.4deg)}
  .diff-pair{display:grid;grid-template-columns:minmax(0,1fr);gap:0}
  @media (min-width:861px){
    main{padding:16px 36px 80px}
    .navwrap{padding:10px 36px}
    h1{font-size:42px}
    .page-check h1{font-size:36px;max-width:20ch}
    .hero{grid-template-columns:minmax(0,1.04fr) minmax(0,.96fr);
          gap:44px;align-items:start}
    .board-card{position:sticky;top:104px;margin-top:34px}
    .bubble textarea{min-height:66px}
    #result{display:grid;grid-template-columns:minmax(0,1.08fr) minmax(0,.92fr);
            gap:24px;align-items:start}
    #result>*{margin-top:0}
    #result>.row,#result>.warn,#result>.scanning,#result>p{grid-column:1/-1}
    .legend{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));padding:0}
    .legend .row-item{flex-direction:column;align-items:flex-start;gap:12px;
          padding:20px;border-bottom:none;
          border-right:1px dashed var(--line)}
    .legend .row-item:last-child{border-right:none}
    .legend .stamp{min-width:0}
    .safety{columns:2;column-gap:40px;padding:22px 24px}
    .next-steps{grid-template-columns:repeat(4,minmax(0,1fr));gap:20px}
    .page-forensics #content,.page-warning #content{
          display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);
          gap:24px;align-items:start;margin-top:26px}
    .page-forensics #content>*,.page-warning #content>*{margin-top:0}
    .page-forensics #content>.diff-row,
    .page-forensics #content>.empty,.page-warning #content>.empty,
    .page-forensics #content>.warn,.page-warning #content>.warn{
          grid-column:1/-1}
    .diff-pair{grid-template-columns:minmax(0,1fr) minmax(0,1fr);
               gap:20px;margin-top:12px}
    .diff-pair .diffbox{margin-top:0}
    .diff-pair .diffbox:first-child{transform:rotate(-.6deg)}
    .diff-pair .diffbox:last-child{transform:rotate(.6deg)}
    .fridge{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);
            gap:4px 36px}
    .fridge .case-label,.fridge h3{grid-column:1/-1}
    .haggle-grid{display:grid;
          grid-template-columns:minmax(0,.92fr) minmax(0,1.08fr);
          gap:28px;align-items:start;margin-top:8px}
    .signals-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);
                  gap:0 28px}
    #brain{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);
           gap:24px;align-items:start;margin-top:26px}
    #brain>*{margin-top:0}
    #brain>details,#brain>.scanning,#brain>.warn{grid-column:1/-1}
    .add-grid{display:grid;
          grid-template-columns:minmax(0,1.25fr) minmax(0,.75fr);
          gap:28px;align-items:start}
    #list{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));
          gap:20px;align-items:start}
    #list .script{margin-bottom:0;height:100%}
    .empty .row{max-width:760px}
  }
  @media (min-width:861px) and (max-width:1100px){
    main{padding:22px 28px 68px}
    .navwrap{padding:10px 28px}
    nav a{padding:9px 10px;font-size:13px}
    h1{font-size:36px} .page-check h1{font-size:38px}
    .hero{gap:32px}
    .next-steps{grid-template-columns:repeat(2,minmax(0,1fr))}
    #list{grid-template-columns:repeat(2,minmax(0,1fr))}
    .legend .stamp{font-size:12px;padding:6px 9px 5px}
    .legend .row-item{padding:16px}
    .signals-grid{grid-template-columns:minmax(0,1fr)}
  }
  @media (min-width:641px) and (max-width:860px){
    main{padding:20px 28px 64px}
    h1{font-size:38px}
    .next-steps{grid-template-columns:repeat(2,minmax(0,1fr))}
    #list{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px}
  }
  @media (prefers-reduced-motion:reduce){
    *,*::before,*::after{animation:none !important;
      transition:none !important;scroll-behavior:auto !important}
    .bar i{transition:none !important}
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
    "Matching it against known scam scripts in memory",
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
function brainNote(r){
  return /pinecone/i.test(r.embedding||"") && !/local|fallback/i.test(r.embedding||"")
    ? "matched in Pinecone memory"
    : "matched against the local copy of the script memory";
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
      <span class="match-note">${receipt(best)}<br>${esc(brainNote(r))}</span></p>` + flagList;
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
      : "local script memory only (Pinecone not connected on this copy)";
    $("evidence").innerHTML =
      "Brain: <strong>"+esc(brain)+"</strong>"+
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
   <div class="intro-sheet">
    <span class="pin"></span>
    <div class="intro-grid">
     <div>
  <span class="case-label">Scam forensics lab — case file open</span>
  <h1>Your mum just got a <span class="hl">fake bank alert</span>.
      She's about to send the money.</h1>
  <p class="pitch">Paste the message here first. We match it against
     <strong>known scam scripts in memory</strong>, show exactly what
     the scammer changed, predict what they'll ask next — and stamp it
     before anyone clicks, replies or pays.</p>
     </div>
     <figure class="photo-print">
      <span class="tape" aria-hidden="true"></span>
      <img src="/photos/mum-alert.webp" width="880" height="1100"
           fetchpriority="high" decoding="async"
           alt="An older woman frowning at her phone as she reads a message">
      <figcaption>the alert just landed</figcaption>
     </figure>
    </div>
   </div>
    <section class="paper exhibit" aria-label="Check a message">
      <span class="pin"></span>
      <span class="tag-note" style="top:-16px;right:18px;transform:rotate(3deg)">exhibit A</span>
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
      <svg class="string" viewBox="0 0 100 100" preserveAspectRatio="none"
           aria-hidden="true">
        <polyline points="6,5 50,2 94,8"/>
        <circle cx="6" cy="5" r="0.45"/><circle cx="50" cy="2" r="0.45"/>
        <circle cx="94" cy="8" r="0.45"/>
      </svg>
      <svg class="fingerprint" viewBox="0 0 64 80" aria-hidden="true">
        <path d="M32 8a24 30 0 0 1 24 30c0 14-4 24-8 34"/>
        <path d="M32 18a15 20 0 0 1 15 20c0 12-3 22-6 32"/>
        <path d="M32 28a7 11 0 0 1 7 11c0 10-2 20-4 31"/>
        <path d="M32 8a24 30 0 0 0-24 30c0 12 3 22 7 32"/>
        <path d="M32 18a15 20 0 0 0-15 20c0 11 2 21 5 31"/>
        <path d="M32 28a7 11 0 0 0-7 11c0 9 1 19 3 30"/>
      </svg>
      <span class="pin"></span>
      <span class="tag-note" style="top:10px;left:14px;transform:rotate(-5deg)">#1</span>
      <span class="tag-note" style="bottom:84px;right:12px;transform:rotate(4deg)">#3 related?</span>
      <span class="case-label">Already analysed — example</span>
      <span class="stamp scam board-stamp">Scam match</span>
      <div class="transcript clipping">
        <div class="masthead">The Daily Alert</div>
        <span class="from">Incoming · SMS · unknown number</span>
        “Dear customer, your account will be
        <mark class="added">frozen today</mark>. Verify your account
        <mark class="changed">now using this link</mark> to
        <mark class="added">remove the restriction</mark>”
      </div>
      <p class="matchline clipping">Matched in memory: <b>Bank impersonation /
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
  <div class="page-head"><div class="head-sheet"><span class="pin"></span>
  <span class="case-label">Exhibits 1–3</span>
  <h1>Forensics</h1>
  <p class="pitch">The evidence behind the stamp: the original script,
     <strong>what the scammer changed</strong>, and what they will
     likely ask next.</p>
  <ul class="head-list">
    <li><b>1</b>The original script it matched, labelled seeded or yours</li>
    <li><b>2</b>Added, dropped and swapped phrases, highlighted</li>
    <li><b>3</b>The next ask, before they make it</li>
  </ul>
  </div>
  <figure class="photo-print photo-wide">
    <span class="pin" aria-hidden="true"></span>
    <img src="/photos/evidence-board.webp" width="1280" height="854"
         loading="lazy" decoding="async"
         alt="A corkboard of pinned photos and maps joined by red string, a hand pointing at a clue">
    <figcaption>every script leaves string back to the original</figcaption>
  </figure></div>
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
    <figure class="photo-print fridge-photo">
      <span class="tape" aria-hidden="true"></span>
      <img src="/photos/mum-sofa.webp" width="1100" height="688"
           loading="lazy" decoding="async"
           alt="An older woman on her sofa reading a message on her phone">
      <figcaption>send the warning before she replies</figcaption>
    </figure>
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
  <div class="page-head"><div class="head-sheet"><span class="pin"></span>
  <span class="case-label">Lab records</span>
  <h1>Evidence</h1>
  <p class="pitch">Which brain is actually running, what it last did,
     and the scam scripts in memory. No pretending: if Pinecone is not
     connected, this page says so plainly.</p>
  <ul class="head-list">
    <li><b>Mode</b>Pinecone on the live copy, local memory elsewhere</li>
    <li><b>Calls</b>Every Pinecone call counted, last one on record</li>
    <li><b>Memory</b>All 11 seeded scripts, open to read</li>
  </ul>
  </div>
  <figure class="photo-print photo-wide">
    <span class="tape" aria-hidden="true"></span>
    <img src="/photos/card-phone.webp" width="1100" height="688"
         loading="lazy" decoding="async"
         alt="Hands holding a bank card in one hand and a phone in the other">
    <figcaption>what the script is after: the card, the code, the transfer</figcaption>
  </figure></div>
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
      ${kv("Configured mode", ev.configured_mode === "pinecone" ? "Pinecone" : "local demo seed")}
      ${kv("Last mode that ran", ev.last_effective_mode || "nothing yet")}
      ${kv("Embedding", /local/i.test(ev.embedding||"")
        ? "local hashing embedding (512d), Pinecone not connected on this copy, paraphrase matching is weaker"
        : ev.embedding)}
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
<meta name="theme-color" content="#b57e46">
<link rel="preload" href="/fonts/special-elite.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="/fonts/caveat.woff2" as="font" type="font/woff2" crossorigin>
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
        elif path in PHOTO_B64:
            self._send(base64.b64decode(PHOTO_B64[path]), "image/webp",
                       head=head, cache="public, max-age=604800, immutable")
        elif path in FONT_B64:
            self._send(base64.b64decode(FONT_B64[path]), "font/woff2",
                       head=head, cache="public, max-age=604800, immutable")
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
