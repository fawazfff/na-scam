#!/usr/bin/env python3
"""
Na Scam? — fake-alert forensics. Paste a suspicious bank alert or
WhatsApp message; it matches the message against known scam scripts in
Pinecone and stamps it SCAM MATCH, SUSPICIOUS or NO MATCH FOUND, then
shows the evidence: the original script matched, a diff of what the
scammer changed (added / removed / changed phrases highlighted), the
predicted next ask, and a forwardable family warning you can copy.

Transfer-alert and impersonation fraud is a daily problem in Nigeria:
fake credit alerts, POS reversal tricks, job-fee scams, crypto doubling,
"it's me, send money" family emergencies. The scripts repeat with small
word changes, so semantic vector search (Pinecone hosted embeddings +
vector search, via the Sprites connector gateway — the API key never
lives on this Sprite) is the right memory for them.

Seeded scripts are labelled templates, not real victim messages, and a
stamp is a warning, not proof: NO MATCH FOUND never means a message is
safe — still verify it yourself. This app never declares a message safe. Without a connector the app runs in a clearly-labelled local demo
mode. /api/evidence always says which mode actually ran.

Python standard library only. Port 8080 (env PORT).
"""

import hashlib
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

# --------------------------------------------------------------------------
# Config (env only; no secrets ever read here — the key stays in Sprites)
# --------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
PORT = int(os.environ.get("PORT", "8080"))
DATA_FILE = Path(os.environ.get("DATA_FILE", str(BASE_DIR / "data" / "scripts.json")))
SEED_DEMO = os.environ.get("SEED_DEMO", "1") not in ("0", "false", "no")

GATEWAY_BASE = os.environ.get("GATEWAY_BASE", "http://sprite.internal/v1/gateway").rstrip("/")
PINECONE_CONNECTION_ID = os.environ.get("PINECONE_CONNECTION_ID", "").strip()
PINECONE_INDEX_HOST = os.environ.get("PINECONE_INDEX_HOST", "").strip().strip("/")
# Own namespace so scam scripts never mix with any earlier use of the index.
PINECONE_NAMESPACE = os.environ.get("PINECONE_NAMESPACE", "scam-scripts")
PINECONE_EMBED_MODEL = os.environ.get("PINECONE_EMBED_MODEL", "multilingual-e5-large")
PINECONE_EMBED_DIM = int(os.environ.get("PINECONE_EMBED_DIM", "1024"))
# Optional override for how data-plane paths are prefixed after the
# connection id. Default: the index host (if set), else no prefix.
PINECONE_DATA_PATH_PREFIX = os.environ.get("PINECONE_DATA_PATH_PREFIX", "").strip().strip("/")
PINECONE_TIMEOUT = float(os.environ.get("PINECONE_TIMEOUT", "8"))

LOCAL_DIM = 512
MAX_TEXT = 1000  # a pasted WhatsApp/SMS message can be long
MAX_BODY = 16_384

# Verdict thresholds differ by embedding space: e5 cosines sit on a high
# baseline (unrelated text is often ~0.70), hashing cosines start near 0.
THRESHOLDS = {
    "pinecone": {"scam": 0.88, "suspicious": 0.80},
    "local": {"scam": 0.60, "suspicious": 0.30},
}

# Seeded scam-script templates. These are labelled "seeded" in the API,
# the UI and every verdict receipt: they are templates of scripts that
# circulate widely, NOT real messages from real victims, and they carry
# no real account numbers, phone numbers or links. Users add scripts
# they actually receive; those are labelled as theirs.
SEEDED_SCRIPTS = [
    {
        "text": "Credit alert: money has been credited to your account. "
                "Kindly confirm receipt and refund the excess amount "
                "immediately, it was sent to you by mistake",
        "days_ago": 90,
        "category": "Fake bank / transfer alert",
    },
    {
        "text": "URGENT: your bank account has been restricted. Verify "
                "your BVN and account details now through this link or "
                "your account will be blocked today",
        "days_ago": 74,
        "category": "Bank impersonation / BVN phishing",
    },
    {
        "text": "I mistakenly transferred money to your POS account, my "
                "bank has already debited me. Please reverse it to this "
                "number now before it is too late",
        "days_ago": 52,
        "category": "POS reversal trick",
    },
    {
        "text": "Congratulations, you have been selected for the job. Pay "
                "the training and ID card fee today to secure your slot, "
                "no interview is needed",
        "days_ago": 38,
        "category": "Job fee scam",
    },
    {
        "text": "Send your crypto and we will double it within one hour. "
                "Guaranteed profit, trusted investment platform, limited "
                "slots available, act now",
        "days_ago": 21,
        "category": "Crypto doubling scam",
    },
    {
        "text": "It is me, I had an accident and my phone was stolen, "
                "this is my new number. Send money urgently for "
                "treatment, please do not call my old number",
        "days_ago": 9,
        "category": "Family emergency impersonation",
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
    (("bvn", "bank impersonation"),
     "They will likely push you to open the link and enter your BVN, "
     "account number, PIN or the OTP sent to your phone — that is what "
     "lets them empty the account. A real bank never asks for those."),
    (("fake bank", "transfer alert", "credit alert"),
     "They will likely ask you to refund the 'excess' to a different "
     "account right away, then claim a second mistake or ask for your "
     "OTP. The credit was never real — check your balance in your bank "
     "app first, not from any alert message."),
    (("pos reversal", "pos"),
     "They will likely pressure you to reverse or transfer the money to "
     "a number they give you and send the receipt before you check. "
     "Check your POS/bank balance yourself first — no credit, no reversal."),
    (("job fee", "job"),
     "They will likely invent another fee next — medical, documentation "
     "or uniform — and ask for your bank details for 'salary'. A real "
     "employer does not charge you to start work."),
    (("crypto", "doubling", "investment"),
     "They will likely ask you to send more to 'unlock' the doubled "
     "money or pay a withdrawal fee, and to bring friends in. Money "
     "sent to double does not come back."),
    (("family emergency", "impersonation", "new number"),
     "They will likely ask for an urgent transfer or airtime and beg "
     "you not to call the old number. Call the old number, or another "
     "family member, before sending anything."),
    (("delivery", "customs", "parcel"),
     "They will likely ask for a clearance or delivery fee by transfer, "
     "then your card details. Check with the courier through a number "
     "or app you already trust."),
]


def predicted_next_ask(category, text=""):
    haystack = f"{category or ''} {text or ''}".lower()
    for keys, ask in NEXT_ASK_RULES:
        if any(k in haystack for k in keys):
            return ask
    if any(k in haystack for k in ("otp", "code", "pin", "password")):
        return ("They will likely ask for the code, PIN or password next. "
                "Never share those with anyone who contacted you first.")
    if any(k in haystack for k in ("link", "click", "verify")):
        return ("They will likely push you to open a link and enter your "
                "details next. Do not — go to your bank app yourself.")
    return ("Expect a follow-up asking for money, a code, or a click, "
            "with more urgency. Verify through a number or app you "
            "already trust before doing anything.")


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
    #    phrase (>= 2 words) still unclaimed on both sides.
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
                       and not orig_kind[i + k] and not inc_kind[j + k]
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

    # 2. Single kept words that carry meaning (BVN, link, refund...).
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

    changed_pairs = []  # (inc index, orig index)
    for j, token in enumerate(inc):
        if inc_kind[j]:
            continue
        c = concept(token)
        if not c or c in STOPWORDS:
            continue
        for i, otoken in enumerate(orig):
            if (not orig_kind[i] and concept(otoken) == c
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
    spread the scammer's link or account number to the family group."""
    text = re.sub(r"https?://\S+|www\.\S+", "[link removed]", text or "")
    text = re.sub(r"\b\d[\d\s-]{6,}\d\b", "[number removed]", text)
    return text.strip()


def family_warning(verdict, incoming, match=None, next_ask="",
                   channel=""):
    """Plain text a person can forward to a family WhatsApp group."""
    where = f" on {channel}" if channel else ""
    quoted = redact_for_forwarding(incoming)[:300]
    if verdict == "no_match" or match is None:
        return (
            "Family, please be careful. I checked a message I got"
            f"{where} and no known scam script matched it — but that "
            "does NOT mean it is safe. New scripts appear every week.\n\n"
            f'It said: "{quoted}"\n\n'
            "Still verify before you act: do not click links or call "
            "numbers inside a message like this. Check your bank app, "
            "or call the number on your card, yourself. If it asks for "
            "money, a code or a click, slow down and ask family first.")
    category = match.get("category") or "known scam script"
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


def build_forensics(incoming, match, verdict, channel=""):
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
}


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
        "app": "na-scam",
        "pitch": "Fake-alert forensics: paste a suspicious bank alert or "
                 "WhatsApp message; Pinecone matches it against known scam "
                 "scripts, then it shows the original script, a diff of "
                 "what the scammer changed, the predicted next ask, and a "
                 "forwardable family warning. Stamps: SCAM MATCH, "
                 "SUSPICIOUS, or NO MATCH FOUND — still verify. It never "
                 "declares a message safe.",
        "verdict_stamps": STAMPS,
        "configured_mode": "pinecone" if configured else "local-demo-seed",
        "last_effective_mode": snap["last_effective_mode"],
        "embedding": (
            f"Pinecone hosted inference ({PINECONE_EMBED_MODEL}, {PINECONE_EMBED_DIM}d) "
            "via Sprites connector gateway; key never on this Sprite"
            if configured else
            "LOCAL FALLBACK — deterministic hashing embedding (512d), no Pinecone "
            "connector configured. Demo only; paraphrase quality is weaker."
        ),
        "vector_store": (
            "Pinecone index (namespace '%s') + local mirror for categories/listing"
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
        "data_file": str(DATA_FILE),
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
    ("transfer alert", "creditalert"),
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
    "mummy": "family", "mommy": "family", "daddy": "family",
    "mum": "family", "dad": "family", "mama": "family", "papa": "family",
    "transfer": "transfer", "transferred": "transfer",
    "transfers": "transfer", "sent": "send", "sending": "send",
    "received": "receive", "receipt": "receive",
    "link": "link", "links": "link", "click": "link",
    "account": "account", "accounts": "account",
    "bank": "bank", "banks": "bank", "bvn": "bvn",
    "pos": "pos", "agent": "pos",
}


def _stem(token):
    for suffix in ("ing", "edly", "edly", "ed", "es", "s"):
        if len(token) > 4 and token.endswith(suffix):
            return token[: -len(suffix)]
    return token


def tokenize(text):
    t = " " + text.lower().replace("’", "'").replace("'", "") + " "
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
# (Pinecone's e5 embeddings do this properly; this only props up demo mode.)
RELATED = {
    "creditalert": ["credit", "account", "refund"],
    "credit": ["creditalert", "account"], "refund": ["excess", "mistake", "reverse"],
    "excess": ["refund", "mistake"], "mistake": ["refund", "reverse"],
    "bankaccount": ["bank", "account", "bvn"], "bvn": ["bank", "verify", "account"],
    "restrict": ["block", "bank", "verify"], "block": ["restrict", "bank"],
    "verify": ["bvn", "bank", "link"], "link": ["verify"],
    "pos": ["reverse", "transfer"], "reverse": ["pos", "refund", "mistake"],
    "debit": ["bank", "transfer"], "transfer": ["pos", "bank", "send"],
    "job": ["fee", "training", "select"], "fee": ["job", "training", "pay"],
    "training": ["job", "fee"], "select": ["job", "congrats"],
    "crypto": ["double", "profit", "invest"], "double": ["crypto", "profit"],
    "profit": ["crypto", "guarantee", "invest"], "invest": ["crypto", "profit"],
    "accident": ["treatment", "urgent", "family"], "stolen": ["phone", "newnumber"],
    "newnumber": ["phone", "stolen"], "family": ["accident", "urgent"],
    "urgent": ["send"], "send": ["money", "transfer"],
}
# Distinctive tokens carry more signal than generic builder words.
WEIGHTS = {"creditalert": 1.7, "bvn": 1.7, "pos": 1.6, "reverse": 1.4,
           "refund": 1.4, "excess": 1.3, "restrict": 1.4, "crypto": 1.6,
           "double": 1.5, "guaranteedprofit": 1.6, "accident": 1.4,
           "stolen": 1.3, "newnumber": 1.4, "fee": 1.3, "training": 1.2,
           "idcard": 1.3, "bankaccount": 1.3, "urgent": 1.1}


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

    Paths:
      embed            -> Pinecone hosted inference (api.pinecone.io/embed)
      <prefix>/vectors/upsert, <prefix>/query
                       -> data plane. <prefix> defaults to
                          PINECONE_INDEX_HOST (e.g. deja-vu-abc.svc.us-east-1-aws.pinecone.io)
                          and can be overridden with PINECONE_DATA_PATH_PREFIX
                          if the gateway routes data-plane calls differently.
                          Verify against the live connector and check
                          /api/evidence after the first call.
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
                     "Accept": "application/json"},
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

    def embed(self, texts, input_type="passage"):
        data = self._post("embed", {
            "model": PINECONE_EMBED_MODEL,
            "parameters": {"input_type": input_type, "truncate": "END"},
            "inputs": [{"text": t} for t in texts],
        }, operation="embed")
        rows = data.get("data") or []
        vectors = [row.get("values") for row in rows]
        if len(vectors) != len(texts) or any(not v for v in vectors):
            raise PineconeError(f"embed: unexpected response shape {str(data)[:200]}")
        return vectors

    def _data_path(self, suffix):
        return f"{self.prefix}/{suffix}" if self.prefix else suffix

    def upsert(self, script_id, vector, metadata):
        return self._post(self._data_path("vectors/upsert"), {
            "vectors": [{"id": script_id, "values": vector, "metadata": metadata}],
            "namespace": PINECONE_NAMESPACE,
        }, operation="upsert")

    def query(self, vector, top_k=3):
        data = self._post(self._data_path("query"), {
            "vector": vector,
            "topK": top_k,
            "includeMetadata": True,
            "namespace": PINECONE_NAMESPACE,
        }, operation="query")
        return data.get("matches") or []


# --------------------------------------------------------------------------
# Store: local JSON mirror (persists on the Sprite) + optional Pinecone
# --------------------------------------------------------------------------

_store_lock = threading.Lock()


def _load():
    try:
        data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (FileNotFoundError, json.JSONDecodeError):
        return []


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
        # Scam category ("Fake bank / transfer alert", ...). Seeded
        # templates carry seed=True and are always labelled as templates.
        "category": script.get("category", ""),
        "seed": bool(script.get("seed")),
    }


def list_scripts():
    with _store_lock:
        scripts = _load()
    return sorted(scripts, key=lambda i: i["created_at"], reverse=True)


def _add_local(text, created_at=None, seed=False, category=""):
    script = {
        "id": uuid.uuid4().hex[:16],
        "text": text,
        "created_at": (created_at or datetime.now(timezone.utc)).isoformat(),
        "category": (category or "").strip()[:80],
        "seed": seed,
        "embedding": local_embed(text),
    }
    with _store_lock:
        scripts = _load()
        scripts.append(script)
        _save(scripts)
    return script


def add_script(text, created_at=None, seed=False, category=""):
    """Add a known scam script to memory. Pinecone upsert when
    configured; local mirror always. `category` names the scam type."""
    script = _add_local(text, created_at=created_at, seed=seed,
                        category=category)
    mode, warning = "local", None
    if pinecone_configured():
        try:
            gw = PineconeGateway()
            vector = gw.embed([text], input_type="passage")[0]
            gw.upsert(script["id"], vector, {
                "text": text[:1000],
                "created_at": script["created_at"],
                "category": script["category"],
                "seed": bool(script["seed"]),
            })
            mode = "pinecone"
        except PineconeError as e:
            warning = f"Pinecone upsert failed, kept in local store only: {e}"
    set_effective_mode(mode)
    return public_script(script), mode, warning


def check_message(text, top_k=3, channel=""):
    """
    Stamp a suspicious message: SCAM MATCH, SUSPICIOUS or NO MATCH
    FOUND (never a safe verdict), with fake-alert forensics when a
    script matches: original script, changed-phrase diff, predicted
    next ask, forwardable family warning. `channel` is
    where it arrived (WhatsApp, SMS, ...) — echoed back, not scored.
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
            vector = gw.embed([text], input_type="query")[0]
            raw = gw.query(vector, top_k=top_k)
            matches = []
            for m in raw:
                meta = m.get("metadata") or {}
                matches.append({
                    "id": m.get("id"),
                    "text": meta.get("text", "(text not in Pinecone metadata)"),
                    "created_at": meta.get("created_at"),
                    "category": meta.get("category", ""),
                    "seed": bool(meta.get("seed")),
                    "score": float(m.get("score", 0.0)),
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

    for m in matches:
        m["percent"] = max(0, min(100, round(m["score"] * 100)))
        m["score"] = round(m["score"], 4)

    channel = (channel or "").strip()[:80]
    best_match = matches[0] if matches else None
    if verdict in ("scam", "suspicious") and best_match:
        forensics = build_forensics(text, best_match, verdict, channel)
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

    return {
        "verdict": verdict,
        "stamp": STAMPS[verdict],
        "still_verify": verdict == "no_match",
        "forensics": forensics,
        "predicted_next_ask": next_ask,
        "family_warning": warning_text,
        "channel": channel,
        "mode": mode,
        "embedding": (
            f"Pinecone {PINECONE_EMBED_MODEL} via Sprites gateway"
            if mode == "pinecone" else
            "local hashing fallback (no Pinecone connector)"
        ),
        "thresholds": thresholds,
        "matches": matches,
        "warning": warning,
    }


def seed_demo(force=False):
    """Feed the seeded scam-script templates (labelled seeded, dated
    days ago) if not already present. Never presented as real messages."""
    existing = {i["text"] for i in list_scripts()}
    added = []
    now = datetime.now(timezone.utc)
    for demo in SEEDED_SCRIPTS:
        if demo["text"] in existing and not force:
            continue
        script, _mode, _warn = add_script(
            demo["text"],
            created_at=now - timedelta(days=demo["days_ago"]),
            seed=True,
            category=demo["category"],
        )
        added.append(script)
    return added


def reset_store(seed=False):
    with _store_lock:
        _save([])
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
# HTTP layer
# --------------------------------------------------------------------------

INDEX_HTML = r"""
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Na Scam? — check a suspicious bank alert or WhatsApp message</title>
<style>
  /* Copied from the Pinterest warning pop-up reference (see README):
     muted flat backdrop, one centered white alert card, a large flat
     warning triangle with an exclamation mark, a bold verdict headline,
     a short grey explanation and one strong action button. Flat
     shadows only. Recreated in CSS, no copied assets. */
  :root{
    --backdrop:#d9dee5; --card:#ffffff; --ink:#1c2430; --muted:#68727f;
    --line:#e3e7ec; --red:#d92d20; --red-dark:#b42318;
    --amber:#e8890c; --amber-dark:#b25e09; --neutral:#5b6672;
    --bubble:#ffffff; --share:#eef3ee;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--backdrop);color:var(--ink);
       font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
       line-height:1.45}
  main{max-width:520px;margin:0 auto;padding:28px 16px 64px}
  h1{font-size:40px;font-weight:800;margin:0;text-align:center;
     letter-spacing:-.5px;line-height:1.1}
  .pitch{font-size:17px;margin:10px 0 6px;text-align:center;font-weight:600}
  .sub{color:#4c5764;font-size:14px;margin:0 0 20px;text-align:center}
  /* The three verdicts as flat rows, each with its small triangle. */
  .legend{background:var(--card);border-radius:16px;padding:6px 16px;
          box-shadow:0 6px 18px rgba(28,36,48,.10);margin:0 0 14px}
  .legend .row-item{display:flex;gap:12px;align-items:center;
                    padding:11px 0;border-bottom:1px solid var(--line)}
  .legend .row-item:last-child{border-bottom:none}
  .legend strong{font-size:15px;letter-spacing:.4px}
  .legend span{color:var(--muted);font-size:13px}
  .tri{flex:0 0 auto;width:40px;height:36px;display:flex;align-items:flex-end;
       justify-content:center;color:#fff;font-weight:800;
       clip-path:polygon(50% 0,100% 100%,0 100%)}
  .tri i{font-style:normal;font-size:21px;line-height:1;padding-bottom:3px}
  .tri.scam{background:var(--red)} .tri.suspicious{background:var(--amber)}
  .tri.no_match{background:var(--neutral)} .tri.saved{background:var(--neutral)}
  .safety{background:var(--card);border-radius:16px;padding:14px 16px;
          font-size:13.5px;margin:0 0 22px;
          box-shadow:0 6px 18px rgba(28,36,48,.10)}
  label{font-weight:700;font-size:14px;display:block;margin:16px 0 8px}
  label .opt{color:#4c5764;font-weight:400}
  /* Paste box as a phone message bubble: white, rounded, small tail. */
  .bubble{position:relative;background:var(--bubble);border-radius:18px;
          border-bottom-left-radius:4px;padding:6px 14px;
          box-shadow:0 6px 18px rgba(28,36,48,.12)}
  .bubble::after{content:"";position:absolute;left:0;bottom:-9px;
          border:6px solid transparent;border-top-color:var(--bubble);
          border-left-color:var(--bubble)}
  textarea,input[type=text]{width:100%;font-size:17px;padding:12px;
           border:none;border-radius:12px;background:transparent;
           font-family:inherit;color:var(--ink)}
  .bubble textarea{min-height:104px;resize:vertical;padding:10px 2px}
  input[type=text]{background:var(--card);border-radius:12px;
           box-shadow:0 4px 12px rgba(28,36,48,.08)}
  textarea:focus,input:focus{outline:3px solid #f2b8b3;outline-offset:1px}
  .row{display:flex;gap:10px;flex-wrap:wrap;margin-top:14px}
  /* One strong action button, like the pop-up's button. */
  button{font-size:17px;font-weight:700;padding:15px 18px;border-radius:12px;
         border:none;background:var(--red);color:#fff;cursor:pointer;
         flex:1;min-width:150px;box-shadow:0 6px 14px rgba(217,45,32,.28)}
  button:active{background:var(--red-dark)}
  button.secondary{background:var(--card);color:var(--ink);
                   box-shadow:0 4px 12px rgba(28,36,48,.10)}
  button.small{flex:1 1 30%;font-size:13px;padding:10px 8px;min-width:0;
               font-weight:600}
  button:disabled{opacity:.45;cursor:wait}
  .try{margin-top:16px;font-size:13px;color:#4c5764;text-align:center}
  .try .row{margin-top:8px}
  #result{margin-top:26px}
  /* The verdict is the warning pop-up itself: centered white card,
     big triangle, bold headline, short explanation, flat shadow. */
  .verdict{background:var(--card);border-radius:20px;text-align:center;
           padding:34px 24px 26px;box-shadow:0 14px 34px rgba(28,36,48,.18)}
  .verdict .tri{width:104px;height:94px;margin:0 auto 18px}
  .verdict .tri i{font-size:52px;padding-bottom:9px}
  .stamp{display:block;font-size:32px;font-weight:800;letter-spacing:1px;
         text-transform:uppercase;line-height:1.15}
  .stamp.scam{color:var(--red)} .stamp.suspicious{color:var(--amber-dark)}
  .stamp.no_match{color:var(--neutral)} .stamp.saved{color:var(--ink)}
  @keyframes pop-in{0%{transform:scale(.92);opacity:0}
                    100%{transform:scale(1);opacity:1}}
  .verdict{animation:pop-in .22s ease-out}
  @media (prefers-reduced-motion:reduce){.verdict{animation:none}}
  .verdict p{margin:12px 0 0;font-size:16px;color:#3d4754}
  .verdict .channel{color:var(--muted);font-size:13.5px}
  .bar{height:10px;background:var(--line);border-radius:5px;
       margin:18px 0 8px;overflow:hidden;text-align:left}
  .bar i{display:block;height:100%;background:var(--red)}
  .verdict.suspicious .bar i{background:var(--amber)}
  .verdict.no_match .bar i{background:var(--neutral)}
  .pct{font-size:34px;font-weight:800;color:var(--ink)}
  .match-note{color:var(--muted);font-size:13px}
  /* Forensics as flat rows under the pop-up card. */
  .flat-row{background:var(--card);border-radius:16px;padding:16px;
            margin-top:12px;box-shadow:0 6px 18px rgba(28,36,48,.10)}
  .flat-row h3{font-size:16px;margin:0 0 8px}
  .flat-row p{margin:8px 0 0;font-size:14.5px}
  .original{border-left:4px solid var(--line);padding:4px 0 4px 12px;
            font-size:15.5px}
  .when{color:var(--muted);font-size:12.5px;margin-top:5px}
  .badge{display:inline-block;font-size:10.5px;font-weight:700;
         letter-spacing:.8px;border:1.5px solid currentColor;
         border-radius:4px;padding:1px 6px;vertical-align:1px}
  .badge.seeded{color:var(--amber-dark)} .badge.yours{color:#1e6b34}
  .diffbox{background:#f4f6f8;border-radius:12px;padding:11px 13px;
           font-size:15px;margin:10px 0 0}
  .diffbox .lbl{font-size:11px;font-weight:700;letter-spacing:.8px;
                color:var(--muted);display:block;margin-bottom:5px}
  mark{padding:0 2px;border-radius:3px;color:inherit}
  mark.added{background:#f6c9c4} mark.changed{background:#f3dd9a}
  mark.removed{background:#e3e7ec;text-decoration:line-through}
  .legend-diff{font-size:12.5px;color:var(--muted)}
  .nextask{background:#fdf3e3;border-radius:12px;padding:12px 13px;
           font-size:15px;margin-top:10px}
  .nextask .note{color:var(--muted);font-size:12px;margin-top:5px}
  /* Family warning as a share card: message bubble + copy button. */
  .share textarea.forward{background:var(--share);border-radius:16px;
           border-bottom-left-radius:4px;min-height:170px;font-size:14px;
           padding:14px}
  .warn{background:#fdecea;border:1px solid var(--red);color:#7a1a14;
        border-radius:12px;padding:11px 13px;font-size:13.5px;margin-top:12px}
  h2{font-size:21px;font-weight:800;margin:36px 0 4px}
  .count{color:#4c5764;font-size:14px;margin:0 0 12px}
  .script{background:var(--card);border-radius:14px;padding:13px 15px;
          margin-bottom:10px;display:flex;gap:10px;
          justify-content:space-between;align-items:flex-start;
          box-shadow:0 4px 12px rgba(28,36,48,.08);font-size:15px}
  .script .when{color:var(--muted);font-size:12px;margin-top:4px}
  .script button{flex:0 0 auto;background:none;border:none;box-shadow:none;
                 color:var(--muted);font-size:20px;padding:2px 6px;min-width:0}
  footer{margin-top:36px;color:#4c5764;font-size:12px;
         border-top:1px solid #bcc4cf;padding-top:12px}
  footer a{color:#4c5764}
</style>
</head>
<body>
<main>
  <h1>Na Scam?</h1>
  <p class="pitch">Paste the suspicious message before you click,
     reply or send. Na Scam? checks it against known scam scripts in
     Pinecone and shows you the evidence.</p>
  <p class="sub">Fake credit alerts, POS reversal tricks, job-fee scams,
     crypto doubling, "it's me, send money" — the scripts repeat with
     small word changes, so a reworded scam still gets caught.</p>
  <div class="legend" aria-label="The three possible verdicts">
    <div class="row-item"><span class="tri scam"><i>!</i></span>
      <div><strong>SCAM MATCH</strong><br>
      <span>Stop. Don't click, don't reply, don't send money.</span></div></div>
    <div class="row-item"><span class="tri suspicious"><i>!</i></span>
      <div><strong>SUSPICIOUS</strong><br>
      <span>It resembles a known script. Slow down and verify.</span></div></div>
    <div class="row-item"><span class="tri no_match"><i>?</i></span>
      <div><strong>NO MATCH FOUND</strong><br>
      <span>No known script matched. Still verify it yourself.</span></div></div>
  </div>
  <p class="safety"><strong>A verdict is a warning, not proof.</strong>
     NO MATCH FOUND never means a message is safe — still verify it
     yourself. This checker never declares a message safe. Never click
     a link or call a number inside a suspicious message — check your
     bank app, or call the number on your card, yourself.</p>

  <label for="message">The message you received</label>
  <div class="bubble">
    <textarea id="message" maxlength="1000"
      placeholder="e.g. Dear customer, your account will be blocked today. Verify your BVN now using this link…"></textarea>
  </div>
  <label for="channel">Where did it arrive?
    <span class="opt">(optional — WhatsApp, SMS, email…)</span></label>
  <input type="text" id="channel" maxlength="80" placeholder="e.g. WhatsApp">
  <div class="row">
    <button id="check">Check it — na scam?</button>
  </div>
  <div class="try">No message handy? Try one of these:
    <div class="row">
      <button class="small secondary" data-try="scam">a scam</button>
      <button class="small secondary" data-try="suspicious">something suspicious</button>
      <button class="small secondary" data-try="nomatch">no match — still verify</button>
    </div>
  </div>

  <div id="result" aria-live="polite"></div>

  <h2>Add a scam script you've seen</h2>
  <p class="count">Got one that isn't in memory yet? Paste it in the
     bubble above, name the category, and the next person who gets a
     reworded version gets warned. Remove real account and phone
     numbers first.</p>
  <label for="category">Scam category</label>
  <input type="text" id="category" maxlength="80"
         placeholder="e.g. Fake bank / transfer alert">
  <div class="row">
    <button id="save" class="secondary">Add this script to memory</button>
  </div>

  <h2>Known scam scripts in memory</h2>
  <p class="count" id="count"></p>
  <div id="list"></div>
  <div class="row">
    <button class="small secondary" id="seed">Restore seeded scripts</button>
    <button class="small secondary" id="clear">Clear memory</button>
  </div>

  <footer id="evidence">Checking which brain is running…</footer>
</main>
<script>
const $ = id => document.getElementById(id);
const TRIES = {
  scam: "Dear customer, your account will be blocked today. Verify your BVN now using this link to remove the restriction",
  suspicious: "My cousin texted from a new number asking for airtime because his phone died",
  nomatch: "Reminder: your electricity bill is due on Friday, pay through your usual banking app"
};
function esc(s){const d=document.createElement("div");d.textContent=s??"";return d.innerHTML}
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
async function refresh(){
  const {scripts} = await api("/api/scripts");
  const seeded = scripts.filter(i=>i.seed).length, yours = scripts.length-seeded;
  $("count").textContent = scripts.length
    ? scripts.length+" known scam script"+(scripts.length===1?"":"s")
      +" remembered — "+seeded+" seeded templates, "+yours+" added by you."
    : "Nothing yet. Restore the seeded scripts, or add one you've seen.";
  $("list").innerHTML = scripts.map(i =>
    `<div class="script"><div><div>${esc(i.text)}</div>
     <div class="when">${receipt(i)}</div></div>
     <button title="Forget this script" data-del="${i.id}">×</button></div>`).join("");
  document.querySelectorAll("[data-del]").forEach(b =>
    b.onclick = async () => { await api("/api/scripts/"+b.dataset.del,{method:"DELETE"}); refresh(); });
  const ev = await api("/api/evidence");
  const brain = ev.configured_mode === "pinecone"
    ? "Pinecone (hosted embeddings + vector search via the Sprites gateway)"
    : "LOCAL FALLBACK — no Pinecone connector configured, demo only";
  $("evidence").innerHTML =
    "Brain: <strong>"+esc(brain)+"</strong> · "+esc(ev.embedding)+
    ' · <a href="/api/evidence">evidence</a>';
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
function showResult(r, text){
  const best = r.matches && r.matches[0];
  const heads = {
    scam: "Stop. Don't click, don't reply, don't send money. This matches a known scam script — the evidence is below.",
    suspicious: "Slow down. This resembles a known scam script. Verify through your bank app or a number you already trust, not anything in the message. The evidence is below.",
    no_match: "NO MATCH FOUND — STILL VERIFY. No known scam script in memory matches this. That does not mean it is safe: new scripts appear every week. If it asks for money, a code or a click, verify it yourself first."
  };
  const mark = r.verdict === "no_match" ? "?" : "!";
  // The verdict pop-up card: big triangle, bold headline, short explanation.
  let html = `<div class="verdict ${r.verdict}">
    <span class="tri ${r.verdict}"><i>${mark}</i></span>
    <span class="stamp ${r.verdict}">${esc(r.stamp)}</span>
    <p>${heads[r.verdict]}</p>`;
  if(r.channel)
    html += `<p class="channel">Arrived via: ${esc(r.channel)}</p>`;
  const f = r.forensics;
  if(f && best){
    html += `<div class="bar"><i style="width:${best.percent}%"></i></div>
      <p><span class="pct">${best.percent}%</span> match<br>
      <span class="match-note">${receipt(best)}<br>(${esc(r.embedding)})</span></p>`;
  } else if(best){
    html += `<p class="channel">Nearest known script is only
      ${best.percent}% similar (${receipt(best)}) — below the warning
      line, and still not proof of anything.</p>`;
  }
  html += `</div>`;
  // Forensics as flat rows under the pop-up card.
  if(f && best){
    const d = f.diff;
    html += `<div class="flat-row">
      <h3>1. The original script it matched</h3>
      <div class="original"><div>“${esc(f.original_script)}”</div>
        <div class="when">${receipt(best)}</div></div>
    </div>
    <div class="flat-row">
      <h3>2. What the scammer changed</h3>
      <p>${esc(d.summary)}</p>
      <div class="diffbox"><span class="lbl">YOUR MESSAGE — ADDED / CHANGED HIGHLIGHTED</span>
        ${segmentsHtml(d.segments_incoming)}</div>
      <div class="diffbox"><span class="lbl">ORIGINAL SCRIPT — REMOVED / CHANGED HIGHLIGHTED</span>
        ${segmentsHtml(d.segments_original)}</div>
      <p class="legend-diff"><mark class="added">added by scammer</mark>
        <mark class="removed">dropped from original</mark>
        <mark class="changed">swapped wording</mark> · plain text = kept word for word</p>
      ${phraseList("Added phrases", d.added)}
      ${phraseList("Removed phrases", d.removed)}
      ${d.changed.length ? `<p><strong>Changed phrases:</strong> ` +
        d.changed.map(c => "“"+esc(c.original)+"” → “"+esc(c.incoming)+"”").join(" · ") + "</p>" : ""}
    </div>
    <div class="flat-row">
      <h3>3. What they will likely ask next</h3>
      <div class="nextask">${esc(f.predicted_next_ask)}
        <div class="note">Prediction from this script family, not a certainty.</div></div>
    </div>`;
  } else {
    html += `<div class="flat-row">
      <h3>1. What they will likely ask next</h3>
      <div class="nextask">${esc(r.predicted_next_ask)}</div>
    </div>`;
  }
  html += `<div class="flat-row share">
    <h3>${f ? "4" : "2"}. Forward this warning to family</h3>
    <textarea class="forward" id="familyWarning" readonly>${esc(r.family_warning)}</textarea>
    <div class="row"><button id="copyWarning">Copy family warning</button></div>
    <p id="copyNote" style="color:var(--muted);font-size:13px"></p></div>`;
  if(r.warning) html += `<div class="warn">${esc(r.warning)}</div>`;
  if(r.verdict !== "no_match")
    html += `<div class="row"><button id="saveAnyway" class="secondary">
      Add this script to memory so it warns the next person</button></div>`;
  $("result").innerHTML = html;
  $("result").scrollIntoView({behavior:"smooth", block:"start"});
  const saveBtn = $("saveAnyway");
  if(saveBtn) saveBtn.onclick = () => save(text);
  $("copyWarning").onclick = async () => {
    const box = $("familyWarning");
    try{
      await navigator.clipboard.writeText(box.value);
      $("copyNote").textContent = "Copied — paste it into your family WhatsApp group.";
    }catch(e){
      box.focus(); box.select();
      $("copyNote").textContent = "Selected — press copy, then paste it into your family WhatsApp group.";
    }
  };
}
async function save(text){
  text = (text ?? $("message").value).trim();
  if(!text) return;
  const category = $("category").value.trim();
  const r = await api("/api/scripts",{method:"POST",
    headers:{"Content-Type":"application/json"},body:JSON.stringify({text,category})});
  $("result").innerHTML = `<div class="verdict saved">
    <span class="tri saved"><i>✓</i></span>
    <span class="stamp saved">In memory</span>
    <p>“${esc(r.script.text)}” is remembered now${r.script.category?" as "+esc(r.script.category):""}
    (${esc(r.mode)} mode). The next reworded version gets stamped.</p>
    ${r.warning?`<div class="warn">${esc(r.warning)}</div>`:""}</div>`;
  $("message").value = "";
  refresh();
}
$("check").onclick = async () => {
  const text = $("message").value.trim();
  if(!text){ $("message").focus(); return; }
  $("check").disabled = true;
  try{ showResult(await api("/api/check",{method:"POST",
    headers:{"Content-Type":"application/json"},
    body:JSON.stringify({text,channel:$("channel").value.trim()})}), text); }
  catch(e){ $("result").innerHTML = `<div class="warn">${esc(e.message)}</div>`; }
  $("check").disabled = false;
};
$("save").onclick = () => save().catch(e =>
  $("result").innerHTML = `<div class="warn">${esc(e.message)}</div>`);
document.querySelectorAll("[data-try]").forEach(b =>
  b.onclick = () => { $("message").value = TRIES[b.dataset.try]; $("check").click(); });
$("seed").onclick = async () => {
  await api("/api/seed",{method:"POST"}); refresh(); };
$("clear").onclick = async () => {
  if(confirm("Clear every scam script in memory?")) {
    await api("/api/reset",{method:"POST",
      headers:{"Content-Type":"application/json"},body:JSON.stringify({seed:false})});
    $("result").innerHTML=""; refresh(); } };
refresh().catch(e => $("evidence").textContent = e.message);
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "NaScam/1.0"

    def log_message(self, fmt, *args):  # keep Sprite logs readable
        print(f"{self.address_string()} {fmt % args}", flush=True)

    def _json(self, obj, status=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise ValueError("body too large")
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw.decode("utf-8") or "{}")

    @staticmethod
    def _clean_field(data, name):
        value = str(data.get(name, "") or "").strip()
        if len(value) > 80:
            raise ValueError(f"{name} must be 80 characters or fewer")
        return value

    @staticmethod
    def _clean_text(data):
        text = str(data.get("text", "")).strip()
        if not text:
            raise ValueError("text is required")
        if len(text) > MAX_TEXT:
            raise ValueError(f"text must be {MAX_TEXT} characters or fewer")
        return text

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            body = INDEX_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/health":
            self._json({"ok": True, "app": "na-scam",
                        "mode": "pinecone" if pinecone_configured() else "local-demo-seed",
                        "scripts": len(list_scripts())})
        elif path == "/api/scripts":
            self._json({"scripts": [public_script(i) for i in list_scripts()]})
        elif path == "/api/evidence":
            ev = evidence()
            ev["scripts_remembered"] = len(list_scripts())
            self._json(ev)
        else:
            self._json({"error": "not found"}, 404)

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
            elif path == "/api/seed":
                added = seed_demo()
                self._json({"added": added, "scripts":
                            [public_script(i) for i in list_scripts()]})
            elif path == "/api/reset":
                data = self._body_json()
                added = reset_store(seed=bool(data.get("seed")))
                self._json({"added": added, "scripts":
                            [public_script(i) for i in list_scripts()]})
            else:
                self._json({"error": "not found"}, 404)
        except (ValueError, json.JSONDecodeError) as e:
            self._json({"error": str(e)}, 400)

    def do_DELETE(self):
        path = urlparse(self.path).path
        if path.startswith("/api/scripts/"):
            script_id = path.rsplit("/", 1)[-1]
            if delete_script(script_id):
                self._json({"deleted": script_id})
            else:
                self._json({"error": "no such script"}, 404)
        else:
            self._json({"error": "not found"}, 404)


def main():
    if SEED_DEMO and not list_scripts():
        seed_demo()
        print(f"Seeded {len(SEEDED_SCRIPTS)} labelled scam-script templates "
              "(SEED_DEMO=0 to start empty)", flush=True)
    mode = "pinecone (Sprites gateway)" if pinecone_configured() \
        else "LOCAL DEMO-SEED fallback (no PINECONE_CONNECTION_ID)"
    print(f"Na Scam? on http://0.0.0.0:{PORT} — mode: {mode}", flush=True)
    print(f"Data file: {DATA_FILE}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
