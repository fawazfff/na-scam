# Is It a Scam?

**Fake-alert forensics. Paste a suspicious bank alert or text
message. Pinecone matches it against known scam scripts, then it
shows the evidence: the original script matched, a diff of what the
scammer changed, what they will likely ask next, and a warning you
can forward to family. It also integrates the Last Price market
module: haggle with a simulated suspicious seller and watch how the
price behaviour itself gives the scam away.**

Payment-alert and impersonation fraud is a daily problem everywhere.
A fake $850 payment alert, then pressure to refund the "excess". A
card-frozen message asking for a verification code. A $18
delivery-fee text. A marketplace seller who wants a transfer first.
A job that only needs a training fee. Crypto that doubles in an
hour. "Mom, it's me, my phone was stolen, send money." The scripts
repeat with small word changes — which is exactly
what semantic vector search is for. Keyword blocklists miss the
rewording; Pinecone embeddings catch the meaning.

Built for Fly Hack-mas (Pinecone partner track) by Fawaz Ibrahim.
Note: this folder is still named `deja-vu` locally (the Pinecone
index keeps that earlier working name too, scam scripts live in their
own `scam-scripts` namespace). **Rename the folder to `is-it-a-scam`
when creating the repo.**

## Design

A scam forensics lab / evidence board. The home screen leads with
the problem ("Your mum just got a fake bank alert. She's about to
send the money."), the paste box as Exhibit A, and an already
analysed example pinned beside it: monospace SMS transcript with
marker highlights on what the scammer added or swapped, a rotated
SCAM MATCH rubber stamp, the matched script family, and the
predicted next ask — with a one-tap button to run that example
through the lab yourself.

Everything sits on a full-bleed corkboard in a wood frame, copied
from the Pinterest evidence-board refs: a street-map centre sheet,
the paste box as a pinned sheet of ruled paper slightly rotated,
the analysed example as newspaper clippings joined by actual red
string (SVG lines between pins), yellow sticky notes for the next
ask and the family warning, marker highlights, a fingerprint
clipping and #1 / #3 sticky tags. Real photographs are pinned to
the board as white-bordered prints with tape and handwritten
captions: mum reading the alert on the home screen, the same mum
on her sofa on the Warning page, a real red-string evidence board
on Forensics, and a card-and-phone shot on Evidence. All four are
free to use under the Pexels License (Teona Swift, cottonbro
studio, Mikhail Nilov — see `photos/CREDITS.md`), cropped to WebP
(about 140 KB total), self-hosted at `/photos/*.webp`, never
hotlinked. Type is Special Elite
(typewriter headlines and stamps), Newsreader (newspaper-column
transcripts and diffs), Archivo (buttons) and Caveat (handwritten
tags), self-hosted as latin woff2 served by the app itself so the
board never falls back to a default serif. Hard offset shadows and
stamped buttons with real press feedback throughout. Checking shows scanning steps ticking
off while Pinecone matches (read the message, match against known
scripts, check red flags, diff against the original). Verdicts are
rubber stamps — SCAM MATCH in red, SUSPICIOUS in amber, NO MATCH
FOUND in neutral, never a safe verdict. Phone-first; the two
exhibits stack, paste box and stamp button on the first screen.

## The website — five pages

A real multi-page site, not one long page. Sticky nav with the logo
mark (red warning triangle on a dark rounded square, also the
favicon and og:image), active-page state, per-page title/meta/OG,
page-enter and cross-page view-transition motion, animated stamp
and match meter, hover/press states, `prefers-reduced-motion`
respected, and a proper HTML 404:

- `/` **Check** — paste the message, get the stamp
- `/forensics` **Forensics** — original script, changed-phrase diff,
  predicted next ask for the message you just checked
- `/haggle` **Haggle Seller** — the Last Price suspicious-seller
  module, combined with your checked message
- `/warning` **Warning** — the forwardable family warning, copy/share
- `/evidence` **Evidence** — which brain is running, last calls,
  and the scam-script memory (add / forget / restore / clear)

The checked message, its result and the haggle session carry between
pages in `sessionStorage`, so nav clicks keep your place in the flow.

## The stamps — never a safe verdict

- **SCAM MATCH** — stop. Don't click, don't reply, don't send money.
- **SUSPICIOUS** — resembles a known script. Slow down and verify
  through your bank app or a number you already trust.
- **NO MATCH FOUND — STILL VERIFY** — no known script in memory
  matches. That does not mean the message is safe: new scripts appear
  every week. This checker never declares a message safe.

**Safety line, in the UI and here:** a stamp is a warning, not proof.
Never click a link or call a number inside a suspicious message —
check your bank app, or call the number on your card, yourself.

## The forensics panel

On a SCAM MATCH or SUSPICIOUS result, the verdict is only the start:

1. **The original script it matched** — full text, category, date,
   match %, and a SEEDED TEMPLATE or ADDED BY YOU badge.
2. **What the scammer changed** — your message and the original side
   by side, phrases highlighted: **added** by the scammer,
   **removed** (dropped from the original), **changed** (same
   concept, different wording, e.g. "restricted" → "restriction",
   "excess" → "extra"), plain text kept word for word. Phrase lists
   for added / removed / changed sit under the highlights. The diff
   is order-independent, because scammers reorder lines.
3. **What they will likely ask next** — predicted from the script
   family (the verification-code/link trap for bank impersonation,
   "refund the excess" for fake payment alerts, another fee for job
   scams...), labelled as a prediction, not a certainty.
4. **Forward this warning to family** — plain text ready for the
   family group chat, with a **Copy family warning** button.
   Links and long number runs are stripped from the forwarded text
   (`[link removed]`, `[number removed]`) so the warning cannot
   spread the scam. A NO MATCH FOUND result gets a still-verify
   version of the warning instead.

The diff, next-ask prediction and family warning are computed
locally from the matched pair, so **the live diff demo works locally
today** in the labelled local fallback mode (verified by the test
suite). What is *not* yet verified is the live Pinecone gateway
round-trip against the real Sprites connector — see "Verify before
demoing" below. Do not claim live Pinecone evidence until
`/api/evidence` shows it.

## Haggle with the suspicious seller (Last Price market module)

Integrated from the shared Last Price haggle engine (adapted minimal
and self-contained in `app.py`). A marketplace seller plays a
**simulated** suspicious seller, labelled as simulated in the UI and
API — a phone at $450 (or a laptop at $900). You haggle by typed
text, which is the **labelled demo fallback**; Deepgram voice is the
path when the
Deepgram connector is live (`DEEPGRAM_CONNECTION_ID` set), and
`/api/evidence` says which mode is actually configured. Voice is not
claimed live until that connector is verified.

The point is not winning a bargain, it is watching the seller:

- **Price drops too fast** — down 25%+ within 3 rounds, or one drop
  of 18%+ of the asking price.
- **Refuses escrow / safe payment** — you ask for escrow, pay on
  delivery, inspection or meeting safely; the seller refuses and
  insists on transfer first.
- **Pressure tactics** — another buyer waiting, pay today, offer
  expires.
- **Price now too good to trust** — at or below 65% of asking.

Signals are computed from what actually happened in the haggle, then
combined with the message forensics (SCAM MATCH +50, SUSPICIOUS +25)
to stamp the combined risk **SCAM MATCH**, **SUSPICIOUS** or
**NO MATCH FOUND - STILL VERIFY** — never a safe verdict. The
seller's secret bottom price is guarded in code
(`guard_seller_price` is the only way a price is ever set) and is
never sent to the client: no floor value or field appears in any API
response. A strong haggle drops the phone fast (SUSPICIOUS); asking
for escrow after that stamps SCAM MATCH.

## The seeded scam scripts

So a judge can see it work cold, the app ships with 11 seeded script
templates: fake bank/payment alert ($850), bank impersonation /
account verification, marketplace payment reversal ($320), job fee
scam ($75), crypto doubling, family emergency impersonation ($400),
card frozen / verification code, fake delivery fee ($18), fake
government grant ($2,500), fake loan activation fee ($5,000), and
mobile account verification.

They are **labelled SEEDED TEMPLATE everywhere** — in the script
list, on every verdict receipt, and in the API (`seed: true`, with
category). They are templates of scripts that circulate widely, not
real messages from real victims, and they carry no real account
numbers, phone numbers or links. Anyone can add a script they
actually received (remove real account/phone numbers first); those
are labelled ADDED BY YOU, and every addition makes the memory
sharper for the next person.

Each seeded slot carries a **pinned document id** — the id it already
has in the live Pinecone `scam-scripts` namespace. Editing seed copy
and reseeding therefore upserts over the same 11 Pinecone documents
and updates their vectors/metadata in place, instead of orphaning
the old vectors under new text-hash ids. See "Reseeding Pinecone
after a copy change" below for the exact step.

## How it works

```
The suspicious message you pasted
      │
      ▼
Document search ──► Pinecone document index "deja-vu", namespace
      │             "scam-scripts", via the Sprites connector gateway —
      │             the Pinecone API key never lives on the Sprite.
      │             chunk_text carries integrated embedding
      │             (llama-text-embed-v2, 1024d, cosine): Pinecone
      │             embeds scripts on upsert and the query on search.
      ▼
Stamp by score:  ≥ 0.50 SCAM MATCH · 0.40–0.50 SUSPICIOUS
      Red flags in the message itself add explainable points on top
      (strong pattern = 2, secrecy/urgency = 1; ≥3 stamps SCAM MATCH,
      ≥2 at least SUSPICIOUS): refund-the-excess, parcel fee, job
      fee, crypto doubling, hi-mum new number, tax-refund verify,
      transfer-first seller, deposit-before-viewing, gift-card codes,
      utility shutoff, grandparent bail, toll link, scholarship
      advance fee, supplier bank-detail change, overpaid cheque,
      code-sharing, frozen-account link. Added 2027-01-01 after a
      simulated normal-user round: eight realistic scams with names/
      amounts/small talk scored only 30–48% (detail dilutes the
      embedding) while a legit job offer scored 41% — so the line
      stayed and the patterns stamp. Explicit reassurance ("no fees
      to start", "never ask for your PIN", "no payment is due") only
      cancels an embedding-only SUSPICIOUS, never a red flag. When
      flags stamp a message whose nearest script is a different
      family, forensics shows the flags, not a misleading diff.
                 < 0.40 NO MATCH FOUND — STILL VERIFY
      (calibrated live: reworded seeded scripts scored 0.68–0.87,
       benign messages 0.13–0.38, longer blended scam variants
       0.52–0.71 — hence the 0.50 scam line, 2027-01-01)
      │
      ▼
Forensics (local, from the matched pair): original script, added /
removed / changed phrase diff, predicted next ask, family warning
```

- **Pinecone is the hero**: integrated embeddings + document
  search do the remembering and matching. A reworded scam — different
  words, same script — still gets stamped, with the original script
  and the diff as the receipt.
- **Sprite persistence**: a local JSON mirror (`data/scripts.json`)
  on the Sprite drives the script list and survives restarts.
- **Honest fallback**: with no connector configured, the app runs in
  a clearly-labelled local demo mode (deterministic hashing embedding
  + local vector store, thresholds ≥ 0.60 scam / ≥ 0.30 suspicious).
  The footer says local script memory only, in plain words. If a Pinecone call fails mid-demo
  it falls back the same way and shows a warning on screen — it never
  silently pretends Pinecone answered. `GET /api/evidence` always
  reports the configured mode, the mode that actually ran last, and
  the last Pinecone call (operation, HTTP status, latency, error).

## Run it

Python 3.10+ standard library only. No packages to install.

```bash
cd deja-vu          # rename to is-it-a-scam for the repo
./start.sh          # http://localhost:8080, seeds the script templates
# or: python3 app.py
```

- `SEED_DEMO=0 ./start.sh` — start with an empty memory.
- `PORT=9000 ./start.sh` — different port (default 8080).
- Tests: `python3 -m unittest -v` (53 tests, no network, Pinecone faked).

Smoke test:

```bash
curl -s localhost:8080/api/health
curl -s -X POST localhost:8080/api/check -H 'Content-Type: application/json' \
  -d '{"text":"Dear customer, your account will be frozen today. Verify your account now using this link to remove the restriction","channel":"SMS"}'
# expect: SCAM MATCH + forensics {original_script, diff{kept,added,
# removed,changed}, predicted_next_ask, family_warning}
curl -s -X POST localhost:8080/api/check -H 'Content-Type: application/json' \
  -d '{"text":"Reminder: your electricity bill is due on Friday"}'
# expect: NO MATCH FOUND, still_verify true — never a safe verdict
curl -s -X POST localhost:8080/api/scripts -H 'Content-Type: application/json' \
  -d '{"text":"Your parcel is held for delivery, pay the $18 delivery fee through this link to release it today","category":"Fake delivery fee"}'
curl -s -X POST localhost:8080/api/haggle -H 'Content-Type: application/json' \
  -d '{"action":"start","item_id":"phone"}'
# expect: marketplace seller asks $450, typed demo fallback label,
# risk_stamp NO MATCH FOUND - STILL VERIFY, no secret bottom price
curl -s localhost:8080/api/evidence
# expect: last_price module + combined_risk alongside the Pinecone mode
```

## Pinecone setup (once, in the Pinecone console)

1. Create an index named **`deja-vu`** (the name predates this build;
   any name works, the host is what matters):
   - Document-schema index (API version `2026-07`): string field
     `title`, string field `chunk_text` with integrated embedding
     (`llama-text-embed-v2`, **dimension 1024**, **metric cosine**).
   - The legacy `vectors/upsert` + `query` endpoints are rejected on
     a document-schema index; the app uses the documents API
     (`namespaces/<ns>/documents/upsert` and `.../search`, header
     `X-Pinecone-API-Version: 2026-07`).
2. Copy the index **host** from the console, e.g.
   `deja-vu-abc123.svc.us-east-1-aws.pinecone.io` → `PINECONE_INDEX_HOST`.
3. The namespace defaults to `scam-scripts` (`PINECONE_NAMESPACE`),
   so scam scripts never mix with anything else in the index.

## Sprites connector setup (the key never touches the Sprite)

1. In Sprites, add the **Pinecone connector** and paste the Pinecone
   API key there — only there. Do not put it in this repo, in `.env`,
   or on the Sprite filesystem.
2. Copy the **connection id** Sprites gives you.
3. Set these env vars on the Sprite (see `.env.example`):

   | Var | Value |
   |---|---|
   | `PINECONE_CONNECTION_ID` | connection id from step 2 |
   | `PINECONE_INDEX_HOST` | index host from the Pinecone console |
   | `GATEWAY_BASE` | `http://sprite.internal/v1/gateway` (default; override only if Sprites says so) |
   | `PINECONE_NAMESPACE` | `scam-scripts` (default) |
   | `PINECONE_EMBED_MODEL` | `llama-text-embed-v2` (default, evidence label for the index's integrated embedding) |
   | `PINECONE_EMBED_DIM` | `1024` (default) |
   | `PINECONE_DATA_PATH_PREFIX` | `indexes/deja-vu` on the live Sprite (gateway data-plane prefix; verified live) |
   | `DEEPGRAM_CONNECTION_ID` | optional; set only when the Deepgram connector is live (voice haggle). Unset = typed haggle, labelled demo fallback |
   | `SEED_DEMO` | `1` to pre-feed the seeded script templates |
   | `PORT` | `8080` (default) |
   | `DATA_FILE` | optional path for the local mirror (default `./data/scripts.json`) |

4. Restart the app (`./start.sh`). All Pinecone traffic now goes to
   `{GATEWAY_BASE}/pinecone/{PINECONE_CONNECTION_ID}/<path>`:
   `indexes/deja-vu/namespaces/scam-scripts/documents/upsert` and
   `.../documents/search` (header `X-Pinecone-API-Version: 2026-07`),
   verified live 2026-12-31.
5. **Verify before demoing**: open `/api/evidence`, then stamp one
   message in the UI and reload `/api/evidence`. `configured_mode`
   should be `pinecone`, `last_pinecone_call.ok` should be `true`,
   and `last_effective_mode` should be `pinecone`. If a call failed,
   the error is right there and the UI shows the fallback warning —
   fix the prefix/connection id, don't demo on hope. Until this
   check passes on the real connector, live Pinecone is unverified;
   the local fallback demo (including the diff) still works and is
   labelled as fallback.

## Reseeding Pinecone after a copy change

The live `scam-scripts` namespace already holds the 11 seeded
documents. Their ids are pinned in `SEEDED_SCRIPTS` (`id` per slot),
so reseeding overwrites those same documents with the current
text/category and Pinecone re-embeds them — no duplicates, no
orphaned old vectors, and user-added scripts are not touched.

Exact step, once, after deploying a build with changed seed copy
(startup only seeds an empty store, so a restart alone does **not**
reseed):

```bash
curl -s -X POST <live-url>/api/seed -H 'Content-Type: application/json' -d '{}'
```

That re-upserts all 11 pinned ids even when the local mirror is
already current (`added` may come back `[]` — the upserts still
ran; the response lists them as `reseeded_ids`). Do **not** use
`POST /api/reset` for this: it clears user-added scripts from the
local mirror. Verify afterwards: `GET /api/scripts` shows the 11
seeded templates with the current copy, `GET /api/evidence` shows
`last_pinecone_call` = `documents/upsert`, `ok: true`, and one demo
check stamps SCAM MATCH in Pinecone mode.

## API

| Route | What it does |
|---|---|
| `GET /` | Phone-first UI with the forensics panel and copy button |
| `GET /api/health` | Liveness + mode + script count |
| `GET /api/scripts` | Known scam scripts in memory, newest first (text, category, seed, date) |
| `POST /api/scripts` `{text, category?}` | Add a scam script to memory (Pinecone upsert + local mirror) |
| `POST /api/check` `{text, channel?}` | Stamp a message without storing: verdict, stamp, `still_verify`, matches with %, `forensics` (original script, diff kept/added/removed/changed + highlight segments, predicted next ask, family warning), top-level `predicted_next_ask` + `family_warning`, mode, warning if fallback ran |
| `POST /api/haggle` `{action:"start", item_id?}` or `{session_id, text, message_text?}` | Last Price module: start haggling with the simulated marketplace seller (phone $450), or one typed haggle round (demo fallback; Deepgram voice when connector live). Returns price, reply, behaviour signals, combined risk stamp; secret bottom price never sent. `message_text` runs message forensics into the combination |
| `POST /api/haggle/deal` `{session_id, message_text?}` | Close the haggle at the current price; returns the combined risk stamp and the do-not-transfer warning |
| `GET /api/haggle/risk?session_id=` / `POST /api/haggle/risk` `{session_id?, message_text?}` | Seller signals + combined risk stamp without a haggle round |
| `POST /api/seed` | Reseed: re-upsert all 11 seeded templates under their pinned ids (updates the live Pinecone documents in place; returns `reseeded_ids`; user-added scripts untouched) |
| `POST /api/reset` `{seed: bool}` | Clear memory, optionally re-seed |
| `DELETE /api/scripts/<id>` | Forget one script (local mirror; see note in code re Pinecone-side delete) |
| `GET /api/evidence` | Mode, embedding, thresholds, stamps, last Pinecone call, `last_price` module (voice mode, signals, endpoints) and `combined_risk` |

## 60-second demo

Full script with exact clicks and lines: [DEMO_SCRIPT.md](DEMO_SCRIPT.md).
The short version: show the labelled seeded scripts, tap *a scam*
(bank impersonation / account verification), SCAM MATCH lands,
scroll the evidence — original script, added/removed/changed
highlights, predicted verification-code trap — tap **Copy family
warning**, then tap *no match — still verify* for the NO MATCH FOUND
stamp. Close: "Paste it before you click, reply or send. Is it a
scam?"

Note on percentages: say the number on screen, whatever it is — the
stamp, the original script and the diff are the point.

## Files

- `app.py` — the whole app (server, Pinecone gateway client, local
  fallback embedding, forensics diff/next-ask/warning, integrated
  Last Price haggle module, UI), stdlib only
- `test_app.py` — 53 tests: stamps incl. NO MATCH FOUND, seeded
  labelling, every seeded script catching its rewording, diff
  added/removed/changed, next ask per family, family-warning
  redaction, no safe verdict anywhere, pinned seeded ids + reseed
  upserts, fake-Pinecone mode, loud
  fallback, Last Price seller signals / escrow refusal / guarded
  secret bottom price / combined risk, HTTP end-to-end
- `start.sh` — executable launcher (`./start.sh`)
- `DEMO_SCRIPT.md` — the 60-second demo, word for word
- `X_POST.md` — draft X post tagging @flydotio (not posted)
- `FORM_ANSWERS.md` — draft Hack-mas form answers (not submitted)
- `.env.example` — every env var, no secrets
- `data/scripts.json` — local mirror/vector store (created at
  runtime, gitignored)
