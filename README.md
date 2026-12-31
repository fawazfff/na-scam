# Na Scam?

**Fake-alert forensics. Paste a suspicious bank alert or WhatsApp
message. Pinecone matches it against known scam scripts, then it
shows the evidence: the original script matched, a diff of what the
scammer changed, what they will likely ask next, and a warning you
can forward to family.**

Transfer-alert and impersonation fraud is a daily problem in Nigeria.
A fake credit alert, then pressure to refund the "excess". A POS
reversal trick. A job that only needs a training fee. Crypto that
doubles in an hour. "Mummy, it's me, my phone was stolen, send
money." The scripts repeat with small word changes — which is exactly
what semantic vector search is for. Keyword blocklists miss the
rewording; Pinecone embeddings catch the meaning.

Built for Fly Hack-mas (Pinecone partner track) by Fawaz Ibrahim.
Note: this folder is still named `deja-vu` locally (the Pinecone
index keeps that earlier working name too, scam scripts live in their
own `scam-scripts` namespace). **Rename the folder to `na-scam` when
creating the repo.**

## Design reference

The UI copies this Pinterest reference — "Modern warning pop up with
flat design": https://ro.pinterest.com/pin/6192518226267063/

What was copied, recreated in CSS only (no assets taken from the pin):

- The muted flat backdrop with one centered white alert card on it.
- The large flat warning triangle with an exclamation mark at the
  top of the card, a bold verdict headline under it, a short grey
  explanation, and one strong red action button.
- Flat shadows and rounded card corners throughout; no gradients.

Adapted to this app: the paste box at the top is a phone message
bubble (white, rounded, small tail); the verdict itself is the
warning pop-up card (SCAM MATCH in red, SUSPICIOUS in amber,
NO MATCH FOUND in neutral grey with a "?" — never a safe verdict);
the three verdicts are explained as flat rows with small triangles;
the forensics diff sits in flat white rows under the pop-up card;
and the family warning is a share card with the warning in a pale
message bubble and one strong **Copy family warning** button.
Phone-first, single column.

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
   family (the OTP/link trap for BVN phishing, "refund the excess"
   for fake alerts, another fee for job scams...), labelled as a
   prediction, not a certainty.
4. **Forward this warning to family** — plain text ready for the
   family WhatsApp group, with a **Copy family warning** button.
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

## The seeded scam scripts

So a judge can see it work cold, the app ships with 6 seeded script
templates: fake bank/transfer alert, bank impersonation / BVN
phishing, POS reversal trick, job fee scam, crypto doubling, and
family emergency impersonation.

They are **labelled SEEDED TEMPLATE everywhere** — in the script
list, on every verdict receipt, and in the API (`seed: true`, with
category). They are templates of scripts that circulate widely, not
real messages from real victims, and they carry no real account
numbers, phone numbers or links. Anyone can add a script they
actually received (remove real account/phone numbers first); those
are labelled ADDED BY YOU, and every addition makes the memory
sharper for the next person.

## How it works

```
The suspicious message you pasted
      │
      ▼
Embed it ──► Pinecone hosted inference (multilingual-e5-large, 1024d)
      │        via the Sprites connector gateway — the Pinecone API key
      │        never lives on the Sprite
      ▼
Vector search ──► Pinecone index, namespace "scam-scripts", cosine
      │           metadata carries script text, category, seeded?
      ▼
Stamp by score:  ≥ 0.88 SCAM MATCH · 0.80–0.88 SUSPICIOUS
                 < 0.80 NO MATCH FOUND — STILL VERIFY
      (e5 cosines sit on a high baseline, so thresholds are set for e5,
       not for raw 0–1 intuition)
      │
      ▼
Forensics (local, from the matched pair): original script, added /
removed / changed phrase diff, predicted next ask, family warning
```

- **Pinecone is the hero**: hosted-inference embeddings + vector
  search do the remembering and matching. A reworded scam — different
  words, same script — still gets stamped, with the original script
  and the diff as the receipt.
- **Sprite persistence**: a local JSON mirror (`data/scripts.json`)
  on the Sprite drives the script list and survives restarts.
- **Honest fallback**: with no connector configured, the app runs in
  a clearly-labelled local demo mode (deterministic hashing embedding
  + local vector store, thresholds ≥ 0.60 scam / ≥ 0.30 suspicious).
  The footer says LOCAL FALLBACK. If a Pinecone call fails mid-demo
  it falls back the same way and shows a warning on screen — it never
  silently pretends Pinecone answered. `GET /api/evidence` always
  reports the configured mode, the mode that actually ran last, and
  the last Pinecone call (operation, HTTP status, latency, error).

## Run it

Python 3.10+ standard library only. No packages to install.

```bash
cd deja-vu          # rename to na-scam for the repo
./start.sh          # http://localhost:8080, seeds the script templates
# or: python3 app.py
```

- `SEED_DEMO=0 ./start.sh` — start with an empty memory.
- `PORT=9000 ./start.sh` — different port (default 8080).
- Tests: `python3 -m unittest -v` (23 tests, no network, Pinecone faked).

Smoke test:

```bash
curl -s localhost:8080/api/health
curl -s -X POST localhost:8080/api/check -H 'Content-Type: application/json' \
  -d '{"text":"Dear customer, your account will be blocked today. Verify your BVN now using this link to remove the restriction","channel":"WhatsApp"}'
# expect: SCAM MATCH + forensics {original_script, diff{kept,added,
# removed,changed}, predicted_next_ask, family_warning}
curl -s -X POST localhost:8080/api/check -H 'Content-Type: application/json' \
  -d '{"text":"Reminder: your electricity bill is due on Friday"}'
# expect: NO MATCH FOUND, still_verify true — never a safe verdict
curl -s -X POST localhost:8080/api/scripts -H 'Content-Type: application/json' \
  -d '{"text":"Your parcel is held at customs, pay the clearance fee by transfer to release it today","category":"Fake delivery fee"}'
curl -s localhost:8080/api/evidence
```

## Pinecone setup (once, in the Pinecone console)

1. Create an index named **`deja-vu`** (the name predates this build;
   any name works, the host is what matters):
   - **Dimension: 1024** (matches `multilingual-e5-large`)
   - **Metric: cosine**
   - Type: serverless, any region (e.g. AWS `us-east-1`)
   - Standard index, *not* integrated-embedding: the app calls
     Pinecone hosted inference (`/embed`) itself and upserts the
     vectors, so the same code path works for storing and checking.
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
   | `PINECONE_EMBED_MODEL` | `multilingual-e5-large` (default) |
   | `PINECONE_EMBED_DIM` | `1024` (default) |
   | `PINECONE_DATA_PATH_PREFIX` | optional override if the gateway routes data-plane calls differently |
   | `SEED_DEMO` | `1` to pre-feed the seeded script templates |
   | `PORT` | `8080` (default) |
   | `DATA_FILE` | optional path for the local mirror (default `./data/scripts.json`) |

4. Restart the app (`./start.sh`). All Pinecone traffic now goes to
   `{GATEWAY_BASE}/pinecone/{PINECONE_CONNECTION_ID}/<path>`:
   `embed` for hosted inference, `<index-host>/vectors/upsert` and
   `<index-host>/query` for the data plane. If the gateway routes
   data-plane calls differently, set `PINECONE_DATA_PATH_PREFIX` to
   the prefix it expects instead of the index host.
5. **Verify before demoing**: open `/api/evidence`, then stamp one
   message in the UI and reload `/api/evidence`. `configured_mode`
   should be `pinecone`, `last_pinecone_call.ok` should be `true`,
   and `last_effective_mode` should be `pinecone`. If a call failed,
   the error is right there and the UI shows the fallback warning —
   fix the prefix/connection id, don't demo on hope. Until this
   check passes on the real connector, live Pinecone is unverified;
   the local fallback demo (including the diff) still works and is
   labelled as fallback.

## API

| Route | What it does |
|---|---|
| `GET /` | Phone-first UI with the forensics panel and copy button |
| `GET /api/health` | Liveness + mode + script count |
| `GET /api/scripts` | Known scam scripts in memory, newest first (text, category, seed, date) |
| `POST /api/scripts` `{text, category?}` | Add a scam script to memory (Pinecone upsert + local mirror) |
| `POST /api/check` `{text, channel?}` | Stamp a message without storing: verdict, stamp, `still_verify`, matches with %, `forensics` (original script, diff kept/added/removed/changed + highlight segments, predicted next ask, family warning), top-level `predicted_next_ask` + `family_warning`, mode, warning if fallback ran |
| `POST /api/seed` | Restore the seeded script templates (labelled, no duplicates) |
| `POST /api/reset` `{seed: bool}` | Clear memory, optionally re-seed |
| `DELETE /api/scripts/<id>` | Forget one script (local mirror; see note in code re Pinecone-side delete) |
| `GET /api/evidence` | Mode, embedding, thresholds, stamps, last Pinecone call |

## 60-second demo

Full script with exact clicks and lines: [DEMO_SCRIPT.md](DEMO_SCRIPT.md).
The short version: show the labelled seeded scripts, tap *a scam*
(BVN phishing), SCAM MATCH lands, scroll the evidence — original
script, added/removed/changed highlights, predicted OTP trap — tap
**Copy family warning**, then tap *no match — still verify* for the
NO MATCH FOUND stamp. Close: "Paste it before you click, reply or
send. Na Scam?"

Note on percentages: say the number on screen, whatever it is — the
stamp, the original script and the diff are the point.

## Files

- `app.py` — the whole app (server, Pinecone gateway client, local
  fallback embedding, forensics diff/next-ask/warning, UI), stdlib only
- `test_app.py` — 23 tests: stamps incl. NO MATCH FOUND, seeded
  labelling, every seeded script catching its rewording, diff
  added/removed/changed, next ask per family, family-warning
  redaction, no safe verdict anywhere, fake-Pinecone mode, loud
  fallback, HTTP end-to-end
- `start.sh` — executable launcher (`./start.sh`)
- `DEMO_SCRIPT.md` — the 60-second demo, word for word
- `X_POST.md` — draft X post tagging @flydotio (not posted)
- `FORM_ANSWERS.md` — draft Hack-mas form answers (not submitted)
- `.env.example` — every env var, no secrets
- `data/scripts.json` — local mirror/vector store (created at
  runtime, gitignored)
