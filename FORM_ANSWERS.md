# Hack-mas form answers — Na Scam? (draft, not submitted)

Fill the form from this file, replace placeholders, and stop before
the final submit click for Fawaz's review.

- **Name:** Fawaz Ibrahim
- **Email:** fawazsibrahim@gmail.com
- **Agent / project name:** Na Scam?
- **Repo link:** [REPO_LINK — create the repo as `na-scam`; this folder
  is still named `deja-vu` locally, rename it to `na-scam` for the repo]
- **Live demo link:** [DEMO_LINK — Sprite URL once deployed]
- **X post link:** [X_POST_LINK — after posting X_POST.md with the demo video]

## What it does

Na Scam? is fake-alert forensics for the scam messages Nigerians get
every week: fake bank/transfer alerts, BVN phishing, POS reversal
tricks, job-fee scams, crypto doubling, "it's me, send money" family
impersonation. The scripts repeat with small word changes, so keyword
blocklists miss them.

Paste a suspicious bank alert or WhatsApp message and it:

1. Matches it semantically against known scam scripts stored in
   Pinecone and stamps it SCAM MATCH, SUSPICIOUS, or NO MATCH FOUND.
2. Shows the original script it matched, with its category (seeded
   templates are labelled SEEDED TEMPLATE everywhere, never passed off
   as real victims' messages).
3. Diffs your message against that original: phrases the scammer
   added, removed, or reworded are highlighted, with the phrases kept
   word for word left plain.
4. Predicts what they will likely ask next for that script family
   (the OTP trap, the "refund the excess" trap, and so on), labelled
   as a prediction.
5. Writes a forwardable family warning with a copy button, so it can
   go straight into the family WhatsApp group. Links and long numbers
   are stripped from the forwarded text so it cannot spread the scam.

6. Integrated Last Price market module — "Haggle with the suspicious
   seller": Mama Last Price plays a simulated suspicious seller (a
   phone at ₦180,000, labelled as simulated). You haggle by typed
   text (labelled demo fallback; Deepgram voice when that connector
   is live), and the seller's price behaviour — drops too fast,
   refuses escrow / pay-on-delivery / inspection, pressure tactics —
   is computed as signals and combined with the message forensics to
   stamp the combined risk SCAM MATCH, SUSPICIOUS or NO MATCH FOUND -
   STILL VERIFY. The seller's secret bottom price is guarded in code
   and never sent to the client.

It never declares a message safe. The third stamp is NO MATCH FOUND —
STILL VERIFY, because new scripts appear every week.

Anyone can add a scam script they actually received (labelled ADDED
BY YOU), so the memory gets sharper for the next person.

It is a real multi-page website — Check, Forensics, Haggle Seller,
Warning and Evidence, each its own route with nav, active state,
logo/favicon, per-page meta/OG and motion — not one static page.

## Connector used

**Pinecone Sprites connector.** The `deja-vu` document index carries
integrated embedding (`llama-text-embed-v2`, 1024d, cosine) on its
`chunk_text` field: Pinecone embeds each script on document upsert
and each checked message on document search (namespace
`scam-scripts`), which finds the matching script. All calls go through the
Sprites connector gateway, so the Pinecone API key never lives on the
Sprite. The diff, next-ask prediction and family warning are computed
locally from the matched pair. If no connector is configured, or a
Pinecone call fails, the app runs in a clearly labelled LOCAL
FALLBACK mode and says so on screen and at `/api/evidence` — it never
silently pretends Pinecone answered. `/api/evidence` also shows the
integrated `last_price` module and the `combined_risk`. Deepgram is
the voice path for haggling only when `DEEPGRAM_CONNECTION_ID` is
live; until then typed haggle is labelled demo fallback and voice is
not claimed live.

## Honest status / caveats for the form if asked

- The live diff demo works locally today (local fallback mode, 39
  tests passing): match, diff highlights, next ask, copyable warning,
  NO MATCH FOUND — STILL VERIFY, plus the Last Price haggle (fast
  drop, escrow refusal, pressure, combined stamp, guarded secret
  bottom price never sent to the client).
- The haggle seller is simulated and labelled as such; typed haggle
  is the demo fallback and Deepgram voice is not yet verified live.
- Live Pinecone gateway calls are not yet verified against the real
  connector; `/api/evidence` is the check (see README, "Verify before
  demoing"). Do not claim live Pinecone evidence until
  `last_pinecone_call.ok` is `true` there.
- Seeded scripts are labelled templates of widely circulating scripts,
  with no real account numbers, phone numbers or links.
