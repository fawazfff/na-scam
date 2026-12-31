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

It never declares a message safe. The third stamp is NO MATCH FOUND —
STILL VERIFY, because new scripts appear every week.

Anyone can add a scam script they actually received (labelled ADDED
BY YOU), so the memory gets sharper for the next person.

## Connector used

**Pinecone Sprites connector.** Pinecone hosted inference
(`multilingual-e5-large`, 1024d) embeds each script and each checked
message, and Pinecone vector search (cosine, namespace
`scam-scripts`) finds the matching script. All calls go through the
Sprites connector gateway, so the Pinecone API key never lives on the
Sprite. The diff, next-ask prediction and family warning are computed
locally from the matched pair. If no connector is configured, or a
Pinecone call fails, the app runs in a clearly labelled LOCAL
FALLBACK mode and says so on screen and at `/api/evidence` — it never
silently pretends Pinecone answered.

## Honest status / caveats for the form if asked

- The live diff demo works locally today (local fallback mode, 23
  tests passing): match, diff highlights, next ask, copyable warning,
  NO MATCH FOUND — STILL VERIFY.
- Live Pinecone gateway calls are not yet verified against the real
  connector; `/api/evidence` is the check (see README, "Verify before
  demoing"). Do not claim live Pinecone evidence until
  `last_pinecone_call.ok` is `true` there.
- Seeded scripts are labelled templates of widely circulating scripts,
  with no real account numbers, phone numbers or links.
