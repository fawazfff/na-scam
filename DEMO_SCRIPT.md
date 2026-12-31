# Is It a Scam? — 60-second demo script

Before recording: open the live URL on your phone (it's phone-first),
confirm the footer says the brain is **Pinecone**, and check
`/api/evidence` shows `last_pinecone_call.ok: true` after one test
check. If it says LOCAL FALLBACK, the demo still works end to end —
match, diff, next ask, family warning — just say the percentage
that's on screen and don't claim Pinecone answered.

If this build was just deployed with changed seed copy, reseed first
(startup only seeds an empty store, so a restart alone does not
update the live Pinecone documents):

```bash
curl -s -X POST <live-url>/api/seed -H 'Content-Type: application/json' -d '{}'
```

That re-upserts all 11 seeded templates under their pinned ids in
the `scam-scripts` namespace, updating the live vectors in place.
Verify `/api/scripts` shows the current copy and `/api/evidence`
shows `last_pinecone_call` = `documents/upsert`, `ok: true`.

The 11 seeded script templates are pre-fed and labelled SEEDED
TEMPLATE. Say that out loud in the demo — never pass them off as real
victims' messages.

## Script

**0:00 — The problem (show the known-scripts list)**
> "Every week somebody gets a fake payment alert, a card-frozen
> message, a delivery-fee text. Same scripts, words changed a
> little. So I gave Pinecone a memory of them. This is Is It a
> Scam? These are seeded templates, labelled, so you can see it
> work."

Scroll the list slowly enough to read the categories: fake payment
alert, bank impersonation, marketplace payment reversal, job fee,
crypto doubling, family emergency.

**0:12 — The message (tap "a scam")**
> "This just landed by text: 'Dear customer, your account will be
> frozen today. Verify your account now using this link to remove
> the restriction.' Before I click anything — is it a scam?"

Tap **Check it — is it a scam?** Pause on the stamp.

**0:22 — The evidence (scroll slowly through the forensics)**
> "Scam match — and it doesn't just stamp it, it shows the
> evidence. One: the original script it matched, bank impersonation,
> account verification. Two: what the scammer changed. 'Dear
> customer' added, 'enter the verification code' dropped,
> 'restricted' reworded to 'restriction' — and 'your account will
> be frozen today', 'Verify your account' and 'this link' kept word
> for word. Keyword search misses the rewording. Pinecone's
> embeddings caught the meaning."

Point at the highlighted added / removed / changed phrases as you
name them. Say the percentage on screen, whatever it is.

**0:40 — Next ask + family warning**
> "Three: what they'll ask next — open the link, enter your account
> details and the verification code. That's the trap. And four: a
> warning written for my family group chat. One tap copies it."

Tap **Copy family warning**, show "Copied".

**0:50 — No match is not safe (tap "no match — still verify")**
> "A normal bill reminder gets NO MATCH FOUND — STILL VERIFY.
> Never 'safe'. New scripts appear every week, so this checker
> refuses to declare any message safe."

**0:57 — Close**
> "Paste it before you click, reply or send. Is it a scam?"

## If something goes wrong live

- **Warning banner about Pinecone fallback**: don't hide it. "The
  connector hiccuped, so it's running on its local memory — same
  evidence, and it tells you." Then keep going.
- **Percentage lower than expected**: say the real number. The stamp,
  the original script and the diff are the proof, not the percent.
- **SUSPICIOUS instead of SCAM MATCH**: the forensics still show.
  Say: "It resembles the script, so slow down and verify through
  your bank app" — then tap *a scam* for the full match.
- **Empty list**: tap **Restore seeded scripts** (that reseeds all
  11 pinned templates).
