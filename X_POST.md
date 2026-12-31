# X post — Is It a Scam? (draft, not posted)

Post with the 60-second demo video attached (see DEMO_SCRIPT.md).
Replace the placeholders first. Tag: @flydotio

## Main post

> Fake payment alerts repeat the same script with the words changed.
>
> I built Is It a Scam? for Hack-mas: paste the message, Pinecone matches it to the original scam script, then it shows what the scammer changed, what they'll ask next, and a warning to forward to family. You can also haggle with a simulated marketplace seller and watch the price behaviour give them away.
>
> It never says a message is safe.
>
> Demo: [DEMO_LINK]
> Code: [REPO_LINK]
>
> @flydotio

## Optional follow-up posts (thread)

> 1/ The stamp is only the start. The evidence is the point: original script, added/removed/changed phrases highlighted, predicted next ask (the verification-code trap, the "refund the excess" trap), and a copy-button warning for the family group chat. Links and numbers are stripped out of the forwarded text so it can't spread the scam.

> 2/ No match does not mean safe. The third stamp is NO MATCH FOUND — STILL VERIFY. New scripts appear every week, so the checker refuses to declare any message safe.

> 3/ Integrated Last Price market module: a simulated marketplace seller asks $450 for a phone. Haggle (typed demo fallback, Deepgram voice when that connector is live), ask for escrow, and watch: price drops too fast, escrow refused, pressure tactics. Those signals combine with the message forensics to stamp SCAM MATCH, SUSPICIOUS or NO MATCH FOUND - STILL VERIFY.

> 4/ Built on a Fly Sprite with the Pinecone Sprites connector: hosted embeddings + vector search do the matching, and the Pinecone API key never lives on the Sprite. Seeded script templates are labelled as templates everywhere.
