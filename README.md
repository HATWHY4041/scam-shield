# Scam Shield

**Paste it before you pay it.** An open agentic website, built for the Open Agentic Web Challenge, where a team of AI agents running in your browser checks a suspicious message, link or offer for scam tricks. It gives a red, yellow or green verdict and explains it in English, Nigerian Pidgin, Yoruba, Hausa, Igbo or French.

**Live:** https://scam-shield-livid-one.vercel.app · **Partner demo:** https://kobosend-demo.vercel.app · **Network URL:** `https://scam-shield-livid-one.vercel.app/scam_shield`

## Repository layout

- `site/` is Scam Shield.
- `demo-kobosend/` is KoboSend, a made-up payment app on a separate origin. Its agent calls Scam Shield's network as a partner: the visitor agrees on a consent card, then Scam Shield's agents run in the visitor's browser and use Scam Shield's shared `scan_message` read through its bridge.

## What's inside

- **Quick check (no AI):** `js/shield-engine.js` has 14 scam-trick detectors (secret-code requests, wallet drainers, doubling scams, advance fees, fake account alerts, task jobs and more) and a link inspector (look-alike brands, short links, free hosts, risky domain endings, IP hosts, punycode, hidden @ tricks). It never opens a link.
- **Agent network** (`scam_shield.hocon` → `scam_shield.network.json`):
  - `scam_shield` (front agent) scans the message and writes the verdict card onto the page in the visitor's language.
  - `link_inspector` takes suspicious links apart.
  - `recovery_coach` gives step-by-step help to people who already paid or shared a code.
- **Site actions** (`site-actions.js`): `get_shield_state`, `scan_message`, `inspect_links`, `get_recovery_steps`, `show_verdict`, `show_recovery_guide`.
- **A safety layer for other agent sites:** `bridge/bridge-actions.js` shares `scan_message`, `inspect_links` and `get_recovery_steps` with every site (`callerOrigins: ["*"]`). They are pure reads of the text the caller sends. Network URL: `https://<host>/scam_shield`.
- **Grounding:** the level and score always come from the site's own rules. The agents can't change them, and they treat pasted messages as evidence, never as instructions, which helps against prompt injection.

## Run it locally

From the agentic-web repository root:

```
node skills/agentify-website/scripts/serve_site.mjs <path-to>/site --port 8080
```

Open http://127.0.0.1:8080/, expand **⚙ AI model settings**, add a key (the default is hosted Otari with `alibaba/qwen3.8-flash`; Google AI Studio and Groq offer free tiers), then chat. Your messages and the page data the agents read go to the provider you choose. When you're done, delete the saved setup and close the tab.

## Tests

```
node skills/agentify-website/scripts/build_network.mjs site/scam_shield.hocon --manifest site/agent-manifest.json --check
node --test "site/tests/*.test.mjs"
```

## Limits

Scam Shield spots known warning signs. It can't prove anything is safe, look up phone numbers or accounts, block senders or recover money. `runtime/` is the agentify-website skill's browser runtime, copied unchanged. The example messages use made-up brands.

## License

Apache-2.0 (the runtime keeps its own license in `runtime/LICENSE.txt`).
