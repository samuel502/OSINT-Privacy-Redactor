# Privacy Footprint Agent

An agentic AI tool that shows what the internet can find about **your own** email address or username, then helps you plan its removal. It looks up accounts and breaches with free open-source tools, an AI model decides what to check next, and findings link to removal routes (opt-out pages and ready-to-send GDPR/CCPA drafts). It runs in Google Colab with a Gradio interface and your own free Groq API key.

## Status (read this first)
| Part | State |
|---|---|
| Email account lookup (`email_scan`, user-scanner) | Built. Checked live on one real email: 17 accounts found, confirmed by its owner. One example, not a benchmark. |
| Username lookup (`username_scan`, user-scanner) | Built, tested offline only. Not yet tested live on a normal connection. |
| Breach lookup (`breach_lookup`, XposedOrNot) | Built. |
| Removal playbooks (`search_playbooks`) | 8 hand-checked entries. A researched list of about 540 opt-out routes exists but is not loaded yet. |
| Erasure drafts (`draft_erasure_request`) | Built. Drafts only. |
| Maigret username search | Planned, pending a live test. |
| Single Colab notebook | Built (quickstart). Sample-data mode planned. |

## Why an agent
The right next step depends on what earlier tools found. A handle revealed by an account can become a username search; a breached account with a known deletion route should come first; a service with no playbook needs a legal template; a check that fails must be reported, not guessed. The model chooses the tools and the order, Python runs them, and observations go back to the model until it can write the plan. The Gradio UI shows each step.

## Tools
| Tool | Kind | What it does |
|---|---|---|
| `email_scan` | live lookup | [user-scanner](https://github.com/kaifcodec/user-scanner) (MIT): which of ~240 services have an account registered to the email. |
| `username_scan` | live lookup | user-scanner username search. Hits are **possible matches** only; a handle can belong to someone else. |
| `breach_lookup` | live lookup | Free XposedOrNot API: known breaches containing the email. |
| `search_playbooks` | stored retrieval | Search `data/playbooks.json` (opt-out URL, steps, verified flag, date). |
| `draft_erasure_request` | action | Erasure email draft that cites GDPR Art. 17, UK GDPR Art. 17 and CCPA s. 1798.105 in one paragraph ("whichever applies to me"), so there is no jurisdiction to pick. Nothing is sent. |

`footprint_probe` (holehe + Gravatar) remains only as a fallback for `email_scan` when user-scanner is unavailable. holehe's last release was in 2022, so it is no longer the main source.

Every tool returns one shape (`status: ok | unavailable | error`). `unavailable` means "could not check", never "nothing found". Errors and skipped sites are counted and reported.

## Design decisions
- **The model never sees or chooses the email.** The agent injects it into tool calls. Before tool results reach the model, the email (also URL-encoded) and the full name are replaced with placeholders, including inside erasure drafts and error messages. You still see the real drafts.
- **Your email does go to the lookup services.** That is how a lookup works: user-scanner's sites, XposedOrNot, Gravatar and GitHub receive it.
- **Untrusted text is filtered and marked.** Profile fields, breach names and holehe hints from third-party sites are whitelisted and length-capped. Bios and free text are dropped, because they could contain instructions aimed at the model. Every tool result goes to the model inside `<untrusted-data id=…>` markers with a random per-run id, which the data cannot close. Profile details of username matches (possibly a stranger's page) are not sent to the model at all.
- **Nothing unsafe renders.** Scan values are HTML-escaped in the cards. The model's answer is shown with raw HTML and images disabled, links only over https, and control characters are removed from model and tool text.
- **Colab only, no public link.** The page runs inside the notebook with `share=False`; there is no share link, login, local launcher or CLI. The Groq key comes only from Colab Secrets and is never saved.
- **Password-reset-triggering sites are skipped by default**, because checking them can send the target a notification email.
- **Intended for your own address.** The app has no ownership check, because nobody can prove ownership of an address by ticking a box. The UI and this README state the intended use instead: addresses and usernames you own or have permission to check. Looking up other people is out of scope for this project.
- **No fabricated results.** Nothing is padded, defaulted or guessed. Every playbook entry needs a `source_url`, and the app always tells users to confirm the steps on each site.
- **Human in the loop.** Erasure requests are drafts. The tool never reads your mailbox, and you click any confirmation links yourself. It does not solve CAPTCHAs.

## Run it (Google Colab only)
1. Open [`notebooks/colab_quickstart.ipynb`](notebooks/colab_quickstart.ipynb) in Google Colab.
2. Get a free Groq key at console.groq.com/keys. In Colab, open **Secrets** (key icon, left sidebar), add a secret named `GROQ_API_KEY` with your key, and turn on notebook access.
3. Run the cells in order. The page opens inside the notebook. Re-running the launch cell restarts it.

The scan works without a key; only the agentic audit needs it. Your key is read from Colab Secrets when the app starts and kept in memory only: it is never written to a file, printed, or put in an environment variable. Never paste it into a cell, chat or screenshot.

Some sites block cloud IP addresses, so results are a floor, not a complete list.

### Development
`python -m pytest` runs the tests locally (no network, no key, no Colab needed).

### Troubleshooting
- **The app area stays blank.** Chrome is blocking third-party cookies for Colab. Click the eye icon in the address bar and allow third-party cookies, or go to `chrome://settings/cookies` and add `[*.]colab.dev` and `[*.]googleusercontent.com` under "Allowed to use third-party cookies". Then reload the page and run the cells again.
- **The launch cell finished but nothing seems to happen.** That is expected: the cell finishes on its own and the app keeps running. A scan can take up to 3 minutes; that is normal.
- **The pivot option is slow.** It also scans the usernames found in your email results. It takes longer and often times out in Colab.
- **You don't see the newest version.** Use Runtime > Disconnect and delete runtime, then Run all. Restart session keeps the old code.
- **"GROQ_API_KEY not found".** The secret is missing, or notebook access is turned off for it in Secrets.
- **The AI part fails with an access error.** A VPN can cause this. Turn it off and try again.
- **Downloaded reports.** Report files contain your personal data. Keep them private and don't upload them anywhere.

## Add playbooks
Edit `src/privacy_agent/data/playbooks.json`. For each service, visit its opt-out or deletion page yourself, then record `opt_out_url`, `steps_summary`, whether email confirmation is needed, `source_url` (required), `verified: true` and `last_verified`. The `verified` and `last_verified` fields stay in playbooks.json for internal tracking and are not shown to users; the app always tells users to confirm the steps on each site.

## Limitations
- Lookups depend on third-party sites. Some block cloud IPs or rate-limit; results are a floor, not a complete list.
- Scans in Colab are slower and find less than on a home connection, because many sites throttle or block cloud IP addresses (Colab runs on Google Cloud). The whole scan stops after 3 minutes; anything unfinished is reported as timed out, with the sites checked and skipped so far, never as "nothing found".
- Absence on a site is not proof the email is unused there.
- Username matches are leads, not proof.
- Free API tiers are rate-limited.
- Smaller open models can emit malformed tool calls; the Groq backend retries these.
- Opt-out links go stale, which is why entries carry `last_verified`.
- Not legal advice.

## Credits
user-scanner (MIT), XposedOrNot, holehe (GPL-3.0, run as a separate process).
