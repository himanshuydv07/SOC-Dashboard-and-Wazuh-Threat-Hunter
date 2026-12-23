# Phase 2 (Review 1) — Beginner Setup Guide: SOAR with n8n, E-mail and Approved IP Blocking

Open this file in VS Code and press `Ctrl+Shift+V` for the preview. Follow the steps **in order**.
Estimated time: 45–60 minutes the first time (most of it is the Gmail and n8n set-up).

> **Honest note:** the code, the workflow logic and all 58 tests were verified with test doubles of Wazuh and n8n. The first real e-mail through **your** n8n and **your** Gmail can only be proven on your machine — that is what Steps 4–7 do.

---

## 0. What you are adding (in plain words)

Phase 1 showed alerts. Phase 2 **reacts** to serious ones, but always with a human in control:

```
Wazuh alert (level 12+)  →  our app creates a REQUEST  →  n8n sends you an E-MAIL
        →  you click "Review"  →  you press APPROVE or REJECT  →  (approve) firewall blocks the IP
```

Nothing is ever blocked automatically. Every step is written to a database (audit log) with timing.

You need: **Phase 1 already working** (Wazuh running, `start_live.bat` shows LIVE), Docker Desktop, a Gmail account.

---

## 1. Put the Phase 2 files in place and create your `.env`

1. Unzip `wazuh-threat-hunter-phase2.zip` to a simple folder, e.g. `C:\Projects\wazuh-threat-hunter-phase2`.
2. Open PowerShell in that folder and run: `copy .env.example .env`
3. Open `.env` in VS Code. **Copy the Wazuh values from your Phase 1 `.env`** (WAZUH_HOST/USER/PASS and INDEXER_URL/USER/PASS). Keep `ALERT_SOURCE=indexer`.
4. Set the new Phase 2 values:

| Key | Put this | Why |
|---|---|---|
| `ADMIN_PASSWORD` | a password you choose (8+ characters) | Needed to log in on the dashboard and approve/reject. **If empty, approvals are disabled** |
| `ADMIN_EMAIL` | your e-mail address | Where alert e-mails are sent |
| `FLASK_BASE_URL` | `http://127.0.0.1:8080` | Used to build the link inside the e-mail (the link must open on **this** PC) |
| `PROJECT_PHASE` / `PHASE2_REVIEW` | `2` / `1` | Switches on the SOAR panels |
| `FIREWALL_MODE` | leave `simulate` for now | Safe: nothing changes on your PC (see Step 8 for real mode) |

> Never share or upload `.env`. It is in `.gitignore`.

---

## 2. Create a Gmail “App password” (one time)

n8n (and our fallback) must log in to Gmail to send mail. Gmail does not allow your normal password for this; you create a special 16-character **app password**.

1. Go to your Google Account → **Security**.
2. Turn on **2-Step Verification** (required).
3. Search for **“App passwords”** in the account search box → create one named `Wazuh SOAR`.
4. Copy the 16 characters (remove spaces). You will paste it in Step 4 (and optionally in `.env` as `SMTP_PASS`).

(Google changes these screens from time to time. If you cannot find “App passwords”, 2-Step Verification is probably still off. A non-Gmail provider with SMTP works too.)

---

## 3. Start n8n

1. Make sure Docker Desktop is running.
2. Double-click **`start_n8n.bat`** (or run `docker compose up -d` inside the `n8n` folder).
3. Open **http://localhost:5678** — the first time, create the owner account (any e-mail/password; this is only for n8n).

Check: `docker ps` shows a container named `n8n` that is **Up**.

---

## 4. Import the workflow into n8n and connect your e-mail

1. In n8n: **Workflows → Create / “…” menu → Import from file** → choose `n8n\wazuh_soar_workflow.json`.
2. You will see 3 boxes: **Wazuh Alert Webhook → Send Alert E-mail → Respond to Wazuh Threat Hunter**.
3. Double-click **Send Alert E-mail**:
   - **Credential for SMTP** → *Create new credential*:
     - Host `smtp.gmail.com`, Port `465`, **SSL/TLS: on**
     - User = your Gmail address, Password = the **app password** from Step 2 → Save.
   - **From Email**: replace `YOUR_GMAIL_ADDRESS@gmail.com` with your Gmail address (Gmail only sends from the logged-in account).
   - Leave *To Email*, *Subject* and *HTML* as they are (they read the data our app sends).
4. Click **Save**, then switch the **Active** toggle (top right) to **ON**.

> The menu names can differ slightly between n8n versions. If the import complains about the e-mail node version, add a new “Send Email” node manually with the same three expressions: To = `{{ $json.body.to }}`, Subject = `{{ $json.body.subject }}`, HTML = `{{ $json.body.html }}`, and connect it between the webhook and the response node.

The production webhook URL is `http://localhost:5678/webhook/wazuh-alerts` (already the default in `.env`). Do **not** use the `/webhook-test/` URL.

---

## 5. Check everything before the demo

In PowerShell (project folder, with the virtual environment active, or just use `start_live.bat` later which does it for you):

```powershell
.\.venv\Scripts\Activate.ps1
python check_soar.py --send-test
```

Expected:

```
[ OK ] ADMIN_PASSWORD set
[ OK ] SQLite database writable (data/soar.db)
[WARN] FIREWALL_MODE=simulate - blocks are SIMULATED ...
[ OK ] NOTIFY_MODE=auto, ADMIN_EMAIL=you@gmail.com
[ OK ] n8n reachable and the webhook is ACTIVE
[ OK ] test e-mail via n8n: n8n accepted (HTTP 200)
SOAR layer READY
```

**Check your inbox** (and spam) for “[TEST] Wazuh alert L12: check_soar.py test message”.

| Problem | Fix |
|---|---|
| `n8n NOT reachable` | Docker running? `docker ps` shows `n8n`? Re-run `start_n8n.bat` |
| `webhook not active` | In n8n, open the workflow and switch **Active** ON |
| `test e-mail ... n8n HTTP 500` | The e-mail node failed: re-open **Send Alert E-mail**, re-select the SMTP credential, check the app password and the From address |
| Works only with SMTP fallback | Fill `SMTP_USER` / `SMTP_PASS` in `.env` (Gmail address + app password) so the app can send directly if n8n is down |

---

## 6. Start the full system and run the demo

1. Start Wazuh (Docker) as in Phase 1 and wait ~2 minutes.
2. Double-click **`start_live.bat`** → both pre-flights run → dashboard starts.
3. Open **http://127.0.0.1:8080** — the status label at the top right reads **LIVE**.
4. Click **Administrator login** at the top right (or go to `/login`) and enter `ADMIN_PASSWORD`.
5. In the **Pending Approvals** panel press **Inject test alert (level 12)**.
   *This creates a clearly labelled TEST alert (level 12, source 203.0.113.50 — a reserved documentation address). Real level-12 alerts are rare on a healthy PC, so this is how you demonstrate the response.*
6. Within seconds you will see:
   - a **pending request** with *Approve block* / *Reject* buttons,
   - the **SOAR activity log** entries *Request created* and *Notification* (with the time n8n took),
   - an **e-mail** in your inbox.
7. In the e-mail click **Review and decide** → page shows the alert details → press **Approve block** (or **Reject**).
8. Back on the dashboard (press REFRESH): the IP is under **Blocked IP Addresses**, the log shows *Approved* and *IP BLOCKED* with the firewall time, and the response summary shows the **notification** and **firewall** times.
9. Press **Unblock** to remove it.

Everything is saved in `data\soar.db` (it survives restarts).

---

## 7. What happens in the other cases (explain these in the viva)

| Situation | Behaviour |
|---|---|
| You do nothing for 60 min (`SOAR_APPROVAL_TTL_MIN`) | Request **EXPIRES**, nothing is blocked |
| Same IP triggers again within 30 min | Suppressed (cooldown) — no e-mail flood |
| Alert has no remote source (e.g. the attacker is the PC itself, `127.0.0.1`) | **Notification only** — no block button |
| Source is a LAN / private / loopback / your own address | **Refused** by the safety policy (`SOAR_ALLOW_PRIVATE=false`) |
| n8n is down | App tries SMTP directly (`NOTIFY_MODE=auto`); if both fail the request stays on the dashboard and the failure is logged |
| Someone opens the e-mail link twice | Second use is refused (single-use decision) |
| Wrong/missing admin login | 401; five wrong passwords → locked for 5 minutes |

---

## 8. Real firewall blocking (optional, after the demo works)

Until now the block was **simulated** (nothing changed on your PC). To make a real Windows Firewall rule:

1. Close the app. In `.env` set `FIREWALL_MODE=real`.
2. Open PowerShell **as Administrator** (right-click → Run as administrator), go to the project folder and start the app there (`start_live.bat`).
3. `python check_soar.py` must show `[ OK ] FIREWALL_MODE=real and running as Administrator`.
4. Inject the test alert and approve it. Verify the rule:
   ```powershell
   netsh advfirewall firewall show rule name=WAZUH_BLOCK_203.0.113.50
   ```
   Unblock from the dashboard and run the command again — the rule is gone.

Safety built in: the app refuses to block loopback, LAN, link-local, multicast, your own PC and anything listed in `SOAR_NEVER_BLOCK` (add your router, DNS and admin PC there). Commands use fixed argument lists, so an attacker-controlled IP text can never run commands (this fixes the shell-injection risk of the first prototype).

---

## 9. Showing a REAL (non-test) response — optional advanced demo

Level-12 alerts are rare. To show the pipeline on genuine Wazuh alerts in a lab:

1. In `.env` temporarily set `SOAR_MIN_LEVEL=5` (your failed-logon alerts are level 5).
2. From **another device on your LAN** (phone/second PC) try to open your PC's shared folder with a wrong password a few times. Windows records the attacker's address and Wazuh alerts.
3. Because that address is private, also set `SOAR_ALLOW_PRIVATE=true` (**lab only**) — otherwise the app will (correctly) refuse to block a LAN address and send a notification only.
4. Restart the app. You get a real proposal and a real e-mail. **Put the settings back to 12 / false afterwards.**

(`trigger_test_events.ps1` from Phase 1 attacks the PC from itself, so its source is `127.0.0.1`. Its alerts are level 5, so they only reach the SOAR layer if you lower `SOAR_MIN_LEVEL`; the result is then a *notification-only* e-mail (no block button), which is also a good thing to demonstrate.)

---

## 10. Daily start order

1. Docker Desktop → Wazuh stack up (wait 2 min) → n8n up (`docker ps` shows both).
2. `start_live.bat` (as Administrator only if `FIREWALL_MODE=real`).
3. Browser: http://127.0.0.1:8080 → login.

Stop for the day: `docker compose stop` in both `wazuh-stack\single-node` and `n8n`. **Never** use `docker compose down -v` (it deletes data/workflows).

---

## 11. Quality checks to show your supervisor

```powershell
python -m unittest discover -s tests -v      # 58 tests (30 Phase 1 + 28 SOAR)
python tests\benchmark_soar.py               # response-time measurements of OUR code
python check_soar.py                         # configuration health
```

Open the database to show the audit trail (optional): install “DB Browser for SQLite” → open `data\soar.db` → tables `actions` and `events`.

---

## 12. Security notes

- Default Wazuh passwords are for a lab only. Use a strong `ADMIN_PASSWORD`; never reuse your Gmail password anywhere.
- The dashboard listens on `127.0.0.1` only. Before exposing it on a network you must add HTTPS (planned for Review 2 hardening).
- The e-mail link contains a one-time secret token; anyone who has the e-mail can decide. Protect the mailbox.
- The approval links point to `FLASK_BASE_URL`: it works only on the machine that runs the app (a phone cannot open `127.0.0.1` of your PC).
