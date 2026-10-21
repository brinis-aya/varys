# Partner setup guide

Everything needed to run SentinelProof on your own PC and work on it together.
Time needed: about 30–45 minutes the first time (mostly downloads).

## 0. What you need

- Windows 10/11 (or Linux/macOS), **16 GB RAM recommended**, **25 GB free disk**
- A GitHub account (send your username to Aya so she can invite you)

## 1. Accept the invitation

Aya invites you to the private repository `brinis-aya/sentinelproof`.
Open the e-mail from GitHub (or https://github.com/brinis-aya/sentinelproof/invitations) and click **Accept**.

## 2. Install the tools (once)

1. **Docker Desktop**: https://www.docker.com/products/docker-desktop/ → install → restart the PC →
   open Docker Desktop and wait until it says *Engine running*.
2. **Git**: https://git-scm.com/download/win (default options).
3. **GitHub Desktop** (easiest way to commit/push): https://desktop.github.com → sign in with your GitHub account.

## 3. Get the code

In GitHub Desktop: **File → Clone repository → brinis-aya/sentinelproof**.
Choose a folder **outside OneDrive** (for example `C:\Users\YOU\Projects\sentinelproof`):
OneDrive locks files while Docker builds.

Or with a terminal:
```bash
git clone https://github.com/brinis-aya/sentinelproof.git
cd sentinelproof
```

## 4. Create your settings file

Copy `.env.example` to a new file named `.env` in the same folder (in File Explorer: copy, paste, rename).
You can leave everything empty: the app works with safe defaults.
`.env` is private and never uploaded to GitHub — **never share keys or tokens in chat or commit them**.

## 5. Start the app

Open a terminal in the `sentinelproof` folder (in GitHub Desktop: **Repository → Open in Command Prompt**) and run:

```bash
docker compose --profile demo up -d --build
```

The first build takes 5–10 minutes. Then open **https://localhost:8443**.
Your browser warns about the certificate (it is self-signed, normal for a local install):
click **Advanced → Continue to localhost**.

You see **Create your admin account**: choose your own username and password
(each of us has our own local database; data is not shared between our PCs).

## 6. Try it with the demo lab (no VMs needed)

1. Network range: `10.66.0.0/24` → **Start the first scan**.
2. **Settings → Wazuh API**: URL `http://mock-wazuh:55000`, user `wazuh`, password `wazuh`,
   untick *Verify TLS*, **Save**, **Test connection**.
3. **Scans → Pull Wazuh checks**.
4. Open the **Dashboard**, **Devices**, **Evidence**, **Network map**.

Test e-mail alerts: Settings → Alerts → SMTP host `mailpit`, port `1025`, STARTTLS off, any from/to
→ **Send test e-mail** → read it at http://localhost:8025.

## 7. Optional extras

| Extra | Command / steps |
|---|---|
| Free AI reports (local model, ~11 GB) | `docker compose --profile demo --profile ai up -d` then `docker compose exec ollama ollama pull qwen2.5:3b`; add `OLLAMA_URL=http://ollama:11434` to `.env`; `docker compose up -d` |
| Real Wazuh lab (heavy, ~10 GB, ~6 GB RAM) | `bash lab/docker-lab/start.sh` (Git Bash) — see `lab/docker-lab/README.md`; stop with `bash lab/docker-lab/stop.sh` |
| Telegram alerts | create your own bot with @BotFather, then Settings → Alerts (token + chat id from @userinfobot) |

## 8. Daily use

- Start: open Docker Desktop, then `docker compose --profile demo up -d`
- Stop: `docker compose --profile demo stop`
- Update after Aya pushed changes: GitHub Desktop → **Fetch origin → Pull**, then `docker compose --profile demo up -d --build`
- Something broken? `docker compose logs backend --tail 50`

## 9. How we work together (section 13 of the cahier des charges)

1. Look at the board: https://github.com/users/brinis-aya/projects/1 — take a card from **To do**, move it to **Doing**.
2. In GitHub Desktop: **Branch → New branch**, name it like `feature/f20-map-tooltips` (never work on `main`).
3. Make small commits with clear messages, then **Push origin**.
4. **Create Pull Request**, ask the other person to review, move the card to **Review**.
5. After approval: merge on GitHub, move the card to **Done**.

Run the tests before a pull request (needs Python 3.12+):
```bash
cd backend
python -m venv %USERPROFILE%\.venvs\sentinelproof
%USERPROFILE%\.venvs\sentinelproof\Scripts\pip install -r requirements-dev.txt
%USERPROFILE%\.venvs\sentinelproof\Scripts\python -m pytest -q
```
(The virtual environment lives outside the project folder on purpose.)

## 10. Your tasks on the board

Learning exercises for your role (section 8), the security checklist sign-off with Aya
(`docs/security-checklist.md`), the usability test, the thesis chapters (`docs/thesis-kit.md`),
the demo video and rehearsals (`docs/demo-script.md`, `docs/defense-qa.md`).

## Where to read more

`README.md` (overview) · `docs/architecture.md` · `docs/api.md` (also live at https://localhost:8443/docs) ·
`docs/lab-results.md` · `docs/check-catalogue.md`
