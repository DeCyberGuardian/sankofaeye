# Deploying SankofaEye

Two ways to run SankofaEye for other people:

- **A. A quick demo from your Mac** through a Cloudflare quick tunnel: a few minutes, nothing
  to buy, gone when you close it.
- **B. A lasting deployment** on a free cloud VM, with Caddy for automatic HTTPS.

Both use the same production server: **gunicorn with one worker and several threads**
(`gunicorn.conf.py`). Scheduled scans, daily purges and the executive-check sender and
checker run inside that one process, guarded by a file lock. Don't raise the worker count:
add threads (`GUNICORN_THREADS`) instead.

## Settings used here

Set these in `.env` (A) or in an env file passed to Docker (B). They are read from the
environment, and none of them is ever printed.

| Setting | What it does |
|---|---|
| `APP_ENV=production` | The app **refuses to start** without `SECRET_KEY` (32+ characters) or with `FLASK_DEBUG` on |
| `SECRET_KEY` | Signs sessions. Generate with `python -c "import secrets; print(secrets.token_hex(32))"`. `FLASK_SECRET_KEY` is still accepted |
| `PUBLIC_BASE_URL` | The public `https://…` address. Every e-mailed link is built from it |
| `BETA_INVITE_CODE` | When set, registration needs this code |
| `TRUSTED_PROXY_COUNT` | `0` (default) means no proxy, and X-Forwarded-For is ignored. Use `1` behind cloudflared or Caddy, so lockouts and the audit log see the visitor's real IP |
| `COOKIE_SECURE` | `auto` (default) makes cookies Secure when `PUBLIC_BASE_URL` is https. Use `true` or `false` to force it, e.g. `false` for local http testing |
| `DATA_DIR` | Where the database, reports, budgets, logs and lock file live. Leave empty to keep the repo folders |
| `BIND` | The gunicorn address. Default `127.0.0.1:8000`; keep it on 127.0.0.1 |

Run `venv/bin/python scripts/check_setup.py --skip-network` to see which settings are set,
without their values.

---

## A. Quick demo from your Mac (cloudflared quick tunnel)

A quick tunnel gives you a random `https://….trycloudflare.com` address that forwards to an
app on your Mac. **The app listens only on 127.0.0.1**, so nobody on your network can reach
it directly.

### Start: do it in this order

1. **Install cloudflared** (once):
   ```
   brew install cloudflared
   ```
2. **Start the tunnel first**, in its own terminal, and leave it running:
   ```
   cloudflared tunnel --url http://127.0.0.1:8000
   ```
   Copy the `https://….trycloudflare.com` address it prints. It changes each time you start
   a tunnel.
3. **Edit `.env`** (in the folder with `sankofaeye.py`) and set:
   ```
   PUBLIC_BASE_URL=https://<the address from step 2>
   BETA_INVITE_CODE=<a long random code, 12+ characters>
   TRUSTED_PROXY_COUNT=1
   APP_ENV=production
   SECRET_KEY=<python -c "import secrets; print(secrets.token_hex(32))">
   ```
   `TRUSTED_PROXY_COUNT=1` is right because cloudflared is the one proxy in front of an
   app bound to 127.0.0.1.
4. **Start the app** in a second terminal:
   ```
   scripts/demo_up.sh
   ```
   - The script first checks the settings. It **refuses** (naming only the missing setting)
     unless all of these hold:
     - the invite code is set and at least 12 characters;
     - `PUBLIC_BASE_URL` is `https://`;
     - `TRUSTED_PROXY_COUNT` is `1`;
     - `SECRET_KEY` is set and at least 32 characters.
   - Then it starts gunicorn on `127.0.0.1:8000`.
   - `scripts/demo_up.sh --check-only` runs just the checks.
5. **Open the tunnel address.** Register (with the invite code) or log in, and check
   `/healthz` shows `{"db":"ok","status":"ok"}`.
6. **Share the address and the invite code separately**, e.g. the code by phone.

Because `PUBLIC_BASE_URL` is https, cookies are Secure, so log in through the tunnel
address, not `http://127.0.0.1:8000`. For local http testing set `COOKIE_SECURE=false`.

### Stop

1. Press **Ctrl-C** in the app terminal.
2. Press **Ctrl-C** in the tunnel terminal. The `trycloudflare.com` address stops working
   at once.
3. In `.env`, **clear or change `BETA_INVITE_CODE`** and clear `PUBLIC_BASE_URL`, so the
   old code and address are useless.

### Security checklist (before you share the address)

- [ ] **Strong, unique passwords on every admin account.** Use
      `venv/bin/python scripts/reset_admin_password.py <email>` if unsure. `ADMIN_EMAILS`
      lists only you.
- [ ] **`BETA_INVITE_CODE` is set**, long and random, and shared separately from the
      address.
- [ ] **The app is bound to 127.0.0.1** (`demo_up.sh` does this). Never `0.0.0.0` on a
      laptop.
- [ ] **`APP_ENV=production`**, with a real `SECRET_KEY` and no `FLASK_DEBUG`.
- [ ] **`exec_exposure_enabled` and `email_check_enabled` are off** unless you mean to demo
      them: they send real e-mails and call third-party sources.
- [ ] **The quick-tunnel address is public**: anyone with it reaches the login page.
      Assume it's seen.
- [ ] **Stop the tunnel straight after the demo**, and rotate the invite code.

---

## B. Lasting deployment on a free cloud VM (Caddy + Docker)

Either free option is fine:
- **Oracle Cloud Always Free:** an Ampere A1 VM, Ubuntu 22.04/24.04 (arm64).
- **Google Cloud free tier:** an e2-micro in a free region (us-west1, us-central1 or
  us-east1), Ubuntu.

### 1. The VM

1. Create the VM with Ubuntu, add your SSH key, and note its public IP.
2. **Firewall:** allow only **22 (SSH), 80 and 443** in the cloud console (Oracle:
   security list / NSG; Google: VPC firewall). Then, on the VM:
   ```
   sudo apt update && sudo apt -y upgrade
   sudo ufw allow OpenSSH && sudo ufw allow 80 && sudo ufw allow 443 && sudo ufw enable
   ```
   Oracle images also ship iptables rules. Allow 80/443 there too, or use `ufw` as above.
3. **DNS:** point an A record (e.g. `scan.example.com`) at the VM's IP.

### 2. Docker and the app

```
sudo apt -y install docker.io git
sudo usermod -aG docker $USER   # log out and back in
git clone <your repo> sankofaeye && cd sankofaeye
docker build -t sankofaeye .
```

The image includes subfinder and theHarvester. It runs as a non-root user, keeps all data
in `/data`, and never contains your `.env` (see `.dockerignore`).

Create `/srv/sankofaeye.env` (`chmod 600`). Same settings as above, plus your API keys:
```
APP_ENV=production
SECRET_KEY=<64 hex characters>
PUBLIC_BASE_URL=https://scan.example.com
TRUSTED_PROXY_COUNT=1
BETA_INVITE_CODE=<long random code>
ADMIN_EMAILS=<you@example.com>
```

Run it, **publishing the port on 127.0.0.1 only** so Caddy is the only way in:
```
sudo mkdir -p /srv/sankofaeye
docker run -d --name sankofaeye --restart unless-stopped \
  --env-file /srv/sankofaeye.env \
  -v /srv/sankofaeye:/data \
  -p 127.0.0.1:8000:8000 sankofaeye
docker exec -it sankofaeye python scripts/create_admin.py <you@example.com>
curl -s http://127.0.0.1:8000/healthz
```

### 3. Caddy (automatic HTTPS)

```
sudo apt -y install caddy
```

`/etc/caddy/Caddyfile`:
```
scan.example.com {
    reverse_proxy 127.0.0.1:8000
}
```

Then run `sudo systemctl reload caddy`. Caddy gets and renews the Let's Encrypt certificate
by itself. It is the one proxy in front of the app, so `TRUSTED_PROXY_COUNT=1`.

### 4. Running it

- **Updates:**
  ```
  git pull && docker build -t sankofaeye . && docker rm -f sankofaeye
  ```
  then the same `docker run` as above. Data in `/srv/sankofaeye` is kept.
- **Backups:** copy `/srv/sankofaeye` (the database, reports and budgets) off the VM
  regularly. Stop the container first, or use `sqlite3 sankofaeye.db ".backup …"`.
- **Monitoring:** point an uptime checker at `https://scan.example.com/healthz`. It returns
  200 when the app and database are fine, and 503 otherwise.
- **Logs:** `docker logs sankofaeye`. Link tokens are masked as `<token>` in the access log.
- **Background jobs:** they run inside the app container. Don't also start
  `scheduler/scan_scheduler.py`; if you do, it sees the lock and exits.
- **Scaling:** add `GUNICORN_THREADS`, never more workers.
