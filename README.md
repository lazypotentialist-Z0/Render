# Render OpenCode workstation

This deploys OpenCode as a paid Render Docker Web Service. The attached Render
Persistent Disk stores projects, OpenCode sessions/database, configuration,
state, and cache under `/data`.

## Important limits

- This is a persistent Docker service, not a full virtual machine.
- The container has root available for Render SSH/dashboard shell access, but
  the OpenCode server itself runs as the unprivileged `coder` user.
- Changes outside `/data` are ephemeral and can disappear on deploy/restart.
- A persistent disk is attached to one service instance; do not scale this
  service horizontally.
- A deploy/restart closes active SSH sessions and briefly interrupts the app.
- Keep a separate Git remote/backup for important projects. Disk snapshots
  are not a replacement for version control.

## Files

- `Dockerfile`: Ubuntu/Debian-based Node image, development tools, OpenCode CLI.
- `start.sh`: prepares persistent folders and starts the authenticated server.
- `.dockerignore`: avoids copying local secrets and bulky folders.

## Render setup

1. Push these files to a GitHub repository.
2. In Render, choose **New + → Web Service**, connect the repository.
3. Set **Runtime** to Docker.
4. Choose the Singapore region (or the region closest to you).
5. Choose compute plan **4 CPU / 8 GB RAM (`4c-8g`)** for the selected
   powerful configuration. Check the live price before deploying.
6. Under Advanced, add a **Persistent Disk**:
   - Mount path: `/data`
   - Size: 20 GB to start
7. Add environment variable:
   - Key: `OPENCODE_PASSWORD`
   - Value: a long, unique password (use a password manager; do not commit it).
8. Leave the Docker command as the Dockerfile default and deploy.
9. Wait until the service is Live. Its URL will look like
   `https://YOUR-SERVICE.onrender.com`.

Do not set the service to Free. Persistent disks and SSH access require a
compatible paid service plan.

## Check the service

Open Render Dashboard → your service → Shell. Run:

```bash
curl -u "opencode:$OPENCODE_PASSWORD" http://127.0.0.1:${PORT:-10000}/api/info
```

A JSON response means the OpenCode API is responding.

## Pair the Android OpenCode app

In Render Dashboard → service → Shell, run (replace the URL):

```bash
gosu coder opencode pair --url https://YOUR-SERVICE.onrender.com
```

The command prints a one-time pairing link/QR. The link expires after five
minutes and can be used once. Copy the link and paste it into the OpenCode
Android app's pairing flow. Do not post or share the pairing link.

If pairing via the external Render URL does not complete, use the app's
supported remote pairing flow from a shell attached to the running service:

```bash
gosu coder opencode pair --remote
```

Follow the one-time link printed by OpenCode.

## Work with files over SSH

1. In Render Account Settings → SSH Public Keys, add your public SSH key.
2. Open your service → Connect → SSH and copy the exact SSH command Render
   provides. Render also supports the Dashboard Shell.
3. Once connected:

```bash
cd /data/workspace
git clone YOUR-REPOSITORY-URL
cd YOUR-PROJECT
```

Use `/data/workspace` for projects. Files saved elsewhere in the container may
be lost on redeploy/restart.

## Add tools or model-provider credentials

- Common tools (git, Python 3, pip/venv, Node 22, npm, build tools, jq,
  ripgrep, fd, zip/unzip) are already installed.
- Add provider API keys in Render → Environment as secret environment
  variables (for example `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`), then redeploy.
- Alternatively, connect a provider from OpenCode using its `/connect` flow.
- Never put API keys or passwords in Git, Dockerfile, or `render.yaml`.

## Updating

Push Dockerfile/script changes to GitHub and let Render deploy. The `/data`
disk survives service deploys and restarts, but the service will be briefly
unavailable during disk-backed deploys. Keep your project pushed to Git too.

## Security

The OpenCode endpoint is reachable at the public Render URL. Use a long,
unique `OPENCODE_PASSWORD`, keep it private, and do not share pairing links.
Treat any model-provider API key as a secret. If you no longer need public
access, move to a private service plus a secure access tunnel rather than
leaving an unauthenticated endpoint online.
