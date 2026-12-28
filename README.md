# Boot Stack Manager for ZimaOS / CasaOS

A small, password-protected web UI that replaces hand-written systemd boot scripts. For each Docker Compose stack it creates a `.service` + `.timer` pair on the **host**, so the stack starts a chosen number of minutes after boot.

It automates exactly this manual setup (example: ownCloud):

```bash
# /etc/systemd/system/owncloud.service
[Unit]
Description=Start ownCloud stack
After=docker.service network-online.target
Requires=docker.service
[Service]
Type=oneshot
ExecStart=/usr/bin/docker compose -f /DATA/.casaos/apps/cloud-owncloud/docker-compose.yml -p cloud-owncloud up -d

# /etc/systemd/system/owncloud.timer
[Unit]
Description=Start ownCloud 5 min after boot
[Timer]
OnBootSec=5min
[Install]
WantedBy=timers.target

systemctl daemon-reload
systemctl enable owncloud.timer
systemctl start owncloud.service
journalctl -u owncloud.service -n 20
```

## What's new in v2.6

- Shorter button labels on stack cards, and a bin icon for **Remove**.

## What's new in v2.5

- **Hold until timer** (per stack): stops the containers at shutdown, so `restart: unless-stopped` does not start them before the boot timer. It does not work with `restart: always`, and a power cut skips the stop. Disabling the boot timer turns it off.

## What's new in v2.4

- **Delete leftovers**: **Found on this host** now also lists leftover units (our own units missing from the app, and old hand-written units for a managed stack), each with a **Delete** button. Detected timers can be deleted too.

## What's new in v2.3

**Quicker sign-in**
- A new **Remember username** switch in Settings, under **Sign-in screen**, fills in your username so you only type your password. The cursor starts in the password box.
- It is off by default and applies only to the browser where you turn it on. The switch never saves your password.
- The sign-in box no longer starts with `admin` filled in. Turn the switch on if you want your username filled in.

**Show password**
- A new eye button shows or hides your password on the sign-in screen and in the **Disable 2FA** form.

**Settings**
- Removed the extra gap above Support.

## What's new in v2.2

- **Pick containers from a list**: the **Health check** dialog lists the stack's containers with their status, so there is no need to type names.

## What's new in v2.1

- **Import fix**: unit files left over from an earlier Boot Stack Manager install are now reused. If a unit with the same name was written by something else, the imported stack gets another name, such as `owncloud-2`.

## What's new in v2

**Interval health check** for each stack. It is off by default.

- Checks one container every N minutes and restarts it if it is not healthy.
- Can restart other containers first (for example a database and Redis) and wait up to 3 minutes for them.
- Set it up with the **Health check** button on a stack card, then pick the containers from the list. Enter `0` as the interval to turn it off.
- Runs on the host as a systemd timer, so it keeps working if the manager container is down.
- **Stop** pauses the check until **Start now** or the next reboot.
- A container without a Docker healthcheck is restarted only when it is not running.

Example for ownCloud:

| Field | Value |
| --- | --- |
| Interval (minutes) | `5` |
| Container to watch | `owncloud` |
| Restart first | `owncloud-db, owncloud-redis` |

If you have your own interval job for the same containers, disable it so the two do not restart them at the same time.

## Features

- **Existing stack detection**: the **Found on this host** list under *Boot stacks* shows hand-written systemd units that run `docker compose -f … -p … up` and already have a timer with a boot delay (`OnBootSec`), like the `owncloud.service` / `owncloud.timer` above. Stacks without a delay are not listed. **Import** creates a managed `bootstack-<name>` timer with the same delay (editable) and disables the old timer so the stack is not started twice; the old unit files are left in place. **Rescan** refreshes the list.
- Add a stack: pick a compose file (**Browse** scans `/DATA/.casaos/apps` and `/DATA/AppData`) or type the path, set the project name and the delay in minutes.
- **Reorder stacks**: drag a card by its handle (or anywhere on it with a mouse), or focus the handle and press Arrow Up / Arrow Down. The order is saved to `stacks.json`. Same behaviour as Tailscale HTTPS Manager.
- Per stack: **Start now**, **Stop** (`docker compose stop`), **Logs** (`journalctl -u … -n 80`, with Refresh), **Enable/Disable timer**, **Change delay**, **Remove**.
- **Health check** (per stack, off by default): every N minutes, if the watched container is not healthy, restart the listed containers first (e.g. database and Redis), wait up to 3 minutes for them, then restart the watched one. Runs on the host as `bootstack-<name>.health.service` / `.health.timer`. A container without a Docker healthcheck is restarted only when it is not running. It does nothing until the boot delay plus 1 minute has passed. **Stop** pauses it until **Start now** or the next reboot; its output appears under **Logs**.
- Live status: running containers, boot timer on/off, result and time of the last run, missing compose file / unit files.
- Login page, optional two-factor authentication (TOTP + recovery codes), failed-login lockout and an HTTPS-only switch, as in Tailscale HTTPS Manager.
- Units are named `bootstack-<name>.service` / `.timer` (change with `UNIT_PREFIX`), so they never overwrite your own units.

## Support

Settings → **Support** has a Buy me a coffee button (<https://buymeacoffee.com/billyj>) and a GitHub link.

## Security note

To reach the host's systemd the container runs **`privileged: true`** with **`pid: host`** and uses `nsenter` to run `systemctl`, `journalctl` and `docker` in the host's namespaces. That is root on the host. Keep the dashboard on a trusted LAN or behind HTTPS (for example Tailscale Serve), use a long unique password, turn on 2FA, and never expose port 7779 publicly.

## Deploy on ZimaOS

1. Copy this folder to e.g. `/DATA/AppData/boot-stack-manager`.
2. Edit `docker-compose.yml` (or `zima-compose.yml` for CasaOS import): set `MANAGER_PASSWORD` and a random `SESSION_SECRET` (32+ characters).
3. Run `docker compose up -d --build`.
4. Open `http://ZIMAOS-IP:7779`, sign in as `admin`.

### Prebuilt Docker image

A GitHub Actions workflow (`.github/workflows/docker-publish.yml`) builds a multi-architecture image (`linux/amd64`, `linux/arm64`, `linux/arm/v7`) and publishes it to GitHub Container Registry as `ghcr.io/billyj80/boot-stack-manager`, tagged with the version from `package.json` and `latest`. It runs on every push to `main`, on `v*` tags and manually from the Actions tab.

- `zima-compose.yml` already uses `ghcr.io/billyj80/boot-stack-manager:latest`, so CasaOS / ZimaOS pulls it instead of building.
- In `docker-compose.yml`, set `image: ghcr.io/billyj80/boot-stack-manager:latest` and remove the `build: .` line to use it.
- If the package is private, make it public under the repository's *Packages* settings, or run `docker login ghcr.io` on the host.
- Source and issues: <https://github.com/billyj80/boot-stack-manager>.

| Setting | Purpose |
| --- | --- |
| `MANAGER_USER` / `MANAGER_PASSWORD` | Dashboard login. |
| `SESSION_SECRET` | Signs session cookies, 32+ random characters, keep stable. |
| `DOCKER_BIN` | Path of `docker` on the host, written into `ExecStart` (default `/usr/bin/docker`). Check with `which docker`. |
| `SCAN_DIRS` | Comma-separated host folders searched (3 levels deep) by **Browse**. |
| `UNIT_PREFIX` / `UNIT_DIR` | Unit name prefix (default `bootstack-`) and unit folder (default `/etc/systemd/system`). |
| `ALLOW_HTTP` | Set to `true` to override **Block HTTP** if you are locked out. |
| `./data` | Stores `stacks.json` and `settings.json`. Use an absolute path outside the app folder on ZimaOS (see `zima-compose.yml`). |

## Behaviour notes

- **The timer is enabled for the next boot, not started immediately.** `systemctl enable --now` on an `OnBootSec=` timer fires at once when the machine has already been up longer than the delay, which would start the stack unexpectedly. Use **Start now** (or the checkbox when adding) to run it right away.
- Changing the delay rewrites the timer file; it applies from the next boot.
- **Remove** deletes the unit files and the timer link. It does not stop or delete the containers.
- Detection only lists units with exactly one `-f` compose file that exists on the host. Anything else can still be added by hand.
- Compose project names are matched lower-cased against the `com.docker.compose.project` label to count running containers.
- File paths must be absolute, end in `.yml`/`.yaml`, and contain no spaces.

## Troubleshooting

- *"Cannot reach the host"*: the container needs `privileged: true` and `pid: host`.
- *Last run failed*: open **Logs**; common causes are a wrong `DOCKER_BIN` or an invalid compose file.
- Manual check on the host: `systemctl list-timers 'bootstack-*'` and `journalctl -u bootstack-NAME.service`.
- Locked out of 2FA: use a recovery code, or stop the container and delete the `"twoFactor"` entry in `data/settings.json`.
