<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/wasmdroid-header-dark.svg">
    <img src="docs/wasmdroid-header-light.svg" width="549" alt="wasmdroid">
  </picture>
</h1>

Android 17 (LineageOS 24) running entirely in a browser tab: https://wasmdroid.dev

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/page-dark.png">
    <img src="docs/screenshots/page-light.png" width="74%" alt="wasmdroid.dev on a computer: Android's home screen on the stage, with the controls and the settings beside it">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/phone.png">
    <img src="docs/screenshots/phone-light.png" width="21%" alt="The page on a phone-sized window: the phone on top, its controls in two rows under it">
  </picture>
</p>
<p align="center"><sub>On a computer and on a phone-sized window, dark or light as your GitHub theme</sub></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/apps.png">
    <img src="docs/screenshots/apps-light.png" width="49%" alt="Android's app drawer in the phone: the apps that come with it">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/aurora.png">
    <img src="docs/screenshots/aurora-light.png" width="49%" alt="Aurora Store in the phone, on its home screen after an anonymous login">
  </picture>
</p>
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/fennec.png">
    <img src="docs/screenshots/fennec-light.png" width="49%" alt="Fennec in the phone showing Wikipedia's Android article, with Private relay chosen under Internet">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/files.png">
    <img src="docs/screenshots/files-light.png" width="49%" alt="Add files: the portal beside the phone sends a 300 MB file into the phone's Download folder">
  </picture>
</p>
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/terminal.png">
    <img src="docs/screenshots/terminal-light.png" width="49%" alt="The root terminal beside the phone: uname -a, Android 17, arm64-v8a and 4 CPUs">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/relay-guide.png">
    <img src="docs/screenshots/relay-guide-light.png" width="49%" alt="The private relay guide: open a terminal, run one command, then Use my relay">
  </picture>
</p>
<p align="center"><sub>The app drawer · Aurora Store · A website in Fennec through a private relay · Add files · the root terminal · the private relay guide</sub></p>

Built on [unkernel](https://github.com/pithings/unkernel) by Pooya Parsa (@pi0): the Linux kernel compiled to
WebAssembly. The Android port lives in the fork in `./unkernel` (branch `wasmdroid/v3`).

## Fleet Fork (`HTL2910/wasmdroid` · branch `opt/master`)

This fork adds a production multi-device local orchestrator, per-device proxy routing, cross-iframe control sync, antidetect identity/property spoofing, and default starter apps on top of upstream `wasmdroid`:

<p align="center">
  <img src="docs/screenshots/fleet-dashboard.png" width="49%" alt="Wasmdroid Fleet UI showing Sync All mode, Fingerprint Preview for OnePlus 12 (CPH2583), and multi-device controls">
  <img src="docs/screenshots/fleet-live-audit.png" width="49%" alt="Live running Android 17 phone1 on Fleet with Broadcast Audit log confirming resetprop=/data/local/tmp/resetprop, model=CPH2583, hw=qcom, and tags=release-keys">
</p>
<p align="center"><sub>Left: Fleet control panel with Sync All &amp; Antidetect fingerprint preview · Right: Live booted Android 17 guest passing <code>resetprop</code> audit</sub></p>

- **Multi-Device Fleet Dashboard (`/fleet`)**: per-device origin isolation (`http://<deviceId>.localhost:8497`), normalized per-device snapshot restore (~4–5s per device), staggered launch queue, `Unfocused mode` throttling (`active` / `background (500ms)` / `headless`), `anim=0`, and `jitv2=1`.
- **Per-Device Proxy & Hot-Swap IP**: independent SOCKS5/HTTP proxy per device over `/wisp/<deviceId>/`, strict proxy kill-switch, and live IP rotation without rebooting Android.
- **Cross-Iframe `Sync All` & `Individual` Control**: click, drag, scroll, type, or use navigation actions on **any** synced device to mirror in real time (`0..1` normalized coordinates + `wasmdroid:ready` handshake), plus Broadcast controls (`Back`, `Home`, `Apps`, `Release Keys`, `Type Text`, `Run Shell`, `Check IPs`).
- **Antidetect Stealth + Auto-Provisioned ARM64 `resetprop`**: 8+ OEM presets (Pixel, Samsung Galaxy S24 Ultra, OnePlus 12, Xiaomi 14, etc.), deterministic Luhn IMEI/ICCID/MAC/GAID/`android_id`, carrier/timezone/locale/battery spoofing, plus automatic host caching & guest streaming of official Magisk v31.1 ARM64 `resetprop` (`/api/antidetect/resetprop` → `/data/local/tmp/resetprop`) to rewrite read-only `ro.*` and `system`/`vendor`/`product`/`odm`/`system_ext` partition properties live in `/dev/__properties__`.
- **Default Starter Apps Pack**: 7 official F-Droid/Fossify APKs cached in `local-data/starter-apks/` (Phone, Contacts, Messages, Camera, Music, Recorder, F-Droid) plus custom `.apk` auto-discovery, silently installed via `cmd package install -g -S`.

### Fleet Quickstart

```bash
git clone --recurse-submodules -b opt/master https://github.com/HTL2910/wasmdroid
cd wasmdroid
node local/build-local-site.mjs
node local/run.mjs
# Open http://127.0.0.1:8497/fleet
```

### Fleet Architecture

<p align="center">
  <img src="docs/diagrams/fleet-architecture.svg" width="100%" alt="Wasmdroid Fleet Architecture: Chrome/Edge multi-iframe host, 1 Shared GPU Process, Local Node Orchestrator, Shared 1.33 GB Store, and Android 17 Guests with per-device proxy exits">
</p>

### Sync All & Antidetect Pipeline

<p align="center">
  <img src="docs/diagrams/sync-and-antidetect-flow.svg" width="100%" alt="Cross-Iframe Sync All Loop-Free Pipeline and Host-Cached ARM64 resetprop Provisioning Pipeline">
</p>

### Live Benchmark, Storage & Scaling Verdict (2 Running Android 17 Phones)

<p align="center">
  <img src="docs/diagrams/benchmark-capacity.svg" width="100%" alt="Live 2-device telemetry (6.97 GB WS, 4% CPU, 5.8% UHD 730 iGPU, 1.33 GB disk) and 32 GB RAM scaling verdict">
</p>

Measured live on **Intel Core i5-14400 (10C/16T) · 31.77 GB RAM · Intel UHD Graphics 730 (2048 MB VRAM)** while running 2 isolated `1080p · 2048 MiB · 4 vCPU` phones in Chrome with `*.localhost:8497` process isolation:

| Component | Working Set (RAM) | Private Commit | Notes |
| --- | --- | --- | --- |
| Phone 1 Renderer (`phone1.localhost`) | `2,927 MB` | `4,163 MB` | `1080p · 2048 MiB · 4 vCPU` |
| Phone 2 Renderer (`phone2.localhost`) | `2,894 MB` | `4,039 MB` | `1080p · 2048 MiB · 4 vCPU` |
| Shared Chrome GPU Process | `1,090 MB` | `1,531 MB` | Single GPU process shared across fleet |
| Local Fleet Server (`node local/run.mjs`) | `55 MB` | `64 MB` | HTTP, `/wisp/`, APIs |
| **Total (2 Phones + Shared GPU + Server)** | **`~6.97 GB`** | **`~9.80 GB`** | Host CPU `4%` · iGPU Engine `5.8%` |

**Local Disk Footprint (`local-data/` shared once across all devices — `1,364.08 MB` ≈ `1.33 GB`):**

| Path | Size | Role |
| --- | --- | --- |
| `android-25b3694716302df8.erofs` (+ `.remap.json`) | `937.67 MB` | Read-only Android 17 base OS image |
| `set-1080-4cpus-home.kwsnap.gz` + `data.kwsparse.gz` | `282.16 MB` | Fast-boot 1080p/4vCPU snapshot (~4–5s restore) |
| `starter-apks/` (7 official F-Droid APKs) | `62.97 MB` | Cached default phone apps pack |
| `site/` + `site-opt/` + `wasmdroid-page.zip` | `80.91 MB` | Upstream + optimized local bundles |
| `tools/resetprop` (Magisk v31.1 ARM64 ELF) | `0.37 MB` | Standalone `resetprop` binary (`384,440` bytes) |

**Capacity Verdict on 32 GB RAM Host:**

| Profile | Per-Phone RAM | Comfortable Capacity | Verdict |
| --- | --- | --- | --- |
| `1080p · 2048 MiB · 4 vCPU` (Fast Snapshot) | `~2.91 GB` WS (`~4.10 GB` commit) | **4–5 phones** (everyday multitasking) / **6–7 phones** (dedicated) | **RAM-bound** — `8+` hits Windows commit/pagefile |
| `720p · 1024 MiB · 2 vCPU` (`anim=0`, `background`/`headless`) | `~1.6–1.9 GB` | **8–10 phones** | Best density for 32 GB RAM; CPU & iGPU still underutilized |

**Live Antidetect Audit (`phone1`, preset `oneplus-12`):**

| Check | Before (`ro.*` unpatched) | After (`/data/local/tmp/resetprop`) | Status |
| --- | --- | --- | --- |
| `resetprop` | `MISSING` | `/data/local/tmp/resetprop` | **PASS** |
| `ro.product.model` | `VirtIO arm64-only` | `CPH2583` | **PASS** |
| `ro.build.fingerprint` | `VirtIO/lineage_virtio_arm64only/.../test-keys` | `OnePlus/CPH2583/OP5929L1:15/...:user/release-keys` | **PASS** |
| `ro.hardware` / `ro.kernel.qemu` / `ro.build.tags` | `virtio` / *(empty)* / `test-keys` | `qcom` / `0` / `release-keys` | **PASS** |
| `android_id` / `adb_enabled` / Battery | `e4b2e598f78c6baf` / `0` / spoofed | `3a9f866b54973e0e` (per-seed) / `0` / `AC=false`, `USB=false` | **PASS** |

## What you can do

- Start Android 17 in a tab: the phone is ready to touch about 2.6 s after Start.
- Use the phone on a stage with its controls beside it. The settings have two groups: Phone (CPUs 4 or 8, Screen
  1080p or 1440p, Theme Auto, Dark or Light) and Internet (wasmdroid's relay or a private relay).
- Browse the internet in the phone.
- Sign in with a Google account (Google Play services through microG) and install apps with Aurora Store.
- Install your own apps: drop or pick a `.apk`, or an app bundle (`.apks`, `.xapk`, `.apkm`). Games in `.xapk` files
  get their game data.
- Move files in and out of the phone. Add files puts files from your computer in the phone's Download folder. Get files
  saves the phone's files to your computer: one file, or a folder's files as one `.zip`. On a wide window a portal
  beside the phone takes dropped files.
- Open a root terminal into the phone: Terminal, beside the phone. On a phone or a narrow window it is a line console.
- Save my phone in this browser and continue it later, or download the phone as one file and load it on another
  computer.
- Share your phone with someone on a call (Beta). Press Share and send them the link. You both see two check words:
  read them to each other, then press Send. The phone goes from your browser straight to theirs, and they go on with
  their own copy, logins included. They download no phone first.
- Run a private relay: the phone's internet then goes through your own computer, with no speed cap. One command
  fetches a small program ([relay/](relay/README.md)), checks its SHA-256 and runs it on 127.0.0.1. No Python,
  nothing else to install. The page's relay guide has the command and a Use my relay button, which restarts Android
  with it.
- Read What's new, Report a problem, Delete download, Restart Android.

## How it works

unkernel runs the real Linux kernel as WebAssembly. For Android there is a kernel variant with binder, BPF and a touch
screen. LineageOS 24's arm64 code runs on unkernel's arm64 emulator, whose JIT translates it to WebAssembly, on 4 or 8
CPUs that share one memory.

Android draws with OpenGL ES through Mesa's virgl driver. virglrenderer, compiled to WebAssembly, replays the drawing
on WebGL2.

The page restores a snapshot of a phone that has already booted (a cold boot takes about a minute). Before you press
Start it downloads the snapshot plus the part of the 900 MB system image that a restored phone reads first (about
400 MB in all); the rest streams in after Start. Everything is kept in the browser (OPFS) and checked by SHA-256, so
the next visit downloads nothing.

The phone has internet: its network card speaks Wisp (TCP and UDP over one WebSocket) to a relay, the one chosen
under Internet in the settings. wasmdroid's relay is a Wisp server in Finland. It lets in only visitors who passed the
captcha, carries TCP to web ports at up to 3 MB/s per visitor, passes the encrypted connections on and keeps no record
of them. A private relay is a Wisp server of the visitor's own: `relay/` on their computer (127.0.0.1, port 6001,
wasmdroid's page only), or one on their server behind HTTPS. The phone's traffic then leaves through that connection,
UDP too.

Add files, Get files and the terminal reach Android through the guest's tty server. A file goes in as Android's shell
user through Android's own storage view, as an app's download does, and Android's media index is told, so the Files
app lists it.

Share saves the phone, then sends it over a WebRTC data channel, encrypted, straight from one browser to the other. A
room on the Worker carries only the two pages' set-up and progress messages. The link's secret sits after its `#`,
which no request carries, and both pages derive the room and the check words from it.

## Limits

- Chrome, Edge, Firefox or Opera on a computer, or Chrome on an Android phone. Brave works after its Shields are turned
  off for the site (the page tells Brave users what to change). The page checks for the features it needs (JSPI, WebGL2),
  not for browser names.
- The phone uses 2048 MB of memory, with 4 or 8 CPUs. The browser's own memory comes on top.
- No iPhone or iPad yet.
- Graphics: it needs WebGL2; NVIDIA and AMD on Windows and Mali on phones work.
- Internet in the phone, through wasmdroid's relay: TCP to web ports only (no UDP), up to 3 MB/s per visitor.
  Through a private relay: no speed cap, UDP too.
- The private relay's script runs on computers only. On a phone, use a Wisp server of your own behind HTTPS.
- The private relay on Windows (`relay.ps1` and the Windows programs) is built but not yet tried on a Windows PC.
- Share needs the two browsers to connect directly. Some networks block that, such as phone networks, offices and
  hotels: download a copy and send the file instead.
- Files: Add files takes files, not folders. One save from Get files is up to 1 GB.
- arm64 apps only.

## Run it locally

wasmdroid also runs on your own computer, from the files of a GitHub release.

You need Node.js 22 or later, about 1.4 GB of free disk (2.2 GB with every phone), and Chrome, Edge, Firefox or Opera.

```
git clone https://github.com/Aditya1404Sal/wasmdroid
cd wasmdroid
node local/run.mjs
```

Then open http://127.0.0.1:8497. Ctrl+C stops it.

- The first run downloads the page, the Android image and the phone for 1080 with 4 CPUs (about 1.3 GB) into
  `local-data/`, and checks each file's SHA-256. Later runs download nothing.
- The other phones (1440, 8 CPUs) download when you pick them in the page. `node local/run.mjs --all` downloads them
  all at once.
- Only the computer that runs it can open the page: the page needs a secure connection, and without HTTPS a browser
  gives one only to 127.0.0.1. On a phone, use https://wasmdroid.dev.
- The phone's internet goes through your own connection, with no speed cap: the local server is its relay
  (`ws://127.0.0.1:8497/wisp/`), so there is no private relay to run. It carries TCP (no UDP) to public addresses
  only, never to your own network.
- The page has no human check and no Share.

To build the page, the image or the phones yourself, see [Build and deploy](#build-and-deploy-outline).

## Repo layout

```
unkernel/   git submodule: the Android port of unkernel (branch wasmdroid/v3)
worker/     the Cloudflare Worker that serves the private bucket (worker.mjs, its tests, file-bucket.mjs, wrangler.jsonc)
            and Share's rooms (share-room.mjs, a Durable Object)
site/       build-site.sh builds the page from ./unkernel; assemble-site.mjs picks the files into site/dist (git-ignored)
relay/      the private relay: relay.sh and relay.ps1 (served at /relay.sh and /relay.ps1), the Go program they fetch from
            /relay/ (wasmdroid-relay, a Wisp server on 127.0.0.1), build.sh and their tests; see relay/README.md
local/      local.sh and serve-local.mjs: a local stand-in for the Worker, the bucket and Turnstile; run.mjs (Run it
            locally), wisp.mjs (its relay), make-release.mjs (its release's files, listed in release.json), plus the fork's
            fleet orchestrator (fleet.html, devices.mjs, antidetect.mjs, resetprop.mjs, starter-apps.mjs, proxy-dialer.mjs,
            and build-local-site.mjs)
docs/       architecture & telemetry SVG diagrams (docs/diagrams/) and live Fleet screenshots (docs/screenshots/)
deploy/     r2-put.mjs (upload to R2), wr.sh (wrangler with the token), secrets.sh, upload.sh, smoke.sh
```

## Build and deploy (outline)

Clone with `git clone --recurse-submodules`. The site needs inputs that are built with the fork's `guest/` and `kernel/`
tooling (see `unkernel/guest/README.md`, "The android image"): the Android kernel bundle, the image folder
(`android.erofs` and `android.id`), the default kernel, the distros folder and the GL build. The scripts read them
from environment variables:

| Variable | What it is | Default |
| --- | --- | --- |
| `WASMDROID_ANDROID_KERNEL` | the built Android kernel bundle (`android-wasmdroid.wasm`) | required |
| `WASMDROID_ANDROID_KERNEL_SHA256` | the sha256 that bundle must have | the line in `site/android-kernel.sha256` |
| `WASMDROID_IMAGE_DIR` | folder with `android.erofs` and `android.id` | required (local server: `./image`) |
| `KW_KERNEL` | the default kernel bundle (`default.wasm`) | required |
| `KW_DISTROS` | the distros folder | required |
| `KW_GL` | the GL build folder | required |
| `WASMDROID_UNKERNEL` | the unkernel tree | `./unkernel` |
| `TURNSTILE_KEY` | the public Turnstile site key for a deploy build | Cloudflare's test key |
| `KW_WISP` | the page's Wisp server, the site's own `/wisp/` route (e.g. `wss://wasmdroid.dev/wisp/`) | none: no internet |
| `RELAY_BIN_DIR` | the relay programs and their `SHA256SUMS` (`relay/build.sh OUT`); the scripts must pin these sums | required |
| `DISTRO_URL` | the image's path on the site (a deploy names it by image id) | `/files/distros/android.erofs` |
| `SITE_DIR` | where the site is assembled | `site/dist` |
| `BUILD_LOG` | the build log | `logs/build-site.log` |
| `SET_DIR` | the snapshot sets: `<resolution>/<look>/home.kwsnap.gz` and `data.kwsparse.gz` | `./set` |
| `SET_PREFIX` | the sets' path in the bucket and on the site (`upload.sh`, `smoke.sh`); the page reads its sets under `lineage/v6`, so set `SET_PREFIX=lineage/v6` | `lineage/v5` |
| `IMAGE_FILE` | local server: the image file | `$WASMDROID_IMAGE_DIR/android.erofs` |
| `PORT` | local server port | `8497` |
| `STOP`, `DELAY_MS`, `COOKIE_MAX_AGE`, `READ_LOG` | local server test knobs (daily-stop answer, delay, cookie age, read log file) | off |
| `WRANGLER_BIN` | the wrangler executable | `wrangler` on PATH |

1. `relay/build.sh OUT` builds the local relay's programs (Go 1.26.4) into a folder outside the repo: `RELAY_BIN_DIR`.
2. `site/build-site.sh` builds the page and assembles `site/dist`, with the relay's scripts at `/relay.sh` and
   `/relay.ps1` and its programs under `/relay/`.
3. `local/local.sh up` serves it locally on 127.0.0.1 (with `SET_DIR` and `WASMDROID_IMAGE_DIR` set).
4. `deploy/upload.sh` uploads the image and the snapshot sets to R2.
5. `deploy/secrets.sh worker/wrangler.jsonc` sets the Worker's secrets (`WISP_KEY` too when `WISP_KEY_FILE` names
   the Wisp server's key file), then `deploy/wr.sh deploy`.
6. `deploy/smoke.sh <base URL> <image path>` checks the deployed site from outside.

For a Run it locally release, build the page with `KW_WASMDROID_LOCAL=1` (the page's texts for a local run),
the phones' manifests in `unkernel/web/public/lineage/v6/`, `KW_WISP=ws://127.0.0.1:8497/wisp/` and `DISTRO_URL`
naming the image by the first 16 hex digits of its SHA-256 (`/files/distros/android-<16 hex digits>.erofs`). Then
`node local/make-release.mjs --tag TAG --site SITE --image FILE --sets SETS --out OUT` puts the release's files and
their `SHA256SUMS` in `OUT` (the page without the private relay's files) and writes `local/release.json`.
`node --test local/*.test.mjs` tests the local run's relay (`local/wisp.mjs`).

The deploy scripts read the Cloudflare token, account id, R2 keys and Turnstile secret from
`~/.config/wasmdroid/cloudflare.env` and never print them. The snapshot sets are made with test tools that are not in
this repo yet.

The internet: the Worker's `/wisp/` route takes the page's WebSocket only with the session cookie and the site's own
Origin, then passes it to the Wisp server (`https://wisp.wasmdroid.dev/wisp/` in `worker/worker.mjs`) with the
`X-Wisp-Key` header and the visitor's address in `X-Real-IP` (IPv6 by /64). The Wisp server itself is not in this
repo: wisp-server-python behind Caddy, which checks the key; per-visitor limits, no UDP, and a firewall that lets it
reach only public addresses on web ports.

A private relay: `relay/` is a small Wisp server for one's own computer, so the phone's internet goes through that
computer's connection (TCP and UDP, no per-visitor limit). `curl -fsSL https://wasmdroid.dev/relay.sh | sh` (or
`irm https://wasmdroid.dev/relay.ps1 | iex` on Windows) fetches the program for that computer, checks its SHA-256 and
runs it on 127.0.0.1; it takes wasmdroid's page only and refuses that computer and its local network. Nothing to
install first: no Python.

## License

MIT for this repo (see `LICENSE`). The relay's programs also carry Go's standard library (BSD-3-Clause) and
[github.com/coder/websocket](https://github.com/coder/websocket) (ISC): `relay/LICENSES.md`. The `unkernel` submodule
keeps its own licenses: GPL-2.0-or-later unless a file says otherwise, GPL-2.0-only for the Linux kernel patches, and
MIT for the JavaScript SDK and the page (`js/`, `web/`).
The Android image that the site serves holds LineageOS and six F-Droid apps (Calculator, Notes and File Manager from Fossify, Etar, Fennec F-Droid and Aurora Store) and microG, each under its own license.
