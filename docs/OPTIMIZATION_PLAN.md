# Wasmdroid + Unkernel Master Optimization & Multi-Phone Plan (M0–M3)

## Measured Baseline (2026-12-12)
Host: Intel Core i5-14400 (10C/16T), 31.77 GB RAM, Intel UHD Graphics 730.
Profile: `1080×1920`, `4 vCPU`, `2048 MiB` RAM (`http://127.0.0.1:8497/`).

| Metric | Idle | Active (`Apps → Settings → Terminal`) |
| --- | --- | --- |
| Renderer CPU (`Antigravity` renderer) | 0.29% total (4.6% of 1 core) | avg **3.8%** · peak **17.3%** total (**277.3%** of 1 core) |
| Renderer RAM (Working Set / Private Commit) | 2,241 MB / 3,792 MB | 2,244–2,400 MB / 3,787–3,865 MB |
| GPU Process RAM / Shared VRAM | 611 MB / 369 MB | peak **1,137.5 MB** / **826.5 MB** |
| Host GPU 3D Utilization | 15.7% | avg **39.4%** · peak **58.1%** |
| Local Runner (`node local/run.mjs`) | 0.00% CPU · 82 MB WS | 0.0% CPU · 82.3 MB WS |
| Guest (`Settings` open, `free -m`, `nproc`) | `4` vCPU, `0 MB` swap | `Displayed +3s862ms`, `1511/1978 MB` RAM used (`466 MB` free) |

---

## Milestones

### M0 — Baseline & Harness (Windows)
- Fork `HTL2910/wasmdroid` + `HTL2910/unkernel` on branch `opt/master`.
- Add `docs/OPTIMIZATION_PLAN.md` and `scripts/bench.ps1` (10-sample CPU, WS/Private RAM, GPU 3D %, GPU Shared VRAM).

### M1 — Single-Host Speed + Multi-Phone + Per-Device Dedicated IP (JS/TS)
1. **Zero-copy scanout & Focus-aware rendering (`unkernel/js/core/gl-gpu.ts`, `web/src/android-gpu.ts`):**
   - Add `ImageBitmapRenderingContext` (`drawFrameBitmap` -> `transferFromImageBitmap`) fast-path.
   - Add `PresentMode` (`active` / `background` / `headless`) controlled by `visibilitychange` and Fleet `postMessage`.
2. **`JitHost` V2 & GC tuning (`unkernel/js/core/jit.ts`):**
   - Allow `globalThis.KW_JIT_V2 = "1"` (`?jitv2=1`) and configurable `nudgeBytes`.
3. **Per-device isolation & instant UI (`unkernel/web/src/`):**
   - `?device=<id>` scopes `kwdisk:android-gpu1-<id>`, tab lock, and `/wisp/<id>/`.
   - `?anim=0`, `?mem=1024|1280|1536|2048`, `?res=720|1080|1440`, `?tz=<IANA_TZ>`, `?snapshots=0`.
4. **Per-Device Proxy Router & Kill-Switch (`local/devices.mjs`, `local/proxy-dialer.mjs`, `local/wisp.mjs`, `local/serve-local.mjs`, `local/fleet.html`):**
   - `/wisp/<deviceId>/` routes each phone through its own `socks5://`, `socks5h://`, or `http://` proxy.
   - Zero local DNS leak (`ATYP=0x03` domainname / HTTP `CONNECT host:port`).
   - Fail-closed kill switch (`0x48 BLOCKED`, zero fallback to host IP).
   - `/api/devices` CRUD + `/rotate-ip` hot-swap + `/fleet` staggered dashboard.

### M2 — 720p Lite + Guest RAM Cut + Kernel/Image zram (Linux / WSL2)
- Add `720×1280` (`dpi: 320`), `2` vCPU, and `1024–1536 MiB` RAM presets.
- Add `guest/distro/android/rootfs/usr/lib/kw-android/zram.sh` + `kwzram` in `zz-kw-android.rc`.
- Add `KW_ANDROID_LITE=1` trim & `ro.config.low_ram=true` in `guest/distro/android/build.sh`.
- Add `kernel/patches/linux/wasm-android-zram.patch` (`CONFIG_ZRAM`, `CONFIG_ZRAM_BACKEND_LZ4`).

### M3 — Deep Engine (Shared GPU Multiplexer + JIT + Go SOCKS5 TCP/UDP)
- **`src/a64/tier.zig`:** Replace global `epochCatchUp() -> retireAll()` storm with a 32-entry lock-free `ic_ring` per-page invalidation ring buffer.
- **`build.zig` + `src/emu/jitcore.zig`:** Configurable `-Dkwemu-jit-pool` (`npool`).
- **`gl/patches/virglrenderer/0025-vrend-vm-id-namespace.patch` + `kw_virgl.{h,c}`:** `vm_id` resource/context namespacing (`kw_vgpu_command_vm`, `kw_vgpu_present_vm`) for multi-VM single-WebGL2 sharing.
- **`relay/proxy.go` + `wisp.go` + `main.go`:** Go relay `/wisp/<deviceId>/` routing with SOCKS5 TCP (`ATYP=0x03`), SOCKS5 `UDP ASSOCIATE`, HTTP `CONNECT`, and strict kill-switch.
