# Antidetect Deep Hardening, Proxy Geo-Match & Deep Audit Card Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Eliminate live carrier/build/timezone leaks in `android-antidetect.ts`, auto-match per-device `Timezone` / `Locale` / `Carrier` / `MCC-MNC` / `Country` to each phone's real proxy exit IP over `dialViaProxy`, and surface an 8-point `Deep Audit` score (`PASS` / `WARN` / `FAIL`) directly on every Fleet card.

**Architecture:** Three small, composable layers aligned with the existing codebase boundaries:
1. **Guest Script & Audit Channel (`unkernel/web/src/`)**: Dedicated safe regexes (`CARRIER_RE`, `DISPLAY_RE`) so valid values like `AT&T` and `CPH2583_15.0.0.406(EX01)` survive sanitization while keeping shell metacharacters blocked; disable `auto_time_zone` so `persist.sys.timezone` stays pinned; add structured `wasmdroid:antidetect-audit` request/reply messaging.
2. **Proxy-Tunneled GeoIP & Scorer (`wasmdroid/local/`)**: `local/proxy-geo.mjs` probes the outbound exit IP *through* each device's proxy via `dialViaProxy` (respecting `strictProxy`, zero host-IP fallback leak) and maps country codes to mobile carrier/locale defaults; `local/audit-score.mjs` acts as the single-source-of-truth 8-check scorer exposed at `POST /api/devices/:id/sync-geo` and `POST /api/devices/:id/audit-score` in `local/serve-local.mjs`.
3. **Fleet Dashboard UI (`wasmdroid/local/fleet.html`)**: Adds `Match Proxy Geo` per card, `Match All Geo` broadcast action, structured `Audit Stealth` scoring, and expandable per-card `PASS / WARN / FAIL` pills + rebuilds `local-data/site-opt`.

**Tech Stack:** TypeScript (`unkernel/web`, `tsc --noEmit` with `noUncheckedIndexedAccess`), Node.js 24 ESM (`wasmdroid/local`), `node:test` + `node:assert/strict`, `node:http` / `node:tls` / `dialViaProxy`, Windows PowerShell 5.1 (`;` + `$LASTEXITCODE`).

---

## File Structure Map

| File | Responsibility | Action |
| --- | --- | --- |
| `unkernel/web/src/android-antidetect.ts` | Carrier/display regexes, `auto_time_zone 0`, `ro.product.locale`, extended `ANTIDETECT_AUDIT_CMD` | Modify |
| `unkernel/web/src/fleet-sync.ts` | Add `wasmdroid:antidetect-audit` message variant in `parseSyncMessage` | Modify |
| `unkernel/web/src/android.ts` | Handle `wasmdroid:antidetect-audit` -> call `auditAntidetect(vm)` -> post `wasmdroid:antidetect-result` | Modify |
| `unkernel/web/test/android-antidetect.test.ts` | TDD coverage for `AT&T`, `(EX01)`, injection guard, `auto_time_zone`, extended audit keys, `antidetect-audit` | Modify |
| `local/proxy-geo.mjs` | Proxy-tunneled GeoIP lookup (`dialViaProxy`) + 16-country carrier/MCC/MNC/locale lookup table | Create |
| `local/proxy-geo.test.mjs` | Mock SOCKS5/HTTP proxy + HTTP GeoIP test + strictProxy failure test + country mapping tests | Create |
| `local/audit-score.mjs` | Pure 8-check `evaluateDeepAudit(device, guestAudit, liveGeo?)` returning `{ score, maxScore, verdict, checks }` | Create |
| `local/audit-score.test.mjs` | Unit tests for 100/100 PASS, `VirtIO`/`test-keys` FAIL, `carrier=-`, `tz=GMT` mismatch WARN, IP-vs-TZ FAIL | Create |
| `local/serve-local.mjs` | Expose `POST /api/devices/:id/sync-geo` and `POST /api/devices/:id/audit-score` with CORP/CORS headers | Modify |
| `local/antidetect.test.mjs` | HTTP integration tests for `/sync-geo` and `/audit-score` endpoints | Modify |
| `local/fleet.html` | `Match Proxy Geo`, `Match All Geo`, structured `Audit Stealth` -> `/audit-score`, per-card score badge + drawer | Modify |
| `local/fleet-sync.test.mjs` | Assert Fleet UI wiring for `wasmdroid:antidetect-audit`, `sync-geo`, `audit-score` | Modify |

---

### Task 1: Fix `CARRIER_RE` / `DISPLAY_RE`, Pin `auto_time_zone=0`, and Extend `ANTIDETECT_AUDIT_CMD` (`unkernel`)

**Files:**
- Modify: `unkernel/web/src/android-antidetect.ts`
- Modify: `unkernel/web/test/android-antidetect.test.ts`

Why: Live testing on `phone1` (`preset=oneplus-12`) logged `carrier=-` and `tz=GMT` because `LABEL_RE` rejected the `&` in `"AT&T"`, parentheses in `buildDisplay` (`"CPH2583_15.0.0.406(EX01)"`) were rejected, and Android's `auto_time_zone=1` can revert timezone to `GMT` when NTP/NITZ fails or after snapshot wake.

- [ ] **Step 1: Write the failing unit tests in `unkernel/web/test/android-antidetect.test.ts`**

Add assertions inside `test("buildAntidetectScript emits settings, setprop, resetprop guard, battery, and persisted json when enabled")` and a dedicated test verifying `AT&T`, `(EX01)`, `auto_time_zone`, and extended `ANTIDETECT_AUDIT_CMD` keys while still blocking injection in `brand`/`carrier`/`buildDisplay`:

```ts
test("buildAntidetectScript preserves safe carrier ampersands and display parentheses while blocking injection", () => {
	const oneplus = sampleProfile({
		preset: "oneplus-12",
		carrier: "AT&T",
		buildDisplay: "CPH2583_15.0.0.406(EX01)",
		model: "CPH2583",
	});
	const script = buildAntidetectScript(oneplus, "America/New_York");
	assert.ok(script.includes("setprop gsm.sim.operator.alpha 'AT&T' || true"));
	assert.ok(script.includes("setprop gsm.operator.alpha 'AT&T' || true"));
	assert.ok(script.includes('"$RP" -n ro.build.display.id \'CPH2583_15.0.0.406(EX01)\''));
	assert.ok(script.includes("settings put global auto_time_zone '0' || true"));
	assert.ok(script.includes('"$RP" -n ro.product.locale \'en-US\''));

	// Injection payloads must still be dropped cleanly
	const poisoned = sampleProfile({
		brand: "google&id",
		carrier: "AT&T; reboot",
		buildDisplay: "A$(id)",
	});
	const safeScript = buildAntidetectScript(poisoned, "America/Chicago");
	assert.equal(safeScript.includes("google&id"), false);
	assert.equal(safeScript.includes("reboot"), false);
	assert.equal(safeScript.includes("$(id)"), false);
});

test("ANTIDETECT_AUDIT_CMD checks build_display, mcc_mnc, country_iso, qemu, debuggable, and battery", () => {
	for (const key of ["build_display=", "mcc_mnc=", "country_iso=", "qemu=", "debuggable=", "battery_ac=", "battery_level="]) {
		assert.ok(ANTIDETECT_AUDIT_CMD.includes(key), `ANTIDETECT_AUDIT_CMD missing ${key}`);
	}
});
```

- [ ] **Step 2: Run tests to verify they fail (RED)**

```powershell
Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid\unkernel'; node --test web/test/android-antidetect.test.ts
```
Expected: FAIL (`AT&T` stripped by `LABEL_RE`, `(EX01)` stripped by `LABEL_RE`, `auto_time_zone` absent, audit keys absent).

- [ ] **Step 3: Implement minimal changes in `unkernel/web/src/android-antidetect.ts`**

1. Near line 60, keep `LABEL_RE` strict (`brand`/`glVendor` unchanged) and add two narrow regexes:
```ts
const CARRIER_RE = /^[A-Za-z0-9 ._,:&/+-]{1,80}$/;
const DISPLAY_RE = /^[A-Za-z0-9 ._,:/+()-]{1,160}$/;
```
2. In `sanitizeProfile`: use `allow(profile.buildDisplay, DISPLAY_RE)` and `allow(profile.carrier, CARRIER_RE)`.
3. In `buildAntidetectScript`:
   - When `tz` is non-empty, run `putSetting("global", "auto_time_zone", "0");` alongside `putProp("persist.sys.timezone", tz);` and `setprop persist.sys.timezone` before `am broadcast` is optional, or keep `setprop persist.sys.timezone`.
   - Include `["ro.product.locale", p.locale]` in `resetProps` when `p.locale` is non-empty.
4. In `ANTIDETECT_AUDIT_CMD`: add lines for `build_display`, `mcc_mnc`, `country_iso`, `qemu` (`getprop ro.kernel.qemu`), `debuggable` (`getprop ro.debuggable`), `battery_ac`, `battery_usb`, `battery_level` (parsed via single `dumpsys battery` subshell or `awk`). Update `auditAntidetect` summary string to keep existing fields plus `display`/`mcc`.

- [ ] **Step 4: Run TypeScript check and `android-antidetect` tests to verify GREEN**

```powershell
Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid\unkernel'; npx tsc --noEmit -p web/tsconfig.json; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; node --test web/test/android-antidetect.test.ts
```
Expected: `tsc` exit 0, all tests in `android-antidetect.test.ts` pass.

- [ ] **Step 5: Commit Task 1 in `unkernel` submodule**

```powershell
Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid\unkernel'; git add web/src/android-antidetect.ts web/test/android-antidetect.test.ts; git commit -m "Allow carrier ampersand and display parens, pin auto_time_zone, extend audit"
```

---

### Task 2: Add Structured `wasmdroid:antidetect-audit` PostMessage Channel (`unkernel`)

**Files:**
- Modify: `unkernel/web/src/fleet-sync.ts`
- Modify: `unkernel/web/src/android.ts`
- Modify: `unkernel/web/test/fleet-sync.test.ts`

Why: Currently `fleet.html` runs `btn-bc-audit` via `sync-exec` printing an unstructured string (`echo "..."`), so the host cannot cleanly compute a structured 8-check `PASS/WARN/FAIL` score per card without fragile regex parsing. Adding a dedicated `wasmdroid:antidetect-audit` message returns `auditAntidetect(vm)`'s structured `audit: Record<string, string>` dictionary via `wasmdroid:antidetect-result`.

- [ ] **Step 1: Write failing tests in `unkernel/web/test/fleet-sync.test.ts` and `android-antidetect.test.ts`**

Add to `fleet-sync.test.ts`:
```ts
test("parseSyncMessage validates wasmdroid:antidetect-audit", () => {
	assert.deepEqual(parseSyncMessage({ type: "wasmdroid:antidetect-audit", id: "aud-1" }), {
		type: "wasmdroid:antidetect-audit",
		id: "aud-1",
	});
	assert.deepEqual(parseSyncMessage({ type: "wasmdroid:antidetect-audit" }), {
		type: "wasmdroid:antidetect-audit",
	});
	assert.equal(parseSyncMessage({ type: "wasmdroid:antidetect-audit", id: 123 }), null);
});
```
And in `fleet-sync.test.ts` wiring check, require `"wasmdroid:antidetect-audit"` in `android.ts`.

- [ ] **Step 2: Run test to verify it fails (RED)**

```powershell
Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid\unkernel'; node --test web/test/fleet-sync.test.ts
```
Expected: FAIL (`parseSyncMessage({ type: "wasmdroid:antidetect-audit" })` returns `null`).

- [ ] **Step 3: Implement `wasmdroid:antidetect-audit` in `fleet-sync.ts` and `android.ts`**

1. In `unkernel/web/src/fleet-sync.ts`:
   - Add `| { type: "wasmdroid:antidetect-audit"; id?: string }` to `FleetSyncMessage`.
   - Add `case "wasmdroid:antidetect-audit":` in `parseSyncMessage`: if `m.id !== undefined && typeof m.id !== "string"` return `null`; trim non-empty `id` cleanly and return `{ type: "wasmdroid:antidetect-audit", ...(id ? { id } : {}) }`.
2. In `unkernel/web/src/android.ts` (near `applyAntidetectMessage`, lines 283–318):
   - Extract shared helper `postAntidetectResult(id: string | undefined, ok: boolean, summary: string, audit?: Record<string, string>)` (DRY — shared by both `applyAntidetectMessage` and `auditAntidetectMessage`!).
   - Add `auditAntidetectMessage(msg: Extract<FleetSyncMessage, { type: "wasmdroid:antidetect-audit" }>)`: checks `inputVm`, calls `auditAntidetect(vm)`, replies with `wasmdroid:antidetect-result` containing `res.audit`.
   - Route `else if (msg.type === "wasmdroid:antidetect-audit") void auditAntidetectMessage(msg);` inside `window.addEventListener("message", ...)`.

- [ ] **Step 4: Run `tsc --noEmit` and all `unkernel` tests to verify GREEN**

```powershell
Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid\unkernel'; npx tsc --noEmit -p web/tsconfig.json; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; node --test web/test/fleet-sync.test.ts web/test/android-antidetect.test.ts web/test/android-starter-apps.test.ts
```
Expected: exit 0, 100% tests pass.

- [ ] **Step 5: Commit Task 2 in `unkernel` submodule**

```powershell
Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid\unkernel'; git add web/src/fleet-sync.ts web/src/android.ts web/test/fleet-sync.test.ts; git commit -m "Add structured wasmdroid:antidetect-audit postMessage handler"
```

---

### Task 3: Proxy-Tunneled GeoIP Resolver (`local/proxy-geo.mjs`)

**Files:**
- Create: `wasmdroid/local/proxy-geo.mjs`
- Create: `wasmdroid/local/proxy-geo.test.mjs`

Why: Matching timezone/locale/carrier to the *actual exit IP* of each device's SOCKS5/HTTP proxy prevents timezone-vs-IP mismatches flagged by `iphey.com` and `whoer.net`. Must use `dialViaProxy` from `local/proxy-dialer.mjs` whenever `device.proxy` is configured so the lookup exits through the proxy (never leaking/querying the host IP directly when a proxy is set).

- [ ] **Step 1: Write the failing test suite `wasmdroid/local/proxy-geo.test.mjs`**

Test:
1. `geoProfileForCountry("US")` -> `{ countryIso: "us", locale: "en-US", carrier: "T-Mobile", mccMnc: "310260" }`, `geoProfileForCountry("VN")` -> `vi-VN` / `Viettel` / `45204`, unknown country defaults cleanly to `en-US` with its lowercase `countryIso`.
2. `lookupProxyGeo("http://127.0.0.1:<proxyPort>", { dialImpl, endpoints })` parses HTTP response over the tunneled socket and returns `{ ok: true, ip, countryCode, timezone, city, suggested: { ... } }`.
3. `lookupProxyGeo("", { strictProxy: true })` returns `{ ok: false, error: /proxy/i }` without calling any endpoint; and `lookupProxyGeo("socks5://127.0.0.1:1", { dialImpl: failingDial })` never falls back to direct `fetch`!

- [ ] **Step 2: Run test to verify it fails (RED)**

```powershell
Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid'; node --test local/proxy-geo.test.mjs
```
Expected: FAIL (`Cannot find module './proxy-geo.mjs'`).

- [ ] **Step 3: Implement `wasmdroid/local/proxy-geo.mjs`**

Key exports:
- `COUNTRY_TELECOM_MAP`: table for `US`, `GB`, `VN`, `SG`, `JP`, `DE`, `FR`, `KR`, `CA`, `AU`, `NL`, `TH`, `ID`, `PH`, `IN`, `BR` mapping `{ locale, carrier, mccMnc }`.
- `export function geoProfileForCountry(countryCode, timezone = "")`: normalizes 2-letter ISO code, returns `{ timezone, countryIso, locale, carrier, mccMnc }`.
- `async function httpGetViaSocket(socket, urlObj, timeoutMs)`: sends raw `HTTP/1.1 GET` with `Connection: close`, strips headers & decodes chunked or `Content-Length` JSON safely (<= 64 KB cap).
- `export async function lookupProxyGeo(proxyUrl, opts = {})`:
  - Supports custom `endpoints` (default: `["http://ip-api.com/json/?fields=status,message,countryCode,timezone,city,query", "https://ipwho.is/"]`). Uses `tls.connect({ socket, servername })` for `https:` endpoints or plain socket for `http:`.
  - If `proxyUrl` is non-empty: ALWAYS dials through `opts.dialImpl ?? dialViaProxy` — **never** falls back to direct `fetch` if the proxy fails.
  - If `proxyUrl` is empty: uses direct `net.connect` only when `!opts.strictProxy` (returns `{ ok: false, error: "Strict Kill-Switch requires a proxy URL" }` otherwise).
  - Returns `{ ok: true, ip, countryCode, timezone, city, suggested: geoProfileForCountry(countryCode, timezone) }` or `{ ok: false, error }`.

- [ ] **Step 4: Run `proxy-geo.test.mjs` to verify GREEN**

```powershell
Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid'; node --test local/proxy-geo.test.mjs
```
Expected: pass 100%.

- [ ] **Step 5: Commit Task 3 in `wasmdroid`**

```powershell
Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid'; git add local/proxy-geo.mjs local/proxy-geo.test.mjs; git commit -m "Add proxy-tunneled GeoIP resolver and country telecom mapper"
```

---

### Task 4: Single-Source-of-Truth Deep Audit Scorer (`local/audit-score.mjs`) & Host Endpoints (`local/serve-local.mjs`)

**Files:**
- Create: `wasmdroid/local/audit-score.mjs`
- Create: `wasmdroid/local/audit-score.test.mjs`
- Modify: `wasmdroid/local/serve-local.mjs`
- Modify: `wasmdroid/local/antidetect.test.mjs`

Why: Both UI and tests should rely on ONE authoritative audit scorer evaluating all 8 stealth checks instead of duplicating threshold logic in `fleet.html`.

- [ ] **Step 1: Write failing tests in `local/audit-score.test.mjs` and `local/antidetect.test.mjs`**

1. `local/audit-score.test.mjs` tests `evaluateDeepAudit(device, audit, liveGeo?)` across 8 checks:
   - `resetprop_binary` (weight 20): `audit.resetprop !== "MISSING"` and non-empty
   - `device_identity` (weight 20): `model`, `hardware`, `fingerprint` match `device.antidetect` and contain no `virtio`/`lineage`/`generic`/`goldfish`
   - `build_security` (weight 15): `tags === "release-keys"` and `debuggable !== "1"` and `qemu !== "1"`
   - `android_id` (weight 10): equals `device.antidetect.androidId`
   - `adb_hidden` (weight 10): `adb_enabled === "0"` (when `hideRootEmu !== false`)
   - `carrier_locale` (weight 10): non-empty `carrier` (not `-`) + matching `locale` & `mcc_mnc`
   - `battery_spoof` (weight 5): `battery_ac === "0"` (or `false`) and `battery_usb === "0"` (or `false`)
   - `timezone_geo` (weight 10): `audit.timezone` non-empty, not `GMT`/`UTC` when device TZ is set, and matches `liveGeo.timezone` (if supplied).
   - Verifies verdict thresholds: `score === 100 && no fails` -> `"PASS"`, any `"fail"` -> `"FAIL"`, `"warn"` with no `"fail"` -> `"WARN"`.
2. `local/antidetect.test.mjs` adds endpoint tests on `serveLocal`:
   - `POST /api/devices/phone1/audit-score` with JSON `{ audit: { ... } }` returns `200`, `score`, `verdict`, `checks` (with CORP cross-origin headers).
   - `POST /api/devices/phone1/sync-geo` (passing injected/mocked `geoLookup` option on `serveLocal` or overriding device `proxy: ""` error check when `strictProxy: true`) returns `400`/`502` or updates `devices.json` with matched `timezone` + `antidetect` (`locale`, `carrier`, `mccMnc`, `countryIso`) without modifying `fingerprintSeed`, `model`, `imei`, or `androidId`!

- [ ] **Step 2: Run tests to verify failure (RED)**

```powershell
Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid'; node --test local/audit-score.test.mjs local/antidetect.test.mjs
```
Expected: FAIL (`audit-score.mjs` missing; endpoints return `404`).

- [ ] **Step 3: Implement `local/audit-score.mjs` and wire endpoints in `local/serve-local.mjs`**

1. Create `local/audit-score.mjs` exporting `evaluateDeepAudit(device, audit, liveGeo = null)`: deterministic 8-check array, sum `score` (`0..100`), `verdict` (`"PASS" | "WARN" | "FAIL"`).
2. In `local/serve-local.mjs`:
   - Accept optional `lookupGeo = lookupProxyGeo` parameter in `serveLocal({ ... })` for fast offline unit testing.
   - Add `POST /api/devices/:id/sync-geo`: looks up device, calls `await lookupGeo(device.proxy, { strictProxy: device.strictProxy })`, updates device via `upsertDevice({ ...existing, timezone: geo.timezone || existing.timezone, antidetect: { ...existing.antidetect, locale: ..., carrier: ..., mccMnc: ..., countryIso: ... } }, devicesFile)`, returns `200 { ok: true, geo, device }` (with `crossHeaders`).
   - Add `POST /api/devices/:id/audit-score`: reads `{ audit, liveGeo }`, runs `evaluateDeepAudit(device, body.audit, body.liveGeo ?? null)`, returns `200 { ok: true, id, ...result }` (with `crossHeaders`).

- [ ] **Step 4: Run tests to verify GREEN**

```powershell
Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid'; node --test local/audit-score.test.mjs local/antidetect.test.mjs
```
Expected: pass 100%.

- [ ] **Step 5: Commit Task 4 in `wasmdroid`**

```powershell
Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid'; git add local/audit-score.mjs local/audit-score.test.mjs local/serve-local.mjs local/antidetect.test.mjs; git commit -m "Add Deep Audit scorer and sync-geo / audit-score API endpoints"
```

---

### Task 5: Wire Fleet UI (`Match Proxy Geo`, `Deep Audit` Score Badge) & Rebuild `site-opt`

**Files:**
- Modify: `wasmdroid/local/fleet.html`
- Modify: `wasmdroid/local/fleet-sync.test.mjs`

Why: Give the operator 1-click proxy geo-matching (`Match Proxy Geo` on cards + `Match All Geo` in toolbar) and instant visual `100/100 PASS` / `WARN` / `FAIL` badges per device card when auditing.

- [ ] **Step 1: Write failing assertion in `local/fleet-sync.test.mjs`**

Assert `fleet.html` contains:
- `wasmdroid:antidetect-audit`
- `/api/devices/${encodeURIComponent(id)}/audit-score`
- `/api/devices/${encodeURIComponent(id)}/sync-geo`
- `data-audit-pill` and `data-action="sync-geo"` and `btn-bc-sync-geo`

- [ ] **Step 2: Run test to verify it fails (RED)**

```powershell
Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid'; node --test local/fleet-sync.test.mjs
```
Expected: FAIL.

- [ ] **Step 3: Implement UI wiring in `local/fleet.html`**

1. Track `const auditScores = new Map();` (`deviceId -> { score, verdict, checks }`) and `function renderAuditPill(id)` updating `[data-audit-pill="${id}"]` + tooltip summary of failed/warn checks (e.g. `100/100 PASS`, `85/100 WARN`, `55/100 FAIL`).
2. Add `[data-audit-pill="${id}"]` badge in card `meta-row` and `Match Geo` (`data-action="sync-geo"`) button in `controls-row` + `Match All Geo` button (`#btn-bc-sync-geo`) in broadcast bar.
3. Clicking `Match Geo` / `Match All Geo` calls `POST /api/devices/:id/sync-geo` -> updates device list & form, and if the device is currently running, automatically sends `wasmdroid:antidetect-apply` with `{ antidetect: dev.antidetect, timezone: dev.timezone }` so the new TZ/carrier/locale apply live without reboot!
4. Clicking `Audit Stealth` (`#btn-bc-audit`) sends `{ type: "wasmdroid:antidetect-audit", id }` to running targets. When `wasmdroid:antidetect-result` arrives with `d.audit`, call `POST /api/devices/:id/audit-score` -> store score in `auditScores` -> update card badge & append itemized `PASS/WARN/FAIL` breakdown to `Broadcast Output`.

- [ ] **Step 4: Run FULL test suites (`unkernel` + `wasmdroid`) + rebuild `site-opt` & restart daemon**

```powershell
Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid\unkernel'; npx tsc --noEmit -p web/tsconfig.json; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; node --test web/test/fleet-sync.test.ts web/test/android-antidetect.test.ts web/test/android-starter-apps.test.ts; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid'; node --test local/*.test.mjs
```
Then stop old `node local/run.mjs`, rebuild `node local/build-local-site.mjs`, restart `node local/run.mjs` on port `8497`, load `/fleet`, test `Match Proxy Geo` + `Apply Antidetect` + `Audit Stealth`, and verify `100/100 PASS`!

- [ ] **Step 5: Final commit in `wasmdroid` (and push `unkernel` then `wasmdroid` on `opt/master`)**

```powershell
Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid\unkernel'; git push origin opt/master; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; Set-Location 'c:\Users\Xin Chao\Pictures\Github\salwarmdroids\wasmdroid'; git add local/fleet.html local/fleet-sync.test.mjs unkernel; git commit -m "Wire Match Proxy Geo and Deep Audit Score UI on Fleet cards"; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; git push origin opt/master
```
