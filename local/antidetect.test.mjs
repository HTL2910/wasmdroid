// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Aditya Salunkhe
// node --test local/antidetect.test.mjs: presets, Luhn IMEI/ICCID, determinism, devices.mjs compat, and HTTP APIs.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
	ANTIDETECT_PRESETS,
	generateAntidetect,
	getPreset,
	isValidLuhn,
	luhnCheckDigit,
	presetForDevice,
} from "./antidetect.mjs";
import {
	getDevice,
	loadDevices,
	randomizeDeviceFingerprint,
	upsertDevice,
} from "./devices.mjs";
import { serveLocal } from "./serve-local.mjs";

const dir = mkdtempSync(path.join(tmpdir(), "wasmdroid-antidetect-"));
const devicesFile = path.join(dir, "devices.json");
const legacyFile = path.join(dir, "legacy-devices.json");
const apiDevicesFile = path.join(dir, "api-devices.json");

const localServer = await serveLocal({
	site: dir,
	sets: dir,
	image: path.join(dir, "none.erofs"),
	port: 0,
	devicesFile: apiDevicesFile,
});
const PORT = localServer.address().port;
const ORIGIN = `http://127.0.0.1:${PORT}`;

after(() => {
	localServer.closeAllConnections();
	localServer.close();
	rmSync(dir, { recursive: true, force: true });
});

function rawHttpRequest(port, method, reqPath, headers = {}) {
	return new Promise((resolve, reject) => {
		const req = http.request({ host: "127.0.0.1", port, method, path: reqPath, headers }, (res) => {
			const chunks = [];
			res.on("data", (c) => chunks.push(c));
			res.on("end", () => {
				resolve({
					status: res.statusCode,
					headers: res.headers,
					body: Buffer.concat(chunks).toString("utf8"),
				});
			});
		});
		req.on("error", reject);
		req.end();
	});
}

test("antidetect presets cover >= 8 realistic OEMs and auto-pick distinct presets for phone1..phone-04", () => {
	assert.ok(ANTIDETECT_PRESETS.length >= 8);
	const expectedIds = [
		"pixel-9-pro",
		"galaxy-s24-ultra",
		"oneplus-12",
		"xiaomi-14",
		"pixel-8a",
		"galaxy-a55",
		"redmi-note-13-pro",
		"oppo-find-x7",
	];
	const requiredKeys = [
		"id", "label", "brand", "manufacturer", "model", "device", "product", "board", "hardware",
		"buildFingerprint", "buildId", "buildDisplay", "securityPatch", "glVendor", "glRenderer",
		"locale", "carrier", "mccMnc", "countryIso", "tac",
	];
	for (const id of expectedIds) {
		const p = getPreset(id);
		assert.ok(p, `missing preset ${id}`);
		for (const k of requiredKeys) {
			assert.equal(typeof p[k], "string", `${id}.${k} must be string`);
			assert.ok(p[k].length > 0, `${id}.${k} must be non-empty`);
		}
		assert.match(p.tac, /^\d{8}$/, `${id}.tac must be 8 digits`);
	}

	const picked = ["phone1", "phone2", "phone-03", "phone-04"].map((id) => presetForDevice(id).id);
	assert.equal(new Set(picked).size, 4, `expected 4 distinct presets, got ${JSON.stringify(picked)}`);
});

test("Luhn IMEI/ICCID validation, deterministic generation per seed, and uniqueness across seeds/devices", () => {
	assert.equal(isValidLuhn("79927398713"), true);
	assert.equal(isValidLuhn("79927398714"), false);
	assert.equal(luhnCheckDigit("7992739871"), "3");

	const a1 = generateAntidetect({ deviceId: "phone1", preset: "pixel-9-pro", seed: "0123456789abcdef" });
	const a2 = generateAntidetect({ deviceId: "phone1", preset: "pixel-9-pro", seed: "0123456789abcdef" });
	assert.deepEqual(a1, a2);

	// Field formats & ranges
	assert.equal(a1.enabled, true);
	assert.equal(a1.hideRootEmu, true);
	assert.equal(a1.preset, "pixel-9-pro");
	assert.equal(a1.fingerprintSeed, "0123456789abcdef");
	assert.match(a1.androidId, /^[0-9a-f]{16}$/);
	assert.ok(a1.serialno.length >= 8);
	assert.match(a1.imei, /^\d{15}$/);
	assert.ok(a1.imei.startsWith(getPreset("pixel-9-pro").tac));
	assert.equal(isValidLuhn(a1.imei), true);
	assert.match(a1.imsi, /^\d{15}$/);
	assert.ok(a1.imsi.startsWith(a1.mccMnc));
	assert.match(a1.iccid, /^\d{19,20}$/);
	assert.equal(isValidLuhn(a1.iccid), true);
	assert.match(a1.btMac, /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/);
	assert.equal(parseInt(a1.btMac.slice(0, 2), 16) & 1, 0);
	assert.ok(a1.wifiSsid.length > 0);
	assert.match(a1.gaid, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
	assert.ok(Number.isInteger(a1.batteryLevel) && a1.batteryLevel >= 38 && a1.batteryLevel <= 94);
	assert.ok(Number.isInteger(a1.batteryTemp) && a1.batteryTemp >= 275 && a1.batteryTemp <= 345);
	assert.ok(a1.hostname.startsWith("pixel-9-pro-"));

	// Different seed -> different unique IDs
	const b = generateAntidetect({ deviceId: "phone1", preset: "pixel-9-pro", seed: "fedcba9876543210" });
	assert.notEqual(a1.androidId, b.androidId);
	assert.notEqual(a1.serialno, b.serialno);
	assert.notEqual(a1.imei, b.imei);
	assert.notEqual(a1.imsi, b.imsi);
	assert.notEqual(a1.iccid, b.iccid);
	assert.notEqual(a1.btMac, b.btMac);
	assert.notEqual(a1.gaid, b.gaid);
	assert.notEqual(a1.hostname, b.hostname);

	// Different devices without explicit seed -> distinct IDs
	const d1 = generateAntidetect({ deviceId: "phone1" });
	const d2 = generateAntidetect({ deviceId: "phone2" });
	assert.notEqual(d1.preset, d2.preset);
	assert.notEqual(d1.fingerprintSeed, d2.fingerprintSeed);
	assert.notEqual(d1.androidId, d2.androidId);
	assert.notEqual(d1.imei, d2.imei);
});

test("devices.mjs populates antidetect on legacy devices.json and handles partial updates & overrides", () => {
	const legacy = [
		{
			id: "phone1",
			name: "Phone 1",
			res: "1080",
			memoryMiB: 2048,
			cpus: 4,
			proxy: "",
			strictProxy: false,
			timezone: "",
			snapshots: true,
			anim: false,
			mac: "02:0b:2d:ed:d1:01",
			createdAt: "2026-12-12T04:21:02.923Z",
		},
		{
			id: "phone-03",
			name: "Pixel",
			res: "1080",
			memoryMiB: 2048,
			cpus: 4,
			proxy: "",
			strictProxy: false,
			timezone: "America/Chicago",
			snapshots: true,
			anim: false,
			mac: "02:76:4c:c1:c0:41",
			createdAt: "2026-12-12T05:18:40.259Z",
		},
	];
	writeFileSync(legacyFile, JSON.stringify(legacy, null, "\t") + "\n", "utf8");

	const loaded1 = loadDevices(legacyFile);
	const loaded2 = loadDevices(legacyFile);
	assert.equal(loaded1.length, 2);
	assert.deepEqual(loaded1, loaded2);
	assert.equal(loaded1[0].mac, "02:0b:2d:ed:d1:01");
	assert.notEqual(loaded1[0].antidetect.preset, loaded1[1].antidetect.preset);
	assert.equal(isValidLuhn(loaded1[0].antidetect.imei), true);
	assert.equal(isValidLuhn(loaded1[1].antidetect.iccid), true);

	// Upsert with explicit overrides preserves them
	const created = upsertDevice({
		id: "custom-1",
		antidetect: {
			enabled: false,
			hideRootEmu: false,
			preset: "xiaomi-14",
			locale: "vi-VN",
		},
	}, devicesFile);
	assert.equal(created.antidetect.enabled, false);
	assert.equal(created.antidetect.hideRootEmu, false);
	assert.equal(created.antidetect.preset, "xiaomi-14");
	assert.equal(created.antidetect.model, "23127PN0CG");
	assert.equal(created.antidetect.locale, "vi-VN");

	// Reload verifies persistence
	assert.deepEqual(getDevice("custom-1", devicesFile), created);

	// Partial preset change regenerates hardware & TAC-matched IMEI while preserving explicit flags
	const swapped = upsertDevice({
		id: "custom-1",
		antidetect: { preset: "galaxy-s24-ultra" },
	}, devicesFile);
	assert.equal(swapped.antidetect.preset, "galaxy-s24-ultra");
	assert.equal(swapped.antidetect.model, "SM-S928U");
	assert.equal(swapped.antidetect.brand, "samsung");
	assert.ok(swapped.antidetect.imei.startsWith(getPreset("galaxy-s24-ultra").tac));
	assert.equal(isValidLuhn(swapped.antidetect.imei), true);
	assert.equal(swapped.antidetect.enabled, false);
	assert.equal(swapped.antidetect.hideRootEmu, false);

	// Changing fingerprintSeed regenerates unique IDs deterministically
	const reseeded = upsertDevice({
		id: "custom-1",
		antidetect: { fingerprintSeed: "abcdef0123456789" },
	}, devicesFile);
	assert.equal(reseeded.antidetect.fingerprintSeed, "abcdef0123456789");
	assert.notEqual(reseeded.antidetect.androidId, swapped.antidetect.androidId);
	assert.notEqual(reseeded.antidetect.imei, swapped.antidetect.imei);
	assert.notEqual(reseeded.antidetect.gaid, swapped.antidetect.gaid);

	// Invalid inputs rejected cleanly
	assert.throws(() => upsertDevice({ id: "custom-1", antidetect: { preset: "nonexistent" } }, devicesFile), /Unknown antidetect preset/);
	assert.throws(() => upsertDevice({ id: "custom-1", antidetect: { imei: "123456789012340" } }, devicesFile), /Invalid Luhn IMEI/);
	assert.throws(() => upsertDevice({ id: "custom-1", antidetect: { btMac: "01:23:45:67:89:ab" } }, devicesFile), /Invalid unicast btMac/);

	// randomizeDeviceFingerprint rotates seed, MAC, and IDs
	const randomized = randomizeDeviceFingerprint("custom-1", { timezone: "Asia/Ho_Chi_Minh", enabled: true }, devicesFile);
	assert.notEqual(randomized.antidetect.fingerprintSeed, reseeded.antidetect.fingerprintSeed);
	assert.notEqual(randomized.mac, reseeded.mac);
	assert.notEqual(randomized.antidetect.androidId, reseeded.antidetect.androidId);
	assert.notEqual(randomized.antidetect.imei, reseeded.antidetect.imei);
	assert.equal(randomized.timezone, "Asia/Ho_Chi_Minh");
	assert.equal(randomized.antidetect.enabled, true);
});

test("serve-local.mjs exposes /api/antidetect/presets, /api/devices/:id/antidetect, and /api/devices/:id/randomize-fingerprint with CORP/CORS", async () => {
	// 1. Presets endpoint + CORP header + host guard
	const presetsRes = await fetch(`${ORIGIN}/api/antidetect/presets`);
	assert.equal(presetsRes.status, 200);
	assert.equal(presetsRes.headers.get("cross-origin-resource-policy"), "cross-origin");
	const presetsJson = await presetsRes.json();
	assert.equal(presetsJson.ok, true);
	assert.ok(Array.isArray(presetsJson.presets) && presetsJson.presets.length >= 8);

	const evilPresets = await rawHttpRequest(PORT, "GET", "/api/antidetect/presets", { Host: `evil.test:${PORT}` });
	assert.equal(evilPresets.status, 403);

	// 2. Create device via POST /api/devices
	const createRes = await fetch(`${ORIGIN}/api/devices`, {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({
			id: "stealth-01",
			name: "Stealth Phone",
			timezone: "America/New_York",
			antidetect: { preset: "oneplus-12", locale: "en-US" },
		}),
	});
	assert.equal(createRes.status, 200);
	const created = (await createRes.json()).device;
	assert.equal(created.antidetect.preset, "oneplus-12");
	assert.equal(created.antidetect.model, "CPH2583");

	// 3. GET /api/devices/:id/antidetect (including <id>.localhost:<port> cross-origin/subdomain access)
	const preflightRes = await rawHttpRequest(PORT, "OPTIONS", "/api/devices/stealth-01/antidetect", {
		Host: `127.0.0.1:${PORT}`,
		Origin: `http://stealth-01.localhost:${PORT}`,
	});
	assert.equal(preflightRes.status, 204);
	assert.equal(preflightRes.headers["access-control-allow-origin"], `http://stealth-01.localhost:${PORT}`);
	assert.equal(preflightRes.headers["cross-origin-resource-policy"], "cross-origin");

	const adRes = await rawHttpRequest(PORT, "GET", "/api/devices/stealth-01/antidetect", {
		Host: `stealth-01.localhost:${PORT}`,
		Origin: `http://stealth-01.localhost:${PORT}`,
	});
	assert.equal(adRes.status, 200);
	assert.equal(adRes.headers["cross-origin-resource-policy"], "cross-origin");
	assert.equal(adRes.headers["access-control-allow-origin"], `http://stealth-01.localhost:${PORT}`);
	const adJson = JSON.parse(adRes.body);
	assert.equal(adJson.ok, true);
	assert.equal(adJson.id, "stealth-01");
	assert.equal(adJson.timezone, "America/New_York");
	assert.equal(adJson.mac, created.mac);
	assert.deepEqual(adJson.antidetect, created.antidetect);

	// 4. Evil origin on /api/devices/:id/antidetect is refused 403
	const evilAd = await rawHttpRequest(PORT, "GET", "/api/devices/stealth-01/antidetect", {
		Host: `127.0.0.1:${PORT}`,
		Origin: `http://evil.example:${PORT}`,
	});
	assert.equal(evilAd.status, 403);

	// 5. Missing device returns 404
	const missingRes = await fetch(`${ORIGIN}/api/devices/does-not-exist/antidetect`);
	assert.equal(missingRes.status, 404);

	// 6. POST /api/devices/:id/randomize-fingerprint
	const randRes = await fetch(`${ORIGIN}/api/devices/stealth-01/randomize-fingerprint`, {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ preset: "oppo-find-x7", locale: "ja-JP", timezone: "Asia/Tokyo", hideRootEmu: true }),
	});
	assert.equal(randRes.status, 200);
	assert.equal(randRes.headers.get("cross-origin-resource-policy"), "cross-origin");
	const randJson = await randRes.json();
	assert.equal(randJson.ok, true);
	const updated = randJson.device;
	assert.equal(updated.timezone, "Asia/Tokyo");
	assert.equal(updated.antidetect.preset, "oppo-find-x7");
	assert.equal(updated.antidetect.locale, "ja-JP");
	assert.notEqual(updated.antidetect.fingerprintSeed, created.antidetect.fingerprintSeed);
	assert.notEqual(updated.mac, created.mac);
	assert.notEqual(updated.antidetect.imei, created.antidetect.imei);
	assert.notEqual(updated.antidetect.androidId, created.antidetect.androidId);
	assert.equal(isValidLuhn(updated.antidetect.imei), true);
	assert.equal(isValidLuhn(updated.antidetect.iccid), true);

	// Verify persisted via GET /api/devices/stealth-01/antidetect
	const afterRes = await fetch(`${ORIGIN}/api/devices/stealth-01/antidetect`);
	assert.equal(afterRes.status, 200);
	const afterJson = await afterRes.json();
	assert.equal(afterJson.timezone, "Asia/Tokyo");
	assert.equal(afterJson.mac, updated.mac);
	assert.deepEqual(afterJson.antidetect, updated.antidetect);

	// Randomize missing device returns 404
	const randMissing = await fetch(`${ORIGIN}/api/devices/nope/randomize-fingerprint`, { method: "POST" });
	assert.equal(randMissing.status, 404);
});
