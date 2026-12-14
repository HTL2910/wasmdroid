// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Aditya Salunkhe
// node --test local/audit-score.test.mjs: unit tests for the 8-check Deep Audit scorer.
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateDeepAudit } from "./audit-score.mjs";

function makeDevice(overrides = {}) {
	return {
		id: "phone-01",
		timezone: "America/New_York",
		antidetect: {
			preset: "oneplus-12",
			hideRootEmu: true,
			brand: "OnePlus",
			model: "CPH2583",
			hardware: "qcom",
			buildFingerprint: "OnePlus/CPH2583/OP5929L1:15/AP3A.240617.008/U.R4T3.1a2b3c4:user/release-keys",
			buildDisplay: "CPH2583_15.0.0.406(EX01)",
			androidId: "0123456789abcdef",
			locale: "en-US",
			carrier: "AT&T",
			mccMnc: "310410",
			countryIso: "us",
			...(overrides.antidetect ?? {}),
		},
		...overrides,
		...(overrides.antidetect ? {
			antidetect: {
				preset: "oneplus-12",
				hideRootEmu: true,
				brand: "OnePlus",
				model: "CPH2583",
				hardware: "qcom",
				buildFingerprint: "OnePlus/CPH2583/OP5929L1:15/AP3A.240617.008/U.R4T3.1a2b3c4:user/release-keys",
				buildDisplay: "CPH2583_15.0.0.406(EX01)",
				androidId: "0123456789abcdef",
				locale: "en-US",
				carrier: "AT&T",
				mccMnc: "310410",
				countryIso: "us",
				...overrides.antidetect,
			},
		} : {}),
	};
}

function makeCleanAudit(overrides = {}) {
	return {
		resetprop: "/data/local/tmp/resetprop",
		model: "CPH2583",
		brand: "OnePlus",
		hardware: "qcom",
		fingerprint: "OnePlus/CPH2583/OP5929L1:15/AP3A.240617.008/U.R4T3.1a2b3c4:user/release-keys",
		build_display: "CPH2583_15.0.0.406(EX01)",
		tags: "release-keys",
		debuggable: "0",
		qemu: "0",
		android_id: "0123456789abcdef",
		adb_enabled: "0",
		carrier: "AT&T",
		locale: "en-US",
		mcc_mnc: "310410",
		battery_ac: "false",
		battery_usb: "false",
		battery_level: "82",
		timezone: "America/New_York",
		...overrides,
	};
}

test("evaluateDeepAudit defines exactly 8 checks whose weights sum to 100 and returns 100/100 PASS for a clean guest", () => {
	const dev = makeDevice();
	const audit = makeCleanAudit();
	const res = evaluateDeepAudit(dev, audit, { timezone: "America/New_York" });

	assert.equal(res.score, 100);
	assert.equal(res.maxScore, 100);
	assert.equal(res.verdict, "PASS");
	assert.equal(res.checks.length, 8);

	const expectedIds = [
		"resetprop_binary",
		"device_identity",
		"build_security",
		"android_id",
		"adb_hidden",
		"carrier_locale",
		"battery_spoof",
		"timezone_geo",
	];
	assert.deepEqual(res.checks.map((c) => c.id), expectedIds);
	const weightSum = res.checks.reduce((acc, c) => acc + c.weight, 0);
	assert.equal(weightSum, 100);
	for (const c of res.checks) {
		assert.equal(c.status, "pass");
		assert.equal(typeof c.label, "string");
		assert.ok(c.label.length > 0);
		assert.equal(typeof c.detail, "string");
	}
});

test("evaluateDeepAudit returns FAIL on VirtIO / emulator leak tokens, missing resetprop, and test-keys", () => {
	const dev = makeDevice();
	const audit = makeCleanAudit({
		resetprop: "MISSING",
		model: "VirtIO Android",
		hardware: "ranchu",
		tags: "test-keys",
		debuggable: "1",
		qemu: "1",
	});
	const res = evaluateDeepAudit(dev, audit);

	assert.equal(res.verdict, "FAIL");
	assert.ok(res.score < 100);
	const byId = Object.fromEntries(res.checks.map((c) => [c.id, c]));
	assert.equal(byId.resetprop_binary.status, "fail");
	assert.equal(byId.device_identity.status, "fail");
	assert.equal(byId.build_security.status, "fail");
});

test("evaluateDeepAudit returns WARN for carrier='-' and tz='GMT' when device timezone is America/New_York", () => {
	const dev = makeDevice();
	const audit = makeCleanAudit({
		carrier: "-",
		timezone: "GMT",
	});
	const res = evaluateDeepAudit(dev, audit);

	assert.equal(res.verdict, "WARN");
	const byId = Object.fromEntries(res.checks.map((c) => [c.id, c]));
	assert.equal(byId.carrier_locale.status, "warn");
	assert.equal(byId.timezone_geo.status, "warn");
	// carrier_locale (10 -> 5) + timezone_geo (10 -> 5) => 90/100
	assert.equal(res.score, 90);
});

test("evaluateDeepAudit treats android_id='null' sentinel as empty FAIL", () => {
	const dev = makeDevice();
	const res = evaluateDeepAudit(dev, makeCleanAudit({ android_id: "null" }));

	assert.equal(res.verdict, "FAIL");
	const aidCheck = res.checks.find((c) => c.id === "android_id");
	assert.equal(aidCheck.status, "fail");
	assert.equal(res.score, 90);
});

test("evaluateDeepAudit passes build_security and adb_hidden when hideRootEmu is false", () => {
	const dev = makeDevice({ antidetect: { hideRootEmu: false } });
	const audit = makeCleanAudit({
		tags: "test-keys",
		debuggable: "1",
		qemu: "1",
		adb_enabled: "1",
	});
	const res = evaluateDeepAudit(dev, audit);

	assert.equal(res.verdict, "PASS");
	assert.equal(res.score, 100);
	const byId = Object.fromEntries(res.checks.map((c) => [c.id, c]));
	assert.equal(byId.build_security.status, "pass");
	assert.equal(byId.adb_hidden.status, "pass");
});

test("evaluateDeepAudit fails timezone_geo on live IP-vs-TZ mismatch", () => {
	const dev = makeDevice({ timezone: "America/New_York" });
	const audit = makeCleanAudit({ timezone: "America/New_York" });
	const res = evaluateDeepAudit(dev, audit, { timezone: "Asia/Tokyo", countryCode: "JP" });

	assert.equal(res.verdict, "FAIL");
	const tzCheck = res.checks.find((c) => c.id === "timezone_geo");
	assert.equal(tzCheck.status, "fail");
	assert.equal(res.score, 90);
});

test("evaluateDeepAudit handles battery_spoof pass/warn/fail and adb_enabled warn/fail", () => {
	const dev = makeDevice();

	const warnRes = evaluateDeepAudit(dev, makeCleanAudit({
		battery_ac: "",
		battery_usb: "",
		adb_enabled: "",
	}));
	assert.equal(warnRes.verdict, "WARN");
	assert.equal(warnRes.checks.find((c) => c.id === "battery_spoof").status, "warn");
	assert.equal(warnRes.checks.find((c) => c.id === "adb_hidden").status, "warn");
	// battery_spoof: Math.floor(5/2) = 2 (lost 3), adb_hidden: 10 -> 5 (lost 5) => 92
	assert.equal(warnRes.score, 92);

	const failRes = evaluateDeepAudit(dev, makeCleanAudit({
		battery_ac: "1",
		battery_usb: "false",
		adb_enabled: "1",
	}));
	assert.equal(failRes.verdict, "FAIL");
	assert.equal(failRes.checks.find((c) => c.id === "battery_spoof").status, "fail");
	assert.equal(failRes.checks.find((c) => c.id === "adb_hidden").status, "fail");
	assert.equal(failRes.score, 85);
});
