// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Aditya Salunkhe
// Single-source-of-truth 8-check Deep Audit scorer for guest antidetect verification.

const EMULATOR_LEAK_RE = /virtio|lineage|generic|goldfish|ranchu|sdk_gphone/i;

function str(value) {
	if (typeof value === "string") return value.trim();
	if (value === undefined || value === null) return "";
	return String(value).trim();
}

function makeCheck(id, label, weight, status, detail) {
	return { id, label, weight, status, detail };
}

/**
 * Evaluates a structured guest antidetect audit against `device` (and optional `liveGeo`).
 * Returns `{ score, maxScore: 100, verdict, checks }`.
 */
export function evaluateDeepAudit(device, audit, liveGeo = null) {
	const a = audit && typeof audit === "object" ? audit : {};
	const ad = device?.antidetect && typeof device.antidetect === "object" ? device.antidetect : null;
	const checks = [];

	// 1. resetprop_binary (20)
	const resetprop = str(a.resetprop);
	const hasResetprop = Boolean(resetprop) && resetprop !== "MISSING";
	checks.push(makeCheck(
		"resetprop_binary",
		"resetprop binary",
		20,
		hasResetprop ? "pass" : "fail",
		hasResetprop ? resetprop : "resetprop missing",
	));

	// 2. device_identity (20)
	const model = str(a.model);
	const brand = str(a.brand);
	const hardware = str(a.hardware);
	const fingerprint = str(a.fingerprint);
	const buildDisplay = str(a.build_display);
	const leakMatch = [model, brand, hardware, fingerprint, buildDisplay]
		.map((v) => v.match(EMULATOR_LEAK_RE)?.[0] ?? "")
		.find(Boolean);
	const expModel = str(ad?.model);
	const expHardware = str(ad?.hardware);
	const expFingerprint = str(ad?.buildFingerprint);
	const mismatches = [];
	if (expModel && model !== expModel) mismatches.push(`model=${model || "-"}!=expected(${expModel})`);
	if (expHardware && hardware !== expHardware) mismatches.push(`hardware=${hardware || "-"}!=expected(${expHardware})`);
	if (expFingerprint && fingerprint !== expFingerprint) mismatches.push("fingerprint mismatch");

	let idStatus;
	let idDetail;
	if (leakMatch || mismatches.length > 0) {
		idStatus = "fail";
		const parts = [];
		if (leakMatch) parts.push(`emulator leak token: ${leakMatch}`);
		if (mismatches.length > 0) parts.push(mismatches.join(", "));
		idDetail = parts.join("; ");
	} else if (!expModel && !expHardware && !expFingerprint && (!model || !hardware || !fingerprint)) {
		idStatus = "warn";
		idDetail = "missing guest identity properties";
	} else {
		idStatus = "pass";
		idDetail = `${brand || "-"} ${model || "-"} (${hardware || "-"})`.trim();
	}
	checks.push(makeCheck("device_identity", "Device identity", 20, idStatus, idDetail));

	// 3. build_security (15)
	const hideRootEmu = ad?.hideRootEmu !== false;
	const tags = str(a.tags);
	const debuggable = str(a.debuggable);
	const qemu = str(a.qemu);
	if (!hideRootEmu) {
		checks.push(makeCheck(
			"build_security",
			"Build & root/emu hiding",
			15,
			"pass",
			"hideRootEmu disabled in profile",
		));
	} else {
		const buildOk = tags === "release-keys" && debuggable !== "1" && qemu !== "1";
		const bad = [];
		if (tags !== "release-keys") bad.push(`tags=${tags || "-"}`);
		if (debuggable === "1") bad.push("ro.debuggable=1");
		if (qemu === "1") bad.push("ro.kernel.qemu=1");
		checks.push(makeCheck(
			"build_security",
			"Build & root/emu hiding",
			15,
			buildOk ? "pass" : "fail",
			buildOk ? "release-keys, debuggable!=1, qemu!=1" : bad.join(", "),
		));
	}

	// 4. android_id (10)
	const aidRaw = str(a.android_id).toLowerCase();
	const aid = aidRaw === "null" ? "" : aidRaw;
	const expAid = str(ad?.androidId).toLowerCase();
	const aidOk = Boolean(aid) && (!expAid || aid === expAid);
	checks.push(makeCheck(
		"android_id",
		"Android ID",
		10,
		aidOk ? "pass" : "fail",
		!aid ? "android_id missing/null" : (expAid && aid !== expAid ? `android_id=${aid}!=expected(${expAid})` : aid),
	));

	// 5. adb_hidden (10)
	const adbEnabled = str(a.adb_enabled);
	let adbStatus;
	let adbDetail;
	if (!hideRootEmu) {
		adbStatus = "pass";
		adbDetail = "hideRootEmu disabled in profile";
	} else if (adbEnabled === "0") {
		adbStatus = "pass";
		adbDetail = "adb_enabled=0";
	} else if (!adbEnabled) {
		adbStatus = "warn";
		adbDetail = "adb_enabled missing";
	} else {
		adbStatus = "fail";
		adbDetail = `adb_enabled=${adbEnabled}`;
	}
	checks.push(makeCheck("adb_hidden", "ADB hidden", 10, adbStatus, adbDetail));

	// 6. carrier_locale (10)
	const carrier = str(a.carrier);
	const locale = str(a.locale);
	const mccMnc = str(a.mcc_mnc);
	const expCarrier = str(ad?.carrier);
	const expLocale = str(ad?.locale);
	const expMcc = str(ad?.mccMnc);
	const carrierWarns = [];
	if (!carrier || carrier === "-") carrierWarns.push(`carrier=${carrier || "-"}`);
	else if (expCarrier && carrier !== expCarrier) carrierWarns.push(`carrier=${carrier}!=expected(${expCarrier})`);
	if (expLocale && locale !== expLocale) carrierWarns.push(`locale=${locale || "-"}!=expected(${expLocale})`);
	if (expMcc && mccMnc !== expMcc) carrierWarns.push(`mcc_mnc=${mccMnc || "-"}!=expected(${expMcc})`);
	checks.push(makeCheck(
		"carrier_locale",
		"Carrier & locale",
		10,
		carrierWarns.length > 0 ? "warn" : "pass",
		carrierWarns.length > 0 ? carrierWarns.join(", ") : `${carrier} / ${locale || "-"} (${mccMnc || "-"})`,
	));

	// 7. battery_spoof (5)
	const ac = str(a.battery_ac).toLowerCase();
	const usb = str(a.battery_usb).toLowerCase();
	const acOff = ac === "0" || ac === "false";
	const usbOff = usb === "0" || usb === "false";
	const acOn = ac === "1" || ac === "true";
	const usbOn = usb === "1" || usb === "true";
	let batStatus;
	let batDetail;
	if (acOff && usbOff) {
		batStatus = "pass";
		batDetail = "AC=false, USB=false";
	} else if (acOn || usbOn) {
		batStatus = "fail";
		batDetail = `AC=${ac || "-"}, USB=${usb || "-"}`;
	} else {
		batStatus = "warn";
		batDetail = "battery flags missing";
	}
	checks.push(makeCheck("battery_spoof", "Battery spoof", 5, batStatus, batDetail));

	// 8. timezone_geo (10)
	const tz = str(a.timezone);
	const devTz = str(device?.timezone);
	const geoTz = str(liveGeo?.timezone);
	let tzStatus;
	let tzDetail;
	if (geoTz && (!tz || tz !== geoTz)) {
		tzStatus = "fail";
		tzDetail = `guest tz=${tz || "-"} != proxy geo tz=${geoTz}`;
	} else if (!tz) {
		tzStatus = "warn";
		tzDetail = "timezone missing";
	} else if ((tz === "GMT" || tz === "UTC") && devTz && devTz !== "GMT" && devTz !== "UTC") {
		tzStatus = "warn";
		tzDetail = `guest tz=${tz} reverted from ${devTz}`;
	} else if (devTz && tz !== devTz) {
		tzStatus = "warn";
		tzDetail = `guest tz=${tz} != profile tz=${devTz}`;
	} else {
		tzStatus = "pass";
		tzDetail = tz;
	}
	checks.push(makeCheck("timezone_geo", "Timezone & geo", 10, tzStatus, tzDetail));

	let score = 0;
	let hasFail = false;
	let hasWarn = false;
	for (const c of checks) {
		if (c.status === "pass") {
			score += c.weight;
		} else if (c.status === "warn") {
			hasWarn = true;
			score += Math.floor(c.weight / 2);
		} else {
			hasFail = true;
		}
	}

	const verdict = hasFail ? "FAIL" : (hasWarn || score < 100 ? "WARN" : "PASS");
	return { score, maxScore: 100, verdict, checks };
}
