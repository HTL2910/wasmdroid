// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Aditya Salunkhe
// Realistic OEM Android device presets and deterministic antidetect fingerprint generation.
import { createHash, randomBytes } from "node:crypto";

const SEED_RE = /^[0-9a-f]{8,64}$/i;
const ANDROID_ID_RE = /^[0-9a-f]{16}$/i;
const IMEI_RE = /^\d{15}$/;
const IMSI_RE = /^\d{15}$/;
const ICCID_RE = /^\d{19,20}$/;
const MAC_RE = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i;
const GAID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function badInput(message) {
	const err = new Error(message);
	err.code = "EINVAL";
	err.status = 400;
	return err;
}

function parseBool(value, fallback) {
	if (value === undefined || value === null) return fallback;
	if (typeof value === "boolean") return value;
	if (value === 0 || value === "0" || value === "false") return false;
	if (value === 1 || value === "1" || value === "true") return true;
	return Boolean(value);
}

/** Realistic OEM Android device presets (>= 8). */
export const ANTIDETECT_PRESETS = Object.freeze([
	Object.freeze({
		id: "pixel-9-pro",
		label: "Google Pixel 9 Pro (AP4A)",
		brand: "google",
		manufacturer: "Google",
		model: "Pixel 9 Pro",
		device: "caiman",
		product: "caiman",
		board: "caiman",
		hardware: "caiman",
		buildFingerprint: "google/caiman/caiman:15/AP4A.250205.002/12874952:user/release-keys",
		buildId: "AP4A.250205.002",
		buildDisplay: "AP4A.250205.002",
		securityPatch: "2025-02-05",
		glVendor: "ARM",
		glRenderer: "Mali-G715",
		locale: "en-US",
		carrier: "T-Mobile",
		mccMnc: "310260",
		countryIso: "us",
		tac: "35574811",
	}),
	Object.freeze({
		id: "galaxy-s24-ultra",
		label: "Samsung Galaxy S24 Ultra (UP1A)",
		brand: "samsung",
		manufacturer: "samsung",
		model: "SM-S928U",
		device: "e3q",
		product: "e3qsqw",
		board: "pineapple",
		hardware: "qcom",
		buildFingerprint: "samsung/e3qsqw/e3q:14/UP1A.231005.007/S928USQS4AYA1:user/release-keys",
		buildId: "UP1A.231005.007",
		buildDisplay: "UP1A.231005.007.S928USQS4AYA1",
		securityPatch: "2025-01-01",
		glVendor: "Qualcomm",
		glRenderer: "Adreno (TM) 750",
		locale: "en-US",
		carrier: "Verizon",
		mccMnc: "311480",
		countryIso: "us",
		tac: "35015726",
	}),
	Object.freeze({
		id: "oneplus-12",
		label: "OnePlus 12 (CPH2583)",
		brand: "OnePlus",
		manufacturer: "OnePlus",
		model: "CPH2583",
		device: "OP5929L1",
		product: "CPH2583",
		board: "pineapple",
		hardware: "qcom",
		buildFingerprint: "OnePlus/CPH2583/OP5929L1:15/AP3A.240617.008/U.R4T3.1a2b3c4:user/release-keys",
		buildId: "AP3A.240617.008",
		buildDisplay: "CPH2583_15.0.0.406(EX01)",
		securityPatch: "2025-01-05",
		glVendor: "Qualcomm",
		glRenderer: "Adreno (TM) 750",
		locale: "en-US",
		carrier: "AT&T",
		mccMnc: "310410",
		countryIso: "us",
		tac: "86452107",
	}),
	Object.freeze({
		id: "xiaomi-14",
		label: "Xiaomi 14 (23127PN0CG)",
		brand: "Xiaomi",
		manufacturer: "Xiaomi",
		model: "23127PN0CG",
		device: "houji",
		product: "houji_global",
		board: "pineapple",
		hardware: "qcom",
		buildFingerprint: "Xiaomi/houji_global/houji:14/UKQ1.231003.002/V816.0.14.0.UNCMIXM:user/release-keys",
		buildId: "UKQ1.231003.002",
		buildDisplay: "UKQ1.231003.002",
		securityPatch: "2025-01-01",
		glVendor: "Qualcomm",
		glRenderer: "Adreno (TM) 750",
		locale: "en-GB",
		carrier: "Vodafone UK",
		mccMnc: "23415",
		countryIso: "gb",
		tac: "86914306",
	}),
	Object.freeze({
		id: "pixel-8a",
		label: "Google Pixel 8a (AP4A)",
		brand: "google",
		manufacturer: "Google",
		model: "Pixel 8a",
		device: "akita",
		product: "akita",
		board: "akita",
		hardware: "akita",
		buildFingerprint: "google/akita/akita:15/AP4A.250205.002/12874952:user/release-keys",
		buildId: "AP4A.250205.002",
		buildDisplay: "AP4A.250205.002",
		securityPatch: "2025-02-05",
		glVendor: "ARM",
		glRenderer: "Mali-G715",
		locale: "en-US",
		carrier: "T-Mobile",
		mccMnc: "310260",
		countryIso: "us",
		tac: "35473188",
	}),
	Object.freeze({
		id: "galaxy-a55",
		label: "Samsung Galaxy A55 5G (UP1A)",
		brand: "samsung",
		manufacturer: "samsung",
		model: "SM-A556E",
		device: "a55x",
		product: "a55xnsxx",
		board: "s5e8845",
		hardware: "s5e8845",
		buildFingerprint: "samsung/a55xnsxx/a55x:14/UP1A.231005.007/A556EXXS6AYA1:user/release-keys",
		buildId: "UP1A.231005.007",
		buildDisplay: "UP1A.231005.007.A556EXXS6AYA1",
		securityPatch: "2025-01-01",
		glVendor: "Samsung",
		glRenderer: "Samsung Xclipse 530",
		locale: "vi-VN",
		carrier: "Viettel",
		mccMnc: "45204",
		countryIso: "vn",
		tac: "35892411",
	}),
	Object.freeze({
		id: "redmi-note-13-pro",
		label: "Redmi Note 13 Pro 5G (2312DRA50G)",
		brand: "Redmi",
		manufacturer: "Xiaomi",
		model: "2312DRA50G",
		device: "garnet",
		product: "garnet_global",
		board: "parrot",
		hardware: "qcom",
		buildFingerprint: "Redmi/garnet_global/garnet:14/UKQ1.231003.002/V816.0.12.0.UNRMIXM:user/release-keys",
		buildId: "UKQ1.231003.002",
		buildDisplay: "UKQ1.231003.002",
		securityPatch: "2024-12-01",
		glVendor: "Qualcomm",
		glRenderer: "Adreno (TM) 710",
		locale: "en-SG",
		carrier: "Singtel",
		mccMnc: "52501",
		countryIso: "sg",
		tac: "86371906",
	}),
	Object.freeze({
		id: "oppo-find-x7",
		label: "OPPO Find X7 (PHZ110)",
		brand: "OPPO",
		manufacturer: "OPPO",
		model: "PHZ110",
		device: "OP5B3BL1",
		product: "PHZ110",
		board: "mt6989",
		hardware: "mt6989",
		buildFingerprint: "OPPO/PHZ110/OP5B3BL1:14/UP1A.231005.007/T.1a8c2e4-1:user/release-keys",
		buildId: "UP1A.231005.007",
		buildDisplay: "PHZ110_14.0.1.710(CN01)",
		securityPatch: "2024-12-05",
		glVendor: "ARM",
		glRenderer: "Mali-G720 Immortalis MP12",
		locale: "ja-JP",
		carrier: "NTT DOCOMO",
		mccMnc: "44010",
		countryIso: "jp",
		tac: "86192007",
	}),
]);

const PRESET_MAP = new Map(ANTIDETECT_PRESETS.map((p) => [p.id, p]));

const WIFI_PREFIXES = ["HomeWiFi", "TP-Link", "NETGEAR", "ASUS", "GoogleFiber", "Fios-5G", "ATT-WiFi", "Xfinity"];
const ICCID_COUNTRY_PREFIX = {
	us: "8901410",
	gb: "8944150",
	vn: "8984040",
	sg: "8965010",
	jp: "8981100",
	de: "8949260",
};

/** Returns a preset by id, or null if not found. */
export function getPreset(presetId) {
	return typeof presetId === "string" ? (PRESET_MAP.get(presetId) ?? null) : null;
}

/** Deterministically selects an OEM preset for `deviceId` (distinct across phone1/phone2/phone-03/phone-04). */
export function presetForDevice(deviceId) {
	const digest = createHash("sha256").update(`preset:${deviceId}`).digest();
	return ANTIDETECT_PRESETS[digest.readUInt32BE(0) % ANTIDETECT_PRESETS.length];
}

/** Deterministically derives an initial 16-hex fingerprintSeed from `deviceId`. */
export function seedForDevice(deviceId) {
	return createHash("sha256").update(`wasmdroid-fp-seed:${deviceId}`).digest("hex").slice(0, 16);
}

/** Generates a fresh random 16-hex fingerprintSeed. */
export function randomSeed() {
	return randomBytes(8).toString("hex");
}

/** Derives a deterministic locally-administered unicast MAC (`02:...`) from `deviceId` and `seed`. */
export function macForSeed(deviceId, seed) {
	const digest = createHash("sha256").update(`wasmdroid-mac:${deviceId}:${seed}`).digest();
	const octets = ["02"];
	for (let i = 0; i < 5; i++) octets.push(digest[i].toString(16).padStart(2, "0"));
	return octets.join(":");
}

/** Validates a numeric string against the Luhn mod-10 checksum. */
export function isValidLuhn(digits) {
	if (typeof digits !== "string" || !/^\d{2,}$/.test(digits)) return false;
	let sum = 0;
	for (let i = digits.length - 1, alt = false; i >= 0; i--, alt = !alt) {
		let d = digits.charCodeAt(i) - 48;
		if (alt) {
			d *= 2;
			if (d > 9) d -= 9;
		}
		sum += d;
	}
	return sum % 10 === 0;
}

/** Computes the Luhn check digit for a numeric payload string. */
export function luhnCheckDigit(payload) {
	if (typeof payload !== "string" || !/^\d+$/.test(payload)) {
		throw badInput(`Invalid Luhn payload: ${JSON.stringify(payload)}`);
	}
	let sum = 0;
	for (let i = payload.length - 1, alt = true; i >= 0; i--, alt = !alt) {
		let d = payload.charCodeAt(i) - 48;
		if (alt) {
			d *= 2;
			if (d > 9) d -= 9;
		}
		sum += d;
	}
	return String((10 - (sum % 10)) % 10);
}

function fieldDigest(seed, presetId, field) {
	return createHash("sha256").update(`antidetect:${seed}:${presetId}:${field}`).digest();
}

function digitsFromDigest(buf, count) {
	let out = "";
	for (let i = 0; i < count; i++) {
		out += String(buf[i % buf.length] % 10);
	}
	return out;
}

function generateSerial(seed, preset) {
	const d = fieldDigest(seed, preset.id, "serialno");
	const alphabet = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
	const tail = (len) => {
		let s = "";
		for (let i = 0; i < len; i++) s += alphabet[d[i % d.length] % alphabet.length];
		return s;
	};
	if (preset.manufacturer === "Google") return `3A${tail(10)}`;
	if (preset.manufacturer === "samsung") return `R5CW${tail(7)}`;
	if (preset.manufacturer === "OPPO" || preset.manufacturer === "OnePlus") return `OP${tail(10)}`;
	return tail(12);
}

function generateGaid(seed, presetId) {
	const b = Buffer.from(fieldDigest(seed, presetId, "gaid").subarray(0, 16));
	b[6] = (b[6] & 0x0f) | 0x40;
	b[8] = (b[8] & 0x3f) | 0x80;
	const h = b.toString("hex");
	return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

function generateBtMac(seed, presetId) {
	const d = fieldDigest(seed, presetId, "btMac");
	const octets = ["02"];
	for (let i = 0; i < 5; i++) octets.push(d[i].toString(16).padStart(2, "0"));
	return octets.join(":");
}

function generateImei(seed, preset) {
	const snr = digitsFromDigest(fieldDigest(seed, preset.id, "imei"), 6);
	const body = `${preset.tac}${snr}`;
	return body + luhnCheckDigit(body);
}

function generateImsi(seed, presetId, mccMnc) {
	const restLen = 15 - mccMnc.length;
	return `${mccMnc}${digitsFromDigest(fieldDigest(seed, presetId, "imsi"), restLen)}`;
}

function generateIccid(seed, presetId, countryIso) {
	const prefix = ICCID_COUNTRY_PREFIX[countryIso] ?? "8901000";
	const restLen = 18 - prefix.length;
	const body = `${prefix}${digitsFromDigest(fieldDigest(seed, presetId, "iccid"), restLen)}`;
	return body + luhnCheckDigit(body);
}

function generateWifiSsid(seed, presetId) {
	const d = fieldDigest(seed, presetId, "wifiSsid");
	const prefix = WIFI_PREFIXES[d[0] % WIFI_PREFIXES.length];
	const suffix = d.subarray(1, 3).toString("hex").toUpperCase();
	return `${prefix}_${suffix}`;
}

/** Generates a complete, deterministic antidetect profile for a device/preset/seed. */
export function generateAntidetect({
	deviceId,
	preset,
	seed,
	enabled = true,
	hideRootEmu = true,
	locale,
	carrier,
	mccMnc,
	countryIso,
} = {}) {
	const presetObj = typeof preset === "string" && preset
		? getPreset(preset)
		: (deviceId ? presetForDevice(deviceId) : ANTIDETECT_PRESETS[0]);
	if (!presetObj) {
		throw badInput(`Unknown antidetect preset: ${JSON.stringify(preset)}`);
	}
	const resolvedSeed = typeof seed === "string" && seed.trim()
		? seed.trim().toLowerCase()
		: (deviceId ? seedForDevice(deviceId) : randomSeed());
	if (!SEED_RE.test(resolvedSeed)) {
		throw badInput(`Invalid fingerprintSeed: ${JSON.stringify(seed)}`);
	}

	const resolvedCarrier = typeof carrier === "string" && carrier.trim() ? carrier.trim() : presetObj.carrier;
	const resolvedMccMnc = typeof mccMnc === "string" && /^\d{5,6}$/.test(mccMnc.trim()) ? mccMnc.trim() : presetObj.mccMnc;
	const resolvedCountry = typeof countryIso === "string" && /^[a-z]{2}$/i.test(countryIso.trim())
		? countryIso.trim().toLowerCase()
		: presetObj.countryIso;
	const resolvedLocale = typeof locale === "string" && locale.trim() ? locale.trim() : presetObj.locale;
	const batDigest = fieldDigest(resolvedSeed, presetObj.id, "battery");

	return {
		enabled: Boolean(enabled),
		hideRootEmu: Boolean(hideRootEmu),
		preset: presetObj.id,
		fingerprintSeed: resolvedSeed,
		brand: presetObj.brand,
		manufacturer: presetObj.manufacturer,
		model: presetObj.model,
		device: presetObj.device,
		product: presetObj.product,
		board: presetObj.board,
		hardware: presetObj.hardware,
		buildFingerprint: presetObj.buildFingerprint,
		buildId: presetObj.buildId,
		buildDisplay: presetObj.buildDisplay,
		securityPatch: presetObj.securityPatch,
		glVendor: presetObj.glVendor,
		glRenderer: presetObj.glRenderer,
		locale: resolvedLocale,
		carrier: resolvedCarrier,
		mccMnc: resolvedMccMnc,
		countryIso: resolvedCountry,
		androidId: fieldDigest(resolvedSeed, presetObj.id, "androidId").toString("hex").slice(0, 16),
		serialno: generateSerial(resolvedSeed, presetObj),
		imei: generateImei(resolvedSeed, presetObj),
		imsi: generateImsi(resolvedSeed, presetObj.id, resolvedMccMnc),
		iccid: generateIccid(resolvedSeed, presetObj.id, resolvedCountry),
		btMac: generateBtMac(resolvedSeed, presetObj.id),
		wifiSsid: generateWifiSsid(resolvedSeed, presetObj.id),
		gaid: generateGaid(resolvedSeed, presetObj.id),
		batteryLevel: 38 + (batDigest.readUInt16BE(0) % (94 - 38 + 1)),
		batteryTemp: 275 + (batDigest.readUInt16BE(2) % (345 - 275 + 1)),
		hostname: `${presetObj.id}-${resolvedSeed.slice(0, 4)}`,
	};
}

const PRESET_HARDWARE_KEYS = [
	"brand", "manufacturer", "model", "device", "product", "board", "hardware",
	"buildFingerprint", "buildId", "buildDisplay", "securityPatch", "glVendor", "glRenderer",
	"carrier", "mccMnc", "countryIso",
];

const UNIQUE_ID_KEYS = [
	"androidId", "serialno", "imei", "imsi", "iccid", "btMac", "wifiSsid",
	"gaid", "batteryLevel", "batteryTemp", "hostname",
];

function validateStringField(value, name) {
	if (typeof value !== "string" || !value.trim()) {
		throw badInput(`Invalid antidetect.${name}: ${JSON.stringify(value)}`);
	}
	return value.trim();
}

function validateNormalizedFields(ad) {
	if (!ANDROID_ID_RE.test(ad.androidId)) {
		throw badInput(`Invalid antidetect.androidId: ${JSON.stringify(ad.androidId)}`);
	}
	ad.androidId = ad.androidId.toLowerCase();

	if (!IMEI_RE.test(ad.imei) || !isValidLuhn(ad.imei)) {
		throw badInput(`Invalid Luhn IMEI: ${JSON.stringify(ad.imei)}`);
	}
	if (!IMSI_RE.test(ad.imsi)) {
		throw badInput(`Invalid IMSI: ${JSON.stringify(ad.imsi)}`);
	}
	if (!ICCID_RE.test(ad.iccid) || !isValidLuhn(ad.iccid)) {
		throw badInput(`Invalid Luhn ICCID: ${JSON.stringify(ad.iccid)}`);
	}
	if (!MAC_RE.test(ad.btMac) || (parseInt(ad.btMac.slice(0, 2), 16) & 1) !== 0) {
		throw badInput(`Invalid unicast btMac: ${JSON.stringify(ad.btMac)}`);
	}
	ad.btMac = ad.btMac.toLowerCase();

	if (!GAID_RE.test(ad.gaid)) {
		throw badInput(`Invalid GAID UUID v4: ${JSON.stringify(ad.gaid)}`);
	}
	ad.gaid = ad.gaid.toLowerCase();

	const lvl = Number(ad.batteryLevel);
	if (!Number.isInteger(lvl) || lvl < 38 || lvl > 94) {
		throw badInput(`Invalid antidetect.batteryLevel: ${JSON.stringify(ad.batteryLevel)}`);
	}
	ad.batteryLevel = lvl;

	const temp = Number(ad.batteryTemp);
	if (!Number.isInteger(temp) || temp < 275 || temp > 345) {
		throw badInput(`Invalid antidetect.batteryTemp: ${JSON.stringify(ad.batteryTemp)}`);
	}
	ad.batteryTemp = temp;

	ad.locale = validateStringField(ad.locale, "locale");
	ad.carrier = validateStringField(ad.carrier, "carrier");
	ad.mccMnc = validateStringField(ad.mccMnc, "mccMnc");
	ad.countryIso = validateStringField(ad.countryIso, "countryIso").toLowerCase();
	ad.serialno = validateStringField(ad.serialno, "serialno");
	ad.wifiSsid = validateStringField(ad.wifiSsid, "wifiSsid");
	ad.hostname = validateStringField(ad.hostname, "hostname");
	for (const k of ["brand", "manufacturer", "model", "device", "product", "board", "hardware", "buildFingerprint", "buildId", "buildDisplay", "securityPatch", "glVendor", "glRenderer"]) {
		ad[k] = validateStringField(ad[k], k);
	}
	return ad;
}

/**
 * Normalizes/merges `inputAd` onto `existingAd` for `deviceId`.
 * - Populates complete deterministic profile when missing (legacy compatibility).
 * - Regenerates preset hardware fields (+ IMEI/IMSI/ICCID/hostname/serial) when preset changes.
 * - Regenerates all unique IDs when fingerprintSeed changes.
 * - Preserves explicit overrides.
 */
export function normalizeAntidetect(deviceId, inputAd, existingAd = null) {
	if (inputAd !== undefined && (inputAd === null || typeof inputAd !== "object" || Array.isArray(inputAd))) {
		throw badInput("Device antidetect must be an object");
	}
	const raw = inputAd ?? {};
	const baseExisting = existingAd && typeof existingAd === "object" ? existingAd : null;

	const enabled = parseBool(raw.enabled, baseExisting?.enabled ?? true);
	const hideRootEmu = parseBool(raw.hideRootEmu, baseExisting?.hideRootEmu ?? true);

	let targetPreset;
	if (raw.preset === "" || raw.preset === "auto") {
		targetPreset = presetForDevice(deviceId).id;
	} else if (raw.preset !== undefined) {
		if (!getPreset(raw.preset)) throw badInput(`Unknown antidetect preset: ${JSON.stringify(raw.preset)}`);
		targetPreset = raw.preset;
	} else if (baseExisting?.preset && getPreset(baseExisting.preset)) {
		targetPreset = baseExisting.preset;
	} else {
		targetPreset = presetForDevice(deviceId).id;
	}

	let targetSeed;
	if (raw.fingerprintSeed !== undefined && raw.fingerprintSeed !== "") {
		if (typeof raw.fingerprintSeed !== "string" || !SEED_RE.test(raw.fingerprintSeed.trim())) {
			throw badInput(`Invalid fingerprintSeed: ${JSON.stringify(raw.fingerprintSeed)}`);
		}
		targetSeed = raw.fingerprintSeed.trim().toLowerCase();
	} else if (typeof baseExisting?.fingerprintSeed === "string" && SEED_RE.test(baseExisting.fingerprintSeed)) {
		targetSeed = baseExisting.fingerprintSeed.toLowerCase();
	} else {
		targetSeed = seedForDevice(deviceId);
	}

	const generated = generateAntidetect({
		deviceId,
		preset: targetPreset,
		seed: targetSeed,
		enabled,
		hideRootEmu,
	});

	const presetChanged = !baseExisting || baseExisting.preset !== targetPreset;
	const seedChanged = !baseExisting || (baseExisting.fingerprintSeed?.toLowerCase() !== targetSeed);

	let merged;
	if (!baseExisting || seedChanged) {
		merged = { ...generated };
		if (baseExisting && !presetChanged && raw.locale === undefined && baseExisting.locale) {
			merged.locale = baseExisting.locale;
		}
	} else if (presetChanged) {
		merged = { ...baseExisting, ...generated };
		// Preserve non-preset unique identifiers when only preset changed unless explicitly overridden.
		for (const k of ["androidId", "btMac", "wifiSsid", "gaid", "batteryLevel", "batteryTemp"]) {
			if (baseExisting[k] !== undefined) merged[k] = baseExisting[k];
		}
	} else {
		merged = { ...generated, ...baseExisting };
	}

	merged.enabled = enabled;
	merged.hideRootEmu = hideRootEmu;
	merged.preset = targetPreset;
	merged.fingerprintSeed = targetSeed;

	// Apply explicit overrides from input.antidetect.
	for (const k of [...PRESET_HARDWARE_KEYS, "locale", ...UNIQUE_ID_KEYS]) {
		if (raw[k] !== undefined && raw[k] !== "") {
			merged[k] = raw[k];
		}
	}

	return validateNormalizedFields(merged);
}
