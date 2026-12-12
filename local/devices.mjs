// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Aditya Salunkhe
// Per-device fleet profiles stored in local-data/devices.json (or a caller-provided path for tests).
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { macForSeed, normalizeAntidetect, randomSeed } from "./antidetect.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_DEVICES_PATH = path.resolve(HERE, "..", "local-data", "devices.json");
export const DEVICE_ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;

const PROXY_PROTOCOLS = new Set(["socks5:", "socks5h:", "http:", "https:"]);
const VALID_RES = new Set(["720", "1080", "1440"]);
const MAC_RE = /^02(:[0-9a-f]{2}){5}$/i;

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

/** Validates a device ID (`/^[a-z0-9][a-z0-9_-]{0,31}$/`). */
export function validateDeviceId(id) {
	if (typeof id !== "string" || !DEVICE_ID_RE.test(id)) {
		throw badInput(`Invalid device id: ${JSON.stringify(id)}`);
	}
	return id;
}

/** Validates an upstream proxy URL (`socks5://`, `socks5h://`, `http://`, `https://`, or `""`). */
export function validateProxyUrl(proxy) {
	if (proxy === undefined || proxy === null || proxy === "") return "";
	if (typeof proxy !== "string" || /\s/.test(proxy)) {
		throw badInput(`Invalid proxy URL: ${JSON.stringify(proxy)}`);
	}
	let url;
	try {
		url = new URL(proxy);
	} catch {
		throw badInput(`Invalid proxy URL: ${JSON.stringify(proxy)}`);
	}
	if (!PROXY_PROTOCOLS.has(url.protocol) || !url.hostname) {
		throw badInput(`Unsupported proxy protocol: ${url.protocol}`);
	}
	if (url.port) {
		const port = Number(url.port);
		if (!Number.isInteger(port) || port < 1 || port > 65535) {
			throw badInput(`Invalid proxy port: ${url.port}`);
		}
	}
	return proxy;
}

/** Generates a deterministic locally-administered unicast MAC (`02:...`) for `id`. */
export function macForDevice(id) {
	validateDeviceId(id);
	const digest = createHash("sha256").update(`wasmdroid-mac:${id}`).digest();
	const octets = ["02"];
	for (let i = 0; i < 5; i++) octets.push(digest[i].toString(16).padStart(2, "0"));
	return octets.join(":");
}

function normalizeDevice(input, existing = null) {
	if (!input || typeof input !== "object" || Array.isArray(input)) {
		throw badInput("Device profile must be an object");
	}
	const id = validateDeviceId(input.id ?? existing?.id);
	const name = typeof input.name === "string" && input.name.trim()
		? input.name.trim()
		: (existing?.name ?? id);
	const res = input.res !== undefined ? String(input.res) : (existing?.res ?? "1080");
	if (!VALID_RES.has(res)) {
		throw badInput(`Invalid resolution: ${JSON.stringify(res)} (expected 720, 1080, or 1440)`);
	}
	const memoryMiB = input.memoryMiB !== undefined ? Number(input.memoryMiB) : (existing?.memoryMiB ?? 2048);
	if (!Number.isInteger(memoryMiB) || memoryMiB < 256 || memoryMiB > 16384) {
		throw badInput(`Invalid memoryMiB: ${JSON.stringify(input.memoryMiB)}`);
	}
	const cpus = input.cpus !== undefined ? Number(input.cpus) : (existing?.cpus ?? 4);
	if (!Number.isInteger(cpus) || cpus < 1 || cpus > 32) {
		throw badInput(`Invalid cpus: ${JSON.stringify(input.cpus)}`);
	}
	const proxy = input.proxy !== undefined ? validateProxyUrl(input.proxy) : (existing?.proxy ?? "");
	const strictProxy = parseBool(input.strictProxy, existing?.strictProxy ?? false);
	const timezone = input.timezone !== undefined ? String(input.timezone) : (existing?.timezone ?? "");
	const snapshots = parseBool(input.snapshots, existing?.snapshots ?? true);
	const anim = parseBool(input.anim, existing?.anim ?? true);
	let mac = existing?.mac ?? macForDevice(id);
	if (input.mac !== undefined && input.mac !== "") {
		if (typeof input.mac !== "string" || !MAC_RE.test(input.mac)) {
			throw badInput(`Invalid local unicast MAC: ${JSON.stringify(input.mac)}`);
		}
		mac = input.mac.toLowerCase();
	}
	const createdAt = typeof existing?.createdAt === "string" && existing.createdAt
		? existing.createdAt
		: (typeof input.createdAt === "string" && input.createdAt ? input.createdAt : new Date().toISOString());
	const antidetect = normalizeAntidetect(id, input.antidetect, existing?.antidetect ?? null);

	return { id, name, res, memoryMiB, cpus, proxy, strictProxy, timezone, snapshots, anim, mac, antidetect, createdAt };
}

/** Loads all device profiles from `filePath` (returns `[]` if missing). */
export function loadDevices(filePath = DEFAULT_DEVICES_PATH) {
	if (!existsSync(filePath)) return [];
	const text = readFileSync(filePath, "utf8").trim();
	if (!text) return [];
	const parsed = JSON.parse(text);
	const list = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.devices) ? parsed.devices : null);
	if (!list) throw new Error(`Invalid devices store at ${filePath}`);
	return list.map((d) => normalizeDevice(d));
}

/** Atomically writes device profiles to `filePath`. */
export function saveDevices(devices, filePath = DEFAULT_DEVICES_PATH) {
	if (!Array.isArray(devices)) throw badInput("devices must be an array");
	const normalized = devices.map((d) => normalizeDevice(d));
	const dir = path.dirname(filePath);
	mkdirSync(dir, { recursive: true });
	const tmp = path.join(dir, `.devices.${process.pid}.${Date.now()}.tmp`);
	writeFileSync(tmp, JSON.stringify(normalized, null, "\t") + "\n", "utf8");
	renameSync(tmp, filePath);
	return normalized;
}

/** Returns a single device profile by `id`, or `null` if absent. */
export function getDevice(id, filePath = DEFAULT_DEVICES_PATH) {
	if (typeof id !== "string" || !DEVICE_ID_RE.test(id)) return null;
	return loadDevices(filePath).find((d) => d.id === id) ?? null;
}

/** Creates or updates a device profile and persists it to `filePath`. */
export function upsertDevice(profile, filePath = DEFAULT_DEVICES_PATH) {
	const devices = loadDevices(filePath);
	const id = validateDeviceId(profile?.id);
	const idx = devices.findIndex((d) => d.id === id);
	const existing = idx >= 0 ? devices[idx] : null;
	const next = normalizeDevice(profile, existing);
	if (idx >= 0) devices[idx] = next;
	else devices.push(next);
	saveDevices(devices, filePath);
	return next;
}

/** Deletes a device profile by `id`. Returns `true` if a record was removed. */
export function deleteDevice(id, filePath = DEFAULT_DEVICES_PATH) {
	validateDeviceId(id);
	const devices = loadDevices(filePath);
	const next = devices.filter((d) => d.id !== id);
	if (next.length === devices.length) return false;
	saveDevices(next, filePath);
	return true;
}

/** Rotates a device's fingerprintSeed, regenerates its antidetect IDs and MAC, and persists it. */
export function randomizeDeviceFingerprint(id, options = {}, filePath = DEFAULT_DEVICES_PATH) {
	validateDeviceId(id);
	if (options !== undefined && (options === null || typeof options !== "object" || Array.isArray(options))) {
		throw badInput("Randomize options must be an object");
	}
	const opts = options ?? {};
	const devices = loadDevices(filePath);
	const idx = devices.findIndex((d) => d.id === id);
	if (idx < 0) return null;
	const existing = devices[idx];
	let nextSeed = randomSeed();
	while (nextSeed === existing.antidetect?.fingerprintSeed) {
		nextSeed = randomSeed();
	}
	const adPatch = { fingerprintSeed: nextSeed };
	if (opts.preset !== undefined) adPatch.preset = opts.preset;
	if (opts.locale !== undefined) adPatch.locale = opts.locale;
	if (opts.hideRootEmu !== undefined) adPatch.hideRootEmu = opts.hideRootEmu;
	if (opts.enabled !== undefined) adPatch.enabled = opts.enabled;

	const patch = {
		id,
		mac: macForSeed(id, nextSeed),
		antidetect: adPatch,
	};
	if (opts.timezone !== undefined) patch.timezone = String(opts.timezone);

	const next = normalizeDevice(patch, existing);
	devices[idx] = next;
	saveDevices(devices, filePath);
	return next;
}
