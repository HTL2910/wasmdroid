// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Aditya Salunkhe
// Default "new phone" APK catalog cached under local-data/starter-apks/ (plus auto-discovered custom *.apk files).
import { closeSync, existsSync, mkdirSync, openSync, readdirSync, readSync, renameSync, rmSync, statSync } from "node:fs";
import { open } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_STARTER_DIR = path.resolve(HERE, "..", "local-data", "starter-apks");
export const SAFE_APK_FILE_RE = /^[A-Za-z0-9._-]+\.apk$/;

/** Curated lightweight open-source "new phone" apps (official F-Droid signed APKs). */
export const STARTER_APPS = Object.freeze([
	Object.freeze({
		id: "phone",
		name: "Phone",
		pkg: "org.fossify.phone",
		file: "org.fossify.phone_22.apk",
		url: "https://f-droid.org/repo/org.fossify.phone_22.apk",
		category: "core",
	}),
	Object.freeze({
		id: "contacts",
		name: "Contacts",
		pkg: "org.fossify.contacts",
		file: "org.fossify.contacts_13.apk",
		url: "https://f-droid.org/repo/org.fossify.contacts_13.apk",
		category: "core",
	}),
	Object.freeze({
		id: "messages",
		name: "Messages",
		pkg: "org.fossify.messages",
		file: "org.fossify.messages_27.apk",
		url: "https://f-droid.org/repo/org.fossify.messages_27.apk",
		category: "core",
	}),
	Object.freeze({
		id: "camera",
		name: "Camera",
		pkg: "org.fossify.camera",
		file: "org.fossify.camera_11.apk",
		url: "https://f-droid.org/repo/org.fossify.camera_11.apk",
		category: "media",
	}),
	Object.freeze({
		id: "music",
		name: "Music",
		pkg: "org.fossify.musicplayer",
		file: "org.fossify.musicplayer_19.apk",
		url: "https://f-droid.org/repo/org.fossify.musicplayer_19.apk",
		category: "media",
	}),
	Object.freeze({
		id: "recorder",
		name: "Recorder",
		pkg: "org.fossify.voicerecorder",
		file: "org.fossify.voicerecorder_22.apk",
		url: "https://f-droid.org/repo/org.fossify.voicerecorder_22.apk",
		category: "tools",
	}),
	Object.freeze({
		id: "fdroid",
		name: "F-Droid",
		pkg: "org.fdroid.fdroid",
		file: "org.fdroid.fdroid_2000053.apk",
		url: "https://f-droid.org/repo/org.fdroid.fdroid_2000053.apk",
		category: "store",
	}),
]);

function httpErr(status, message, code = "EINVAL") {
	const err = new Error(message);
	err.status = status;
	err.code = code;
	return err;
}

/** True when `filePath` is an existing non-empty file starting with the ZIP magic header (`PK\x03\x04`). */
export function isValidApkFile(filePath) {
	try {
		const st = statSync(filePath);
		if (!st.isFile() || st.size < 4) return false;
		const fd = openSync(filePath, "r");
		try {
			const hdr = Buffer.alloc(4);
			const n = readSync(fd, hdr, 0, 4, 0);
			return n === 4 && hdr[0] === 0x50 && hdr[1] === 0x4b && hdr[2] === 0x03 && hdr[3] === 0x04;
		} finally {
			closeSync(fd);
		}
	} catch {
		return false;
	}
}

/** Validates a plain single-segment `.apk` filename (no directory traversal). */
export function validateStarterFileName(fileName) {
	if (typeof fileName !== "string" || fileName.includes("..") || !SAFE_APK_FILE_RE.test(fileName)) {
		throw httpErr(400, `Invalid APK filename: ${JSON.stringify(fileName)}`);
	}
	return fileName;
}

/** Lists catalog apps plus any custom `.apk` files placed directly in `cacheDir`. */
export function listStarterApps(cacheDir = DEFAULT_STARTER_DIR) {
	const known = new Set(STARTER_APPS.map((a) => a.file));
	const out = STARTER_APPS.map((entry) => {
		const filePath = path.join(cacheDir, entry.file);
		const cached = isValidApkFile(filePath);
		const size = cached ? statSync(filePath).size : 0;
		return { ...entry, cached, size };
	});
	if (!existsSync(cacheDir)) return out;
	const extras = readdirSync(cacheDir, { withFileTypes: true })
		.filter((d) => d.isFile() && SAFE_APK_FILE_RE.test(d.name) && !known.has(d.name))
		.sort((a, b) => a.name.localeCompare(b.name));
	for (const ent of extras) {
		const filePath = path.join(cacheDir, ent.name);
		if (!isValidApkFile(filePath)) continue;
		const st = statSync(filePath);
		out.push({
			id: ent.name,
			name: ent.name.replace(/\.apk$/i, ""),
			pkg: "",
			file: ent.name,
			url: "",
			category: "custom",
			cached: true,
			size: st.size,
		});
	}
	return out;
}

/**
 * Ensures `fileName` exists locally inside `cacheDir` (downloading from its catalog URL on demand)
 * and resolves with `{ filePath, size }`.
 */
export async function ensureStarterApk(fileName, cacheDir = DEFAULT_STARTER_DIR, fetchImpl = fetch) {
	const clean = validateStarterFileName(fileName);
	const resolvedDir = path.resolve(cacheDir);
	const filePath = path.resolve(resolvedDir, clean);
	if (path.dirname(filePath) !== resolvedDir) {
		throw httpErr(400, `Invalid APK path: ${JSON.stringify(fileName)}`);
	}
	if (isValidApkFile(filePath)) {
		return { filePath, size: statSync(filePath).size };
	}
	const entry = STARTER_APPS.find((a) => a.file === clean);
	if (!entry) {
		throw httpErr(404, `Starter APK not found: ${clean}`, "ENOENT");
	}
	mkdirSync(resolvedDir, { recursive: true });
	const partPath = `${filePath}.${process.pid}.part`;
	rmSync(partPath, { force: true });
	let fh;
	try {
		const res = await fetchImpl(entry.url);
		if (!res.ok || !res.body) {
			throw httpErr(502, `Upstream returned HTTP ${res.status} for ${entry.url}`, "EIO");
		}
		fh = await open(partPath, "w");
		let written = 0;
		for await (const chunk of res.body) {
			const buf = Buffer.from(chunk);
			await fh.write(buf, 0, buf.length, written);
			written += buf.length;
		}
		await fh.close();
		fh = undefined;
		if (!isValidApkFile(partPath)) {
			throw httpErr(502, `Downloaded ${clean} is not a valid APK zip archive`, "EIO");
		}
		renameSync(partPath, filePath);
		return { filePath, size: statSync(filePath).size };
	} catch (err) {
		if (fh) await fh.close().catch(() => {});
		rmSync(partPath, { force: true });
		throw err;
	}
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
	const downloadAll = process.argv.includes("--download");
	const dirArgIdx = process.argv.indexOf("--dir");
	const cacheDir = dirArgIdx >= 0 && process.argv[dirArgIdx + 1] ? path.resolve(process.argv[dirArgIdx + 1]) : DEFAULT_STARTER_DIR;
	if (!downloadAll) {
		console.log(JSON.stringify(listStarterApps(cacheDir), null, 2));
		process.exit(0);
	}
	mkdirSync(cacheDir, { recursive: true });
	for (const entry of STARTER_APPS) {
		const started = Date.now();
		const { size } = await ensureStarterApk(entry.file, cacheDir);
		const mb = (size / 1048576).toFixed(2);
		console.log(`[starter-apps] ready ${entry.name} (${entry.file}) ${mb} MiB in ${Date.now() - started} ms`);
	}
}
