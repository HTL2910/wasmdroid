// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Aditya Salunkhe
// Auto-caches the official Magisk ARM64 resetprop multi-call ELF binary under local-data/tools/resetprop.
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { inflateRawSync } from "node:zlib";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_RESETPROP_PATH = path.resolve(HERE, "..", "local-data", "tools", "resetprop");
export const MAGISK_APK_URL = "https://github.com/topjohnwu/Magisk/releases/download/v31.1/Magisk-v31.1.apk";
export const MAGISK_ELF_CANDIDATES = Object.freeze(["lib/arm64-v8a/libmagisk.so", "lib/arm64-v8a/libmagisk64.so"]);

const inflight = new Map();

function httpErr(status, message, code = "EINVAL") {
	const err = new Error(message);
	err.status = status;
	err.code = code;
	return err;
}

/** True when `buf` holds a 64-bit AArch64 ELF binary (`\x7fELF`, class=2, e_machine=183). */
export function isValidArm64ElfBuffer(buf) {
	return Boolean(
		Buffer.isBuffer(buf)
		&& buf.length >= 64
		&& buf[0] === 0x7f
		&& buf[1] === 0x45
		&& buf[2] === 0x4c
		&& buf[3] === 0x46
		&& buf[4] === 2
		&& buf.readUInt16LE(18) === 183,
	);
}

/** True when `filePath` exists and starts with a valid 64-bit AArch64 ELF header. */
export function isValidArm64Elf(filePath) {
	try {
		const st = statSync(filePath);
		if (!st.isFile() || st.size < 64) return false;
		const fd = openSync(filePath, "r");
		try {
			const hdr = Buffer.alloc(64);
			const n = readSync(fd, hdr, 0, 64, 0);
			return n === 64 && isValidArm64ElfBuffer(hdr);
		} finally {
			closeSync(fd);
		}
	} catch {
		return false;
	}
}

/** Extracts the first matching ZIP entry from `zipBuf` via its Central Directory (supports store=0 and deflate=8). */
export function extractZipEntry(zipBuf, entryNames) {
	if (!Buffer.isBuffer(zipBuf) || zipBuf.length < 22) {
		throw httpErr(502, "Invalid ZIP buffer for resetprop extraction", "EBADZIP");
	}
	const names = Array.isArray(entryNames) ? entryNames : [entryNames];
	let eocd = -1;
	const minOffset = Math.max(0, zipBuf.length - 65557);
	for (let i = zipBuf.length - 22; i >= minOffset; i--) {
		if (zipBuf.readUInt32LE(i) === 0x06054b50) {
			eocd = i;
			break;
		}
	}
	if (eocd < 0) {
		throw httpErr(502, "ZIP EOCD signature not found", "EBADZIP");
	}
	const cdCount = zipBuf.readUInt16LE(eocd + 10);
	const cdOffset = zipBuf.readUInt32LE(eocd + 16);
	if (cdOffset >= zipBuf.length) {
		throw httpErr(502, "ZIP central directory out of bounds", "EBADZIP");
	}

	const found = new Map();
	let pos = cdOffset;
	for (let i = 0; i < cdCount && pos + 46 <= zipBuf.length; i++) {
		if (zipBuf.readUInt32LE(pos) !== 0x02014b50) break;
		const method = zipBuf.readUInt16LE(pos + 10);
		const compSize = zipBuf.readUInt32LE(pos + 20);
		const nameLen = zipBuf.readUInt16LE(pos + 28);
		const extraLen = zipBuf.readUInt16LE(pos + 30);
		const commentLen = zipBuf.readUInt16LE(pos + 32);
		const localOffset = zipBuf.readUInt32LE(pos + 42);
		const nameEnd = pos + 46 + nameLen;
		if (nameEnd > zipBuf.length) break;
		const name = zipBuf.toString("utf8", pos + 46, nameEnd);
		if (names.includes(name) && !found.has(name)) {
			found.set(name, { name, method, compSize, localOffset });
		}
		pos = nameEnd + extraLen + commentLen;
	}

	const target = names.map((n) => found.get(n)).find(Boolean);
	if (!target) {
		throw httpErr(502, `ZIP missing resetprop entry (${names.join(", ")})`, "ENOENT");
	}
	const lh = target.localOffset;
	if (lh + 30 > zipBuf.length || zipBuf.readUInt32LE(lh) !== 0x04034b50) {
		throw httpErr(502, `Invalid ZIP local header for ${target.name}`, "EBADZIP");
	}
	const lNameLen = zipBuf.readUInt16LE(lh + 26);
	const lExtraLen = zipBuf.readUInt16LE(lh + 28);
	const dataStart = lh + 30 + lNameLen + lExtraLen;
	const dataEnd = dataStart + target.compSize;
	if (dataEnd > zipBuf.length) {
		throw httpErr(502, `Truncated ZIP entry data for ${target.name}`, "EBADZIP");
	}
	const raw = zipBuf.subarray(dataStart, dataEnd);
	if (target.method === 0) return Buffer.from(raw);
	if (target.method === 8) return inflateRawSync(raw);
	throw httpErr(502, `Unsupported ZIP compression method ${target.method} for ${target.name}`, "EBADZIP");
}

/**
 * Ensures the ARM64 `resetprop` ELF binary exists at `targetPath`, downloading and extracting it
 * from the official Magisk APK release on demand. Concurrent calls for the same path share one fetch.
 */
export async function ensureResetpropBin(targetPath = DEFAULT_RESETPROP_PATH, fetchImpl = fetch) {
	const resolved = path.resolve(targetPath);
	if (isValidArm64Elf(resolved)) {
		return { filePath: resolved, size: statSync(resolved).size };
	}
	if (inflight.has(resolved)) {
		return await inflight.get(resolved);
	}
	const job = (async () => {
		mkdirSync(path.dirname(resolved), { recursive: true });
		const partPath = `${resolved}.${process.pid}.part`;
		rmSync(partPath, { force: true });
		try {
			const res = await fetchImpl(MAGISK_APK_URL, { headers: { "user-agent": "wasmdroid" } });
			if (!res.ok) {
				throw httpErr(502, `Failed to download Magisk APK (HTTP ${res.status})`, "EUPSTREAM");
			}
			const zipBuf = Buffer.from(await res.arrayBuffer());
			const elf = extractZipEntry(zipBuf, MAGISK_ELF_CANDIDATES);
			if (!isValidArm64ElfBuffer(elf)) {
				throw httpErr(502, "Extracted resetprop binary is not a valid ARM64 ELF", "EBADELF");
			}
			writeFileSync(partPath, elf);
			try {
				chmodSync(partPath, 0o755);
			} catch {
				// Windows ACLs may ignore POSIX mode bits.
			}
			if (existsSync(resolved)) rmSync(resolved, { force: true });
			renameSync(partPath, resolved);
			return { filePath: resolved, size: elf.length };
		} catch (err) {
			rmSync(partPath, { force: true });
			throw err;
		}
	})();
	inflight.set(resolved, job);
	try {
		return await job;
	} finally {
		inflight.delete(resolved);
	}
}
