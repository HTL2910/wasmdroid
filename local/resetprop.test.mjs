import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { deflateRawSync } from "node:zlib";
import { ensureResetpropBin, extractZipEntry, isValidArm64ElfBuffer } from "./resetprop.mjs";
import { serveLocal } from "./serve-local.mjs";

function makeSyntheticArm64Elf(size = 96) {
	const buf = Buffer.alloc(size, 0xaa);
	buf[0] = 0x7f;
	buf[1] = 0x45;
	buf[2] = 0x4c;
	buf[3] = 0x46;
	buf[4] = 2; // ELFCLASS64
	buf.writeUInt16LE(183, 18); // EM_AARCH64
	return buf;
}

function makeSingleEntryZip(name, rawData, method = 0) {
	const compData = method === 8 ? deflateRawSync(rawData) : rawData;
	const nameBuf = Buffer.from(name, "utf8");

	const lfh = Buffer.alloc(30);
	lfh.writeUInt32LE(0x04034b50, 0);
	lfh.writeUInt16LE(20, 4);
	lfh.writeUInt16LE(method, 8);
	lfh.writeUInt32LE(compData.length, 18);
	lfh.writeUInt32LE(rawData.length, 22);
	lfh.writeUInt16LE(nameBuf.length, 26);

	const cdOffset = lfh.length + nameBuf.length + compData.length;
	const cdh = Buffer.alloc(46);
	cdh.writeUInt32LE(0x02014b50, 0);
	cdh.writeUInt16LE(20, 4);
	cdh.writeUInt16LE(20, 6);
	cdh.writeUInt16LE(method, 10);
	cdh.writeUInt32LE(compData.length, 20);
	cdh.writeUInt32LE(rawData.length, 24);
	cdh.writeUInt16LE(nameBuf.length, 28);
	cdh.writeUInt32LE(0, 42); // localOffset

	const eocd = Buffer.alloc(22);
	eocd.writeUInt32LE(0x06054b50, 0);
	eocd.writeUInt16LE(1, 8);
	eocd.writeUInt16LE(1, 10);
	eocd.writeUInt32LE(cdh.length + nameBuf.length, 12);
	eocd.writeUInt32LE(cdOffset, 16);

	return Buffer.concat([lfh, nameBuf, compData, cdh, nameBuf, eocd]);
}

function requestLocal(port, reqPath, { method = "GET", headers = {} } = {}) {
	return new Promise((resolve, reject) => {
		const req = http.request({ host: "127.0.0.1", port, path: reqPath, method, headers }, (res) => {
			const chunks = [];
			res.on("data", (c) => chunks.push(c));
			res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
		});
		req.on("error", reject);
		req.end();
	});
}

test("extractZipEntry extracts stored and deflated ARM64 ELF entries cleanly", () => {
	const elf = makeSyntheticArm64Elf(128);
	assert.equal(isValidArm64ElfBuffer(elf), true);
	assert.equal(isValidArm64ElfBuffer(Buffer.from("not-elf")), false);

	const storedZip = makeSingleEntryZip("lib/arm64-v8a/libmagisk.so", elf, 0);
	assert.deepEqual(extractZipEntry(storedZip, ["lib/arm64-v8a/libmagisk.so"]), elf);

	const deflatedZip = makeSingleEntryZip("lib/arm64-v8a/libmagisk.so", elf, 8);
	assert.deepEqual(extractZipEntry(deflatedZip, ["lib/arm64-v8a/libmagisk.so"]), elf);

	assert.throws(() => extractZipEntry(deflatedZip, ["missing.so"]), /missing resetprop entry/);
});

test("ensureResetpropBin deduplicates extraction and hits disk cache on repeat calls", async () => {
	const tmp = mkdtempSync(path.join(os.tmpdir(), "wd-resetprop-"));
	try {
		const target = path.join(tmp, "resetprop");
		const elf = makeSyntheticArm64Elf(256);
		const zip = makeSingleEntryZip("lib/arm64-v8a/libmagisk.so", elf, 8);
		let fetches = 0;
		const fakeFetch = async () => {
			fetches++;
			return new Response(zip, { status: 200 });
		};

		const [a, b] = await Promise.all([ensureResetpropBin(target, fakeFetch), ensureResetpropBin(target, fakeFetch)]);
		assert.equal(fetches, 1);
		assert.equal(a.size, 256);
		assert.equal(b.size, 256);

		const c = await ensureResetpropBin(target, fakeFetch);
		assert.equal(fetches, 1);
		assert.equal(c.size, 256);
	} finally {
		rmSync(tmp, { recursive: true, force: true });
	}
});

test("serve-local serves /api/antidetect/resetprop with CORP cross-origin headers", async () => {
	const tmp = mkdtempSync(path.join(os.tmpdir(), "wd-serve-resetprop-"));
	const siteDir = path.join(tmp, "site");
	const setsDir = path.join(tmp, "sets");
	const imgPath = path.join(tmp, "android.erofs");
	const devFile = path.join(tmp, "devices.json");
	const binPath = path.join(tmp, "tools", "resetprop");
	mkdirSync(siteDir, { recursive: true });
	mkdirSync(setsDir, { recursive: true });
	mkdirSync(path.dirname(binPath), { recursive: true });
	writeFileSync(path.join(siteDir, "index.html"), "ok");
	writeFileSync(imgPath, Buffer.alloc(16));
	const elf = makeSyntheticArm64Elf(512);
	writeFileSync(binPath, elf);

	const srv = await serveLocal({ site: siteDir, sets: setsDir, image: imgPath, port: 0, devicesFile: devFile, resetpropBin: binPath });
	try {
		const port = srv.address().port;
		const res = await requestLocal(port, "/api/antidetect/resetprop", {
			headers: { Host: `phone1.localhost:${port}`, Origin: `http://phone1.localhost:${port}` },
		});
		assert.equal(res.status, 200);
		assert.equal(res.headers["content-type"], "application/octet-stream");
		assert.equal(res.headers["cross-origin-resource-policy"], "cross-origin");
		assert.equal(res.headers["access-control-allow-origin"], `http://phone1.localhost:${port}`);
		assert.deepEqual(res.body, elf);

		const head = await requestLocal(port, "/api/antidetect/resetprop", { method: "HEAD", headers: { Host: `127.0.0.1:${port}` } });
		assert.equal(head.status, 200);
		assert.equal(Number(head.headers["content-length"]), 512);
		assert.equal(head.body.length, 0);
	} finally {
		await new Promise((r) => srv.close(r));
		rmSync(tmp, { recursive: true, force: true });
	}
});
