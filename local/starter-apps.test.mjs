// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Aditya Salunkhe
import http from "node:http";
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { STARTER_APPS, ensureStarterApk, isValidApkFile, listStarterApps, validateStarterFileName } from "./starter-apps.mjs";
import { serveLocal } from "./serve-local.mjs";

function makeFakeApkBytes(tag = "test") {
	return Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.from(`fake-apk-${tag}`)]);
}

test("starter-apps catalog lists 7 core apps and discovers valid custom APKs", () => {
	assert.ok(STARTER_APPS.length >= 7);
	const pkgs = new Set(STARTER_APPS.map((a) => a.pkg));
	for (const reqPkg of ["org.fossify.phone", "org.fossify.contacts", "org.fossify.messages", "org.fossify.camera", "org.fossify.musicplayer", "org.fossify.voicerecorder", "org.fdroid.fdroid"]) {
		assert.ok(pkgs.has(reqPkg), `missing ${reqPkg}`);
	}

	const dir = mkdtempSync(path.join(tmpdir(), "wd-starter-"));
	try {
		writeFileSync(path.join(dir, "custom-app.apk"), makeFakeApkBytes("custom"));
		writeFileSync(path.join(dir, "corrupt.apk"), Buffer.from("not-a-zip"));
		const listed = listStarterApps(dir);
		const custom = listed.find((a) => a.file === "custom-app.apk");
		assert.ok(custom);
		assert.equal(custom.category, "custom");
		assert.equal(custom.cached, true);
		assert.equal(listed.find((a) => a.file === "corrupt.apk"), undefined);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("starter-apps rejects path traversal and caches downloaded APKs safely", async () => {
	assert.throws(() => validateStarterFileName("../evil.apk"), /Invalid APK/);
	assert.throws(() => validateStarterFileName("bad/file.apk"), /Invalid APK/);
	assert.throws(() => validateStarterFileName("notapk.txt"), /Invalid APK/);

	const dir = mkdtempSync(path.join(tmpdir(), "wd-starter-dl-"));
	try {
		const first = STARTER_APPS[0];
		let calls = 0;
		const fakeFetch = async () => {
			calls++;
			return new Response(makeFakeApkBytes("dl"), { status: 200 });
		};
		const r1 = await ensureStarterApk(first.file, dir, fakeFetch);
		assert.equal(calls, 1);
		assert.equal(isValidApkFile(r1.filePath), true);

		const r2 = await ensureStarterApk(first.file, dir, fakeFetch);
		assert.equal(calls, 1, "reuses cached APK without re-downloading");
		assert.equal(r2.size, r1.size);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("serve-local exposes /api/starter-apps and streams cached APKs with CORP cross-origin", async () => {
	const dir = mkdtempSync(path.join(tmpdir(), "wd-starter-srv-"));
	const siteDir = path.join(dir, "site");
	const setsDir = path.join(dir, "sets");
	const starterDir = path.join(dir, "starter");
	const devicesFile = path.join(dir, "devices.json");
	const imgFile = path.join(dir, "android.erofs");
	writeFileSync(imgFile, Buffer.alloc(64));

	const apkPayload = makeFakeApkBytes("serve");
	const targetFile = STARTER_APPS[0].file;
	const customPath = path.join(starterDir, "extra-tool.apk");
	writeFileSync(imgFile, Buffer.alloc(64));
	const { mkdirSync } = await import("node:fs");
	mkdirSync(siteDir, { recursive: true });
	mkdirSync(setsDir, { recursive: true });
	mkdirSync(starterDir, { recursive: true });
	writeFileSync(path.join(starterDir, targetFile), apkPayload);
	writeFileSync(customPath, apkPayload);

	const server = await serveLocal({ site: siteDir, sets: setsDir, image: imgFile, port: 0, devicesFile, starterAppsDir: starterDir });
	const port = server.address().port;
	try {
		const listRes = await fetch(`http://127.0.0.1:${port}/api/starter-apps`, {
			headers: { origin: `http://phone1.localhost:${port}` },
		});
		assert.equal(listRes.status, 200);
		assert.equal(listRes.headers.get("cross-origin-resource-policy"), "cross-origin");
		const listJson = await listRes.json();
		assert.equal(listJson.ok, true);
		assert.equal(listJson.apps.find((a) => a.file === targetFile)?.cached, true);
		assert.equal(listJson.apps.find((a) => a.file === "extra-tool.apk")?.category, "custom");

		const apkRes = await new Promise((resolve, reject) => {
			const req = http.request({
				hostname: "127.0.0.1",
				port,
				path: `/api/starter-apps/${targetFile}`,
				method: "GET",
				headers: {
					host: `phone1.localhost:${port}`,
					origin: `http://phone1.localhost:${port}`,
				},
			}, (res) => {
				const chunks = [];
				res.on("data", (c) => chunks.push(c));
				res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
			});
			req.on("error", reject);
			req.end();
		});
		assert.equal(apkRes.status, 200);
		assert.equal(apkRes.headers["content-type"], "application/vnd.android.package-archive");
		assert.equal(apkRes.headers["cross-origin-resource-policy"], "cross-origin");
		assert.equal(apkRes.headers["access-control-allow-origin"], `http://phone1.localhost:${port}`);
		assert.deepEqual(apkRes.body, apkPayload);

		const badRes = await fetch(`http://127.0.0.1:${port}/api/starter-apps/..%2Fdevices.json`);
		assert.equal(badRes.status, 400);
	} finally {
		await new Promise((r) => server.close(r));
		rmSync(dir, { recursive: true, force: true });
	}
});
