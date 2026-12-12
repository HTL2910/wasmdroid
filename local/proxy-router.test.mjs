// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Aditya Salunkhe
// node --test local/proxy-router.test.mjs: devices CRUD, SOCKS5/HTTP CONNECT dialer, Wisp kill-switch, /api/devices + rotate-ip.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
	deleteDevice,
	getDevice,
	loadDevices,
	macForDevice,
	saveDevices,
	upsertDevice,
} from "./devices.mjs";
import { dialViaProxy } from "./proxy-dialer.mjs";
import { acceptWisp } from "./wisp.mjs";
import { serveLocal } from "./serve-local.mjs";

const dir = mkdtempSync(path.join(tmpdir(), "wasmdroid-proxy-router-"));
const devicesFile = path.join(dir, "devices.json");
const apiDevicesFile = path.join(dir, "api-devices.json");

// Target echo server reached only through mock proxies (or verified NOT reached on kill-switch).
let echoHits = 0;
const echoServer = net.createServer((sock) => {
	echoHits++;
	sock.on("error", () => {});
	sock.pipe(sock);
});
await new Promise((r) => echoServer.listen(0, "127.0.0.1", r));
const ECHO_PORT = echoServer.address().port;

/** Creates a mock SOCKS5 server enforcing ATYP=0x03 and optional RFC 1929 auth. */
function startMockSocks5({ username = null, password = null, targetHost = "127.0.0.1", targetPort = ECHO_PORT, immediateTrailing = null } = {}) {
	const seen = [];
	const server = net.createServer((client) => {
		client.on("error", () => {});
		let buf = Buffer.alloc(0);
		let stage = "greeting";
		let upstream = null;

		const cleanup = () => {
			client.off("data", onData);
		};

		const connectUpstream = (host, port) => {
			upstream = net.connect(targetPort, targetHost, () => {
				const reply = Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, (port >> 8) & 0xff, port & 0xff]);
				if (immediateTrailing) {
					client.write(Buffer.concat([reply, Buffer.from(immediateTrailing)]));
				} else {
					client.write(reply);
				}
				cleanup();
				if (buf.length > 0) upstream.write(buf);
				buf = Buffer.alloc(0);
				client.pipe(upstream);
				upstream.pipe(client);
			});
			upstream.on("error", () => {
				if (!client.destroyed) {
					client.end(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
				}
			});
		};

		const onData = (chunk) => {
			buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
			for (;;) {
				if (stage === "greeting") {
					if (buf.length < 2) return;
					const nMethods = buf[1];
					if (buf.length < 2 + nMethods) return;
					const methods = [...buf.subarray(2, 2 + nMethods)];
					buf = buf.subarray(2 + nMethods);
					if (username !== null) {
						if (!methods.includes(0x02)) {
							client.end(Buffer.from([0x05, 0xff]));
							return;
						}
						client.write(Buffer.from([0x05, 0x02]));
						stage = "auth";
					} else {
						client.write(Buffer.from([0x05, 0x00]));
						stage = "request";
					}
					continue;
				}
				if (stage === "auth") {
					if (buf.length < 2) return;
					const ulen = buf[1];
					if (buf.length < 3 + ulen) return;
					const plen = buf[2 + ulen];
					if (buf.length < 3 + ulen + plen) return;
					const u = buf.subarray(2, 2 + ulen).toString("utf8");
					const p = buf.subarray(3 + ulen, 3 + ulen + plen).toString("utf8");
					buf = buf.subarray(3 + ulen + plen);
					if (u !== username || p !== password) {
						seen.push({ authOk: false, u });
						client.end(Buffer.from([0x01, 0x01]));
						return;
					}
					seen.push({ authOk: true, u });
					client.write(Buffer.from([0x01, 0x00]));
					stage = "request";
					continue;
				}
				if (stage === "request") {
					if (buf.length < 5) return;
					const ver = buf[0];
					const cmd = buf[1];
					const atyp = buf[3];
					if (ver !== 0x05 || cmd !== 0x01) {
						client.end(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
						return;
					}
					if (atyp !== 0x03) {
						seen.push({ atyp });
						client.end(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
						return;
					}
					const hostLen = buf[4];
					if (buf.length < 7 + hostLen) return;
					const host = buf.subarray(5, 5 + hostLen).toString("utf8");
					const port = buf.readUInt16BE(5 + hostLen);
					buf = buf.subarray(7 + hostLen);
					seen.push({ atyp, host, port });
					connectUpstream(host, port);
					stage = "done";
					return;
				}
				return;
			}
		};
		client.on("data", onData);
	});
	return new Promise((resolve) => {
		server.listen(0, "127.0.0.1", () => {
			resolve({ server, port: server.address().port, seen });
		});
	});
}

/** Creates a mock HTTP CONNECT server with optional Basic auth. */
function startMockHttpConnect({ username = null, password = null, targetHost = "127.0.0.1", targetPort = ECHO_PORT, immediateTrailing = null } = {}) {
	const seen = [];
	const server = http.createServer((req, res) => {
		res.writeHead(405);
		res.end();
	});
	server.on("connect", (req, clientSocket, head) => {
		clientSocket.on("error", () => {});
		if (username !== null) {
			const expected = "Basic " + Buffer.from(`${username}:${password}`, "utf8").toString("base64");
			if (req.headers["proxy-authorization"] !== expected) {
				seen.push({ authOk: false, target: req.url });
				clientSocket.end("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n");
				return;
			}
		}
		seen.push({ authOk: true, target: req.url, authHeader: req.headers["proxy-authorization"] ?? null });
		const upstream = net.connect(targetPort, targetHost, () => {
			const ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
			if (immediateTrailing) {
				clientSocket.write(Buffer.concat([Buffer.from(ok), Buffer.from(immediateTrailing)]));
			} else {
				clientSocket.write(ok);
			}
			if (head?.length) upstream.write(head);
			clientSocket.pipe(upstream);
			upstream.pipe(clientSocket);
		});
		upstream.on("error", () => {
			if (!clientSocket.destroyed) clientSocket.end("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
		});
	});
	return new Promise((resolve) => {
		server.listen(0, "127.0.0.1", () => {
			resolve({ server, port: server.address().port, seen });
		});
	});
}

const socksNoAuth = await startMockSocks5();
const socksAuth = await startMockSocks5({ username: "alice", password: "s3cr3t!" });
const httpAuth = await startMockHttpConnect({ username: "bob", password: "pw:123" });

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
	socksNoAuth.server.close();
	socksAuth.server.close();
	httpAuth.server.close();
	echoServer.close();
	rmSync(dir, { recursive: true, force: true });
});

const packet = (type, id, payload) => {
	const b = Buffer.alloc(5 + payload.length);
	b[0] = type;
	b.writeUInt32LE(id, 1);
	Buffer.from(payload).copy(b, 5);
	return b;
};
const connectPacket = (id, host, port, type = 1) => {
	const p = Buffer.alloc(3 + Buffer.byteLength(host));
	p[0] = type;
	p.writeUInt16LE(port, 1);
	p.write(host, 3);
	return packet(0x01, id, p);
};

function openWs(url, origin = ORIGIN, extraHeaders = {}) {
	return new Promise((resolve, reject) => {
		const ws = new WebSocket(url, { headers: { ...(origin ? { origin } : {}), ...extraHeaders } });
		ws.binaryType = "arraybuffer";
		const got = [];
		const waiting = [];
		const closedPromise = new Promise((resClose) => {
			ws.onclose = (ev) => resClose(ev);
		});
		ws.closedPromise = closedPromise;
		ws.onmessage = (e) => {
			got.push(Buffer.from(e.data));
			for (const w of waiting.splice(0)) w();
		};
		ws.next = async (pred = () => true, ms = 5000) => {
			const end = Date.now() + ms;
			for (;;) {
				const i = got.findIndex(pred);
				if (i >= 0) return got.splice(i, 1)[0];
				const left = end - Date.now();
				if (left <= 0) throw new Error("timeout waiting for Wisp packet");
				await new Promise((r) => {
					const t = setTimeout(r, left);
					waiting.push(() => { clearTimeout(t); r(); });
				});
			}
		};
		ws.onopen = () => resolve(ws);
		ws.onerror = () => reject(new Error("ws error/refused"));
	});
}

test("devices.mjs validates IDs/proxies, generates deterministic 02: MACs, and persists CRUD", () => {
	assert.deepEqual(loadDevices(devicesFile), []);

	assert.throws(() => upsertDevice({ id: "BAD_ID" }, devicesFile), /Invalid device id/);
	assert.throws(() => upsertDevice({ id: "../escape" }, devicesFile), /Invalid device id/);
	assert.throws(() => upsertDevice({ id: "a".repeat(33) }, devicesFile), /Invalid device id/);
	assert.throws(() => upsertDevice({ id: "dev1", proxy: "ftp://1.2.3.4:21" }, devicesFile), /Unsupported proxy protocol/);
	assert.throws(() => upsertDevice({ id: "dev1", proxy: "socks5://bad host" }, devicesFile), /Invalid proxy URL/);

	const created = upsertDevice({
		id: "phone-01",
		name: "Phone One",
		res: "720",
		memoryMiB: 1280,
		cpus: 2,
		proxy: "socks5h://u:p@127.0.0.1:1080",
		strictProxy: true,
		timezone: "America/New_York",
		snapshots: false,
		anim: false,
	}, devicesFile);

	assert.equal(created.id, "phone-01");
	assert.equal(created.name, "Phone One");
	assert.equal(created.res, "720");
	assert.equal(created.memoryMiB, 1280);
	assert.equal(created.cpus, 2);
	assert.equal(created.proxy, "socks5h://u:p@127.0.0.1:1080");
	assert.equal(created.strictProxy, true);
	assert.equal(created.timezone, "America/New_York");
	assert.equal(created.snapshots, false);
	assert.equal(created.anim, false);
	assert.match(created.mac, /^02(:[0-9a-f]{2}){5}$/);
	assert.equal(created.mac, macForDevice("phone-01"));
	assert.notEqual(macForDevice("phone-01"), macForDevice("phone-02"));
	assert.ok(Date.parse(created.createdAt) > 0);

	const updated = upsertDevice({ id: "phone-01", proxy: "" }, devicesFile);
	assert.equal(updated.mac, created.mac);
	assert.equal(updated.createdAt, created.createdAt);
	assert.equal(updated.proxy, "");
	assert.equal(updated.res, "720");

	assert.equal(getDevice("phone-01", devicesFile)?.name, "Phone One");
	assert.equal(getDevice("missing", devicesFile), null);
	assert.equal(deleteDevice("phone-01", devicesFile), true);
	assert.equal(deleteDevice("phone-01", devicesFile), false);
	assert.deepEqual(loadDevices(devicesFile), []);

	saveDevices([{ id: "dev_a" }, { id: "dev_b", res: "1440" }], devicesFile);
	assert.equal(loadDevices(devicesFile).length, 2);
});

test("proxy-dialer.mjs dials SOCKS5 with ATYP=0x03 and RFC 1929 auth", async () => {
	// No auth
	const s1 = await dialViaProxy(`socks5://127.0.0.1:${socksNoAuth.port}`, "remote.example.test", 443);
	const echo1 = await new Promise((resolve, reject) => {
		s1.on("error", reject);
		s1.on("data", (d) => resolve(d.toString()));
		s1.write("ping-socks-noauth");
	});
	s1.destroy();
	assert.equal(echo1, "ping-socks-noauth");
	assert.deepEqual(socksNoAuth.seen.at(-1), { atyp: 0x03, host: "remote.example.test", port: 443 });

	// With RFC 1929 username/password
	const s2 = await dialViaProxy(`socks5h://alice:s3cr3t!@127.0.0.1:${socksAuth.port}`, "auth.example.test", 8443);
	const echo2 = await new Promise((resolve, reject) => {
		s2.on("error", reject);
		s2.on("data", (d) => resolve(d.toString()));
		s2.write("ping-socks-auth");
	});
	s2.destroy();
	assert.equal(echo2, "ping-socks-auth");
	assert.deepEqual(socksAuth.seen.slice(-2), [
		{ authOk: true, u: "alice" },
		{ atyp: 0x03, host: "auth.example.test", port: 8443 },
	]);

	// Bad credentials fail cleanly
	await assert.rejects(
		dialViaProxy(`socks5://alice:wrong@127.0.0.1:${socksAuth.port}`, "auth.example.test", 80),
		(e) => e.code === "EACCES",
	);
});

test("proxy-dialer.mjs dials HTTP CONNECT with Basic auth and preserves trailing bytes", async () => {
	const s = await dialViaProxy(`http://bob:pw%3A123@127.0.0.1:${httpAuth.port}`, "http.example.test", 9000);
	const out = await new Promise((resolve, reject) => {
		s.on("error", reject);
		s.on("data", (d) => resolve(d.toString()));
		s.write("hello-connect");
	});
	s.destroy();
	assert.equal(out, "hello-connect");
	assert.equal(httpAuth.seen.at(-1).target, "http.example.test:9000");
	assert.equal(httpAuth.seen.at(-1).authOk, true);

	await assert.rejects(
		dialViaProxy(`http://bob:bad@127.0.0.1:${httpAuth.port}`, "http.example.test", 9000),
		(e) => e.code === "EACCES",
	);

	// Trailing bytes sent immediately with proxy reply are preserved via unshift
	const trailingMock = await startMockHttpConnect({ immediateTrailing: "BANNER\n" });
	try {
		const sTrail = await dialViaProxy(`http://127.0.0.1:${trailingMock.port}`, "banner.test", 22);
		const first = await new Promise((resolve) => sTrail.once("data", (d) => resolve(d.toString())));
		sTrail.destroy();
		assert.equal(first, "BANNER\n");
	} finally {
		trailingMock.server.close();
	}
});

test("wisp.mjs opts.dial bypasses local DNS and strictProxy/killSwitch sends 0x48 BLOCKED without direct fallback", async () => {
	let lookupCalls = 0;
	const spyLookup = () => {
		lookupCalls++;
		throw new Error("local DNS leak!");
	};
	const hitsBefore = echoHits;

	// Case 1: strictProxy with missing dial refuses with 0x48 BLOCKED
	const hMissing = http.createServer();
	hMissing.on("upgrade", (req, sock, head) => {
		const ws = acceptWisp(req, sock, head, { strictProxy: true, lookup: spyLookup });
		assert.ok(ws && typeof ws.send === "function" && typeof ws.close === "function");
	});
	await new Promise((r) => hMissing.listen(0, "127.0.0.1", r));
	try {
		const ws = await openWs(`ws://127.0.0.1:${hMissing.address().port}/`);
		await ws.next();
		ws.send(connectPacket(1, "blocked.example.test", ECHO_PORT));
		const closePkt = await ws.next((m) => m[0] === 0x04 && m.readUInt32LE(1) === 1);
		assert.equal(closePkt[5], 0x48);
		ws.close();
	} finally {
		hMissing.closeAllConnections();
		hMissing.close();
	}

	// Case 2: killSwitch with failing dial sends 0x48 BLOCKED and never falls back to direct
	const hFail = http.createServer();
	hFail.on("upgrade", (req, sock, head) => {
		acceptWisp(req, sock, head, {
			killSwitch: true,
			lookup: spyLookup,
			dial: async () => {
				const err = new Error("proxy down");
				err.code = "ECONNREFUSED";
				throw err;
			},
		});
	});
	await new Promise((r) => hFail.listen(0, "127.0.0.1", r));
	try {
		const ws = await openWs(`ws://127.0.0.1:${hFail.address().port}/`);
		await ws.next();
		ws.send(connectPacket(2, "never-direct.test", ECHO_PORT));
		const closePkt = await ws.next((m) => m[0] === 0x04 && m.readUInt32LE(1) === 2);
		assert.equal(closePkt[5], 0x48);
		ws.close();
	} finally {
		hFail.closeAllConnections();
		hFail.close();
	}

	assert.equal(lookupCalls, 0);
	assert.equal(echoHits, hitsBefore);
});

test("serve-local.mjs /api/devices CRUD, host restriction, /wisp/<deviceId>/ routing, rotate-ip disconnect, and /fleet headers", async () => {
	// 1. Host restriction on /api/devices
	const badHostStatus = await new Promise((resolve) => {
		const s = net.connect(PORT, "127.0.0.1", () => {
			s.write(`GET /api/devices HTTP/1.1\r\nHost: evil.test:${PORT}\r\nConnection: close\r\n\r\n`);
		});
		s.once("data", (d) => { resolve(d.toString().split("\r\n")[0]); s.destroy(); });
	});
	assert.equal(badHostStatus, "HTTP/1.1 403 Forbidden");

	// 2. CRUD via /api/devices
	let res = await fetch(`${ORIGIN}/api/devices`);
	assert.equal(res.status, 200);
	assert.deepEqual((await res.json()).devices, []);

	res = await fetch(`${ORIGIN}/api/devices`, {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({
			id: "fleet-1",
			name: "Fleet Phone 1",
			res: "720",
			memoryMiB: 1536,
			cpus: 2,
			proxy: `socks5h://alice:s3cr3t!@127.0.0.1:${socksAuth.port}`,
			strictProxy: true,
			timezone: "UTC",
			snapshots: false,
			anim: false,
		}),
	});
	assert.equal(res.status, 200);
	const createdBody = await res.json();
	assert.equal(createdBody.ok, true);
	assert.equal(createdBody.device.id, "fleet-1");
	assert.match(createdBody.device.mac, /^02(:[0-9a-f]{2}){5}$/);

	// 3. Connect Wisp to /wisp/fleet-1/ and send stream through SOCKS5 mock
	const ws1 = await openWs(`ws://127.0.0.1:${PORT}/wisp/fleet-1/`);
	await ws1.next(); // stream 0 credit
	ws1.send(connectPacket(1, "via-socks.test", 8080));
	ws1.send(packet(0x02, 1, Buffer.from("device-one-payload")));
	const d1 = await ws1.next((m) => m[0] === 0x02 && m.readUInt32LE(1) === 1);
	assert.equal(d1.subarray(5).toString(), "device-one-payload");
	assert.equal(socksAuth.seen.at(-1).host, "via-socks.test");
	assert.equal(socksAuth.seen.at(-1).atyp, 0x03);

	// 4. rotate-ip hot-swaps proxy to HTTP CONNECT and closes active Wisp socket immediately
	const newProxy = `http://bob:pw%3A123@127.0.0.1:${httpAuth.port}`;
	res = await fetch(`${ORIGIN}/api/devices/fleet-1/rotate-ip`, {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ proxy: newProxy }),
	});
	assert.equal(res.status, 200);
	const rotBody = await res.json();
	assert.equal(rotBody.ok, true);
	assert.equal(rotBody.device.proxy, newProxy);
	assert.equal(rotBody.closedSockets, 1);

	await Promise.race([
		ws1.closedPromise,
		new Promise((_, rej) => setTimeout(() => rej(new Error("ws1 did not close on rotate-ip")), 2000)),
	]);

	// 5. Reconnecting to /wisp/fleet-1/ now routes through the new HTTP CONNECT proxy
	const ws2 = await openWs(`ws://127.0.0.1:${PORT}/wisp/fleet-1/`);
	await ws2.next();
	ws2.send(connectPacket(1, "via-http.test", 8443));
	ws2.send(packet(0x02, 1, Buffer.from("after-rotate")));
	const d2 = await ws2.next((m) => m[0] === 0x02 && m.readUInt32LE(1) === 1);
	assert.equal(d2.subarray(5).toString(), "after-rotate");
	assert.equal(httpAuth.seen.at(-1).target, "via-http.test:8443");
	ws2.close();

	// 6. Strict kill-switch device on /wisp/<id>/ with dead proxy returns 0x48 BLOCKED
	const deadPort = await new Promise((resolve) => {
		const s = net.createServer();
		s.listen(0, "127.0.0.1", () => {
			const p = s.address().port;
			s.close(() => resolve(p));
		});
	});
	await fetch(`${ORIGIN}/api/devices`, {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ id: "strict-dead", proxy: `socks5://127.0.0.1:${deadPort}`, strictProxy: true }),
	});
	const wsDead = await openWs(`ws://127.0.0.1:${PORT}/wisp/strict-dead/`);
	await wsDead.next();
	wsDead.send(connectPacket(9, "blocked-device.test", ECHO_PORT));
	const deadClose = await wsDead.next((m) => m[0] === 0x04 && m.readUInt32LE(1) === 9);
	assert.equal(deadClose[5], 0x48);
	wsDead.close();

	// 7. Delete device
	res = await fetch(`${ORIGIN}/api/devices/strict-dead`, { method: "DELETE" });
	assert.equal(res.status, 200);
	assert.equal((await res.json()).deleted, true);

	// 8. /fleet and /fleet.html serve with COOP/COEP/CORP isolation headers
	const fleetFileExists = existsSync(path.resolve("local/fleet.html"));
	for (const p of ["/fleet", "/fleet.html"]) {
		const fr = await fetch(`${ORIGIN}${p}`);
		assert.equal(fr.status, fleetFileExists ? 200 : 404);
		assert.equal(fr.headers.get("cross-origin-opener-policy"), "same-origin");
		assert.equal(fr.headers.get("cross-origin-embedder-policy"), "require-corp");
		assert.equal(fr.headers.get("cross-origin-resource-policy"), "same-origin");
	}

	// 9. *.localhost:<port> subdomain isolation works on /wisp/<id>/ while external Host/Origin is refused 403
	const wsSub = await openWs(`ws://127.0.0.1:${PORT}/wisp/fleet-1/`, `http://fleet-1.localhost:${PORT}`, { host: `fleet-1.localhost:${PORT}` });
	await wsSub.next();
	wsSub.close();

	await assert.rejects(
		openWs(`ws://127.0.0.1:${PORT}/wisp/fleet-1/`, `http://evil.com:${PORT}`, { host: `evil.com:${PORT}` }),
	);
});
