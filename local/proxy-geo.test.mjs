// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Aditya Salunkhe
// node --test local/proxy-geo.test.mjs: proxy-tunneled GeoIP resolver & 16-country telecom mapper.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { COUNTRY_TELECOM_MAP, geoProfileForCountry, lookupProxyGeo } from "./proxy-geo.mjs";

const cleanups = [];
after(async () => {
	for (const fn of cleanups.reverse()) {
		await fn().catch(() => {});
	}
});

function listenServer(server) {
	return new Promise((resolve) => {
		server.listen(0, "127.0.0.1", () => {
			cleanups.push(() => new Promise((r) => server.close(r)));
			resolve(server.address().port);
		});
	});
}

function startMockHttpConnectProxy() {
	const requests = [];
	const server = http.createServer((_req, res) => {
		res.writeHead(405).end();
	});
	server.on("connect", (req, clientSocket, head) => {
		requests.push(req.url);
		const [host, portStr] = req.url.split(":");
		const port = Number(portStr || 80);
		const upstream = net.connect({ host, port }, () => {
			clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
			if (head && head.length > 0) upstream.write(head);
			clientSocket.pipe(upstream);
			upstream.pipe(clientSocket);
		});
		upstream.on("error", () => {
			if (!clientSocket.destroyed) clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
		});
		clientSocket.on("error", () => upstream.destroy());
	});
	return { server, requests };
}

test("COUNTRY_TELECOM_MAP is frozen and covers all 16 countries", () => {
	assert.equal(Object.isFrozen(COUNTRY_TELECOM_MAP), true);
	const expectedCodes = [
		"US", "GB", "VN", "SG", "JP", "DE", "FR", "KR",
		"CA", "AU", "NL", "TH", "ID", "PH", "IN", "BR",
	];
	assert.deepEqual(Object.keys(COUNTRY_TELECOM_MAP).sort(), [...expectedCodes].sort());
	for (const code of expectedCodes) {
		const entry = COUNTRY_TELECOM_MAP[code];
		assert.ok(entry, `Missing entry for ${code}`);
		assert.equal(Object.isFrozen(entry), true, `Entry for ${code} should be frozen`);
		assert.match(entry.locale, /^[a-z]{2}-[A-Z]{2}$/);
		assert.ok(entry.carrier.length > 0);
		assert.match(entry.mccMnc, /^\d{5,6}$/);
	}
});

test("geoProfileForCountry maps US, VN, all 16 countries, unknown XX, and invalid inputs", () => {
	assert.deepEqual(geoProfileForCountry("US", " America/New_York "), {
		timezone: "America/New_York",
		countryIso: "us",
		locale: "en-US",
		carrier: "T-Mobile",
		mccMnc: "310260",
	});
	assert.deepEqual(geoProfileForCountry("vn", "Asia/Ho_Chi_Minh"), {
		timezone: "Asia/Ho_Chi_Minh",
		countryIso: "vn",
		locale: "vi-VN",
		carrier: "Viettel",
		mccMnc: "45204",
	});
	for (const [code, expected] of Object.entries(COUNTRY_TELECOM_MAP)) {
		const prof = geoProfileForCountry(code.toLowerCase(), "UTC");
		assert.deepEqual(prof, {
			timezone: "UTC",
			countryIso: code.toLowerCase(),
			locale: expected.locale,
			carrier: expected.carrier,
			mccMnc: expected.mccMnc,
		});
	}
	assert.deepEqual(geoProfileForCountry("XX", "Europe/Zurich"), {
		timezone: "Europe/Zurich",
		countryIso: "xx",
		locale: "en-US",
		carrier: "T-Mobile",
		mccMnc: "310260",
	});
	assert.deepEqual(geoProfileForCountry("", undefined), {
		timezone: "",
		countryIso: "us",
		locale: "en-US",
		carrier: "T-Mobile",
		mccMnc: "310260",
	});
	assert.deepEqual(geoProfileForCountry("USA", 123), {
		timezone: "",
		countryIso: "us",
		locale: "en-US",
		carrier: "T-Mobile",
		mccMnc: "310260",
	});
});

test("lookupProxyGeo tunnels ip-api.com Content-Length response through HTTP CONNECT proxy and resolves immediately", async () => {
	const { server: proxyServer, requests: proxyRequests } = startMockHttpConnectProxy();
	const proxyPort = await listenServer(proxyServer);

	// Use raw net.Server to send Connection: keep-alive without closing immediately,
	// verifying lookupProxyGeo resolves immediately upon receiving Content-Length bytes.
	const payload = JSON.stringify({
		status: "success",
		query: "203.0.113.45",
		countryCode: "VN",
		timezone: "Asia/Ho_Chi_Minh",
		city: "Ho Chi Minh City",
	});
	const geoServer = net.createServer((sock) => {
		sock.on("error", () => {});
		sock.once("data", () => {
			const headers = [
				"HTTP/1.1 200 OK",
				"Content-Type: application/json",
				`Content-Length: ${Buffer.byteLength(payload)}`,
				"Connection: keep-alive",
				"",
				"",
			].join("\r\n");
			sock.write(headers + payload);
			// Intentionally leave socket open until client destroys it.
		});
	});
	const geoPort = await listenServer(geoServer);

	const res = await lookupProxyGeo(`http://127.0.0.1:${proxyPort}`, {
		endpoints: [`http://127.0.0.1:${geoPort}/json/`],
		timeoutMs: 2000,
	});
	assert.equal(proxyRequests.length, 1);
	assert.equal(proxyRequests[0], `127.0.0.1:${geoPort}`);
	assert.deepEqual(res, {
		ok: true,
		ip: "203.0.113.45",
		countryCode: "VN",
		timezone: "Asia/Ho_Chi_Minh",
		city: "Ho Chi Minh City",
		suggested: {
			timezone: "Asia/Ho_Chi_Minh",
			countryIso: "vn",
			locale: "vi-VN",
			carrier: "Viettel",
			mccMnc: "45204",
		},
	});
});

test("lookupProxyGeo decodes Transfer-Encoding: chunked with extensions and normalizes ipwho.is schema", async () => {
	const { server: proxyServer } = startMockHttpConnectProxy();
	const proxyPort = await listenServer(proxyServer);

	const body = JSON.stringify({
		success: true,
		ip: "198.51.100.88",
		country_code: "jp",
		timezone: { id: "Asia/Tokyo" },
		city: "Tokyo",
	});
	const split = Math.floor(body.length / 2);
	const part1 = body.slice(0, split);
	const part2 = body.slice(split);

	const geoServer = net.createServer((sock) => {
		sock.on("error", () => {});
		sock.once("data", () => {
			const chunked = [
				"HTTP/1.1 200 OK",
				"Content-Type: application/json",
				"Transfer-Encoding: chunked",
				"",
				`${Buffer.byteLength(part1).toString(16)};ext=val`,
				part1,
				`${Buffer.byteLength(part2).toString(16)};another=123`,
				part2,
				"0;last=true",
				"",
				"",
			].join("\r\n");
			sock.write(chunked);
		});
	});
	const geoPort = await listenServer(geoServer);

	const res = await lookupProxyGeo(`http://127.0.0.1:${proxyPort}`, {
		endpoints: [`http://127.0.0.1:${geoPort}/`],
		timeoutMs: 2000,
	});
	assert.deepEqual(res, {
		ok: true,
		ip: "198.51.100.88",
		countryCode: "JP",
		timezone: "Asia/Tokyo",
		city: "Tokyo",
		suggested: {
			timezone: "Asia/Tokyo",
			countryIso: "jp",
			locale: "ja-JP",
			carrier: "NTT DOCOMO",
			mccMnc: "44010",
		},
	});
});

test("lookupProxyGeo enforces 64 KB body cap and falls back to next configured endpoint on endpoint failure", async () => {
	const { server: proxyServer } = startMockHttpConnectProxy();
	const proxyPort = await listenServer(proxyServer);

	const oversizedServer = net.createServer((sock) => {
		sock.on("error", () => {});
		sock.once("data", () => {
			const huge = "x".repeat(70_000);
			const raw = `HTTP/1.1 200 OK\r\nContent-Length: ${huge.length}\r\n\r\n${huge}`;
			sock.write(raw);
		});
	});
	const oversizedPort = await listenServer(oversizedServer);

	const failPayloadServer = http.createServer((_req, res) => {
		res.writeHead(200, { "content-type": "application/json" });
		res.end(JSON.stringify({ success: false, message: "rate limited" }));
	});
	const failPort = await listenServer(failPayloadServer);

	const okServer = http.createServer((_req, res) => {
		res.writeHead(200, { "content-type": "application/json" });
		res.end(JSON.stringify({
			status: "success",
			query: "192.0.2.10",
			countryCode: "DE",
			timezone: "Europe/Berlin",
			city: "Berlin",
		}));
	});
	const okPort = await listenServer(okServer);

	// 1. Oversized only -> fails with cap error
	const capRes = await lookupProxyGeo(`http://127.0.0.1:${proxyPort}`, {
		endpoints: [`http://127.0.0.1:${oversizedPort}/`],
		timeoutMs: 2000,
	});
	assert.equal(capRes.ok, false);
	assert.match(capRes.error, /64\s*KB|65536|limit|size|exceeded/i);

	// 2. Oversized + schema failure -> falls back to 3rd endpoint (still via proxy)
	const multiRes = await lookupProxyGeo(`http://127.0.0.1:${proxyPort}`, {
		endpoints: [
			`http://127.0.0.1:${oversizedPort}/`,
			`http://127.0.0.1:${failPort}/`,
			`http://127.0.0.1:${okPort}/`,
		],
		timeoutMs: 2000,
	});
	assert.equal(multiRes.ok, true);
	assert.equal(multiRes.countryCode, "DE");
	assert.equal(multiRes.suggested.carrier, "Telekom.de");
});

test("lookupProxyGeo enforces strictProxy when proxyUrl is empty without calling any endpoint", async () => {
	let hits = 0;
	const server = http.createServer((_req, res) => {
		hits++;
		res.writeHead(200).end("{}");
	});
	const port = await listenServer(server);

	const res = await lookupProxyGeo("", {
		strictProxy: true,
		endpoints: [`http://127.0.0.1:${port}/`],
	});
	assert.equal(res.ok, false);
	assert.match(res.error, /proxy/i);
	assert.equal(hits, 0);
});

test("lookupProxyGeo NEVER falls back to direct connection when dialImpl fails", async () => {
	let directHits = 0;
	const localServer = http.createServer((_req, res) => {
		directHits++;
		res.writeHead(200, { "content-type": "application/json" });
		res.end(JSON.stringify({
			status: "success",
			query: "1.2.3.4",
			countryCode: "US",
			timezone: "America/New_York",
			city: "New York",
		}));
	});
	const localPort = await listenServer(localServer);

	let dialCalls = 0;
	const failingDial = async () => {
		dialCalls++;
		throw new Error("ECONNREFUSED proxy down");
	};

	const res = await lookupProxyGeo("socks5://127.0.0.1:1", {
		dialImpl: failingDial,
		endpoints: [`http://127.0.0.1:${localPort}/`],
		timeoutMs: 1000,
	});
	assert.equal(res.ok, false);
	assert.match(res.error, /ECONNREFUSED|proxy down/i);
	assert.equal(dialCalls, 1);
	assert.equal(directHits, 0);
});

test("lookupProxyGeo allows direct net.connect only when proxyUrl is empty and strictProxy is false", async () => {
	const localServer = http.createServer((_req, res) => {
		res.writeHead(200, { "content-type": "application/json" });
		res.end(JSON.stringify({
			status: "success",
			query: "198.51.100.5",
			countryCode: "GB",
			timezone: "Europe/London",
			city: "London",
		}));
	});
	const localPort = await listenServer(localServer);

	const res = await lookupProxyGeo("", {
		strictProxy: false,
		endpoints: [`http://127.0.0.1:${localPort}/`],
		timeoutMs: 2000,
	});
	assert.equal(res.ok, true);
	assert.equal(res.countryCode, "GB");
	assert.equal(res.suggested.carrier, "Vodafone UK");
});

test("lookupProxyGeo tunnels through mock SOCKS5 proxy (ATYP=0x03) and rejects non-2xx / timeouts cleanly", async () => {
	const seenTargets = [];
	const socksServer = net.createServer((client) => {
		client.on("error", () => {});
		let buf = Buffer.alloc(0);
		let stage = "greeting";
		let upstream = null;
		const onData = (chunk) => {
			buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
			if (stage === "greeting") {
				if (buf.length < 3) return;
				buf = buf.subarray(2 + buf[1]);
				client.write(Buffer.from([0x05, 0x00]));
				stage = "request";
			}
			if (stage === "request") {
				if (buf.length < 5) return;
				const atyp = buf[3];
				assert.equal(atyp, 0x03);
				const hostLen = buf[4];
				if (buf.length < 7 + hostLen) return;
				const host = buf.subarray(5, 5 + hostLen).toString("utf8");
				const port = buf.readUInt16BE(5 + hostLen);
				buf = buf.subarray(7 + hostLen);
				seenTargets.push(`${host}:${port}`);
				client.off("data", onData);
				upstream = net.connect({ host, port }, () => {
					client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
					if (buf.length > 0) upstream.write(buf);
					client.pipe(upstream);
					upstream.pipe(client);
				});
				upstream.on("error", () => client.destroy());
			}
		};
		client.on("data", onData);
	});
	const socksPort = await listenServer(socksServer);

	const geoServer = http.createServer((req, res) => {
		if (req.url === "/err") {
			res.writeHead(503).end("Service Unavailable");
			return;
		}
		if (req.url === "/hang") {
			// intentionally never respond
			return;
		}
		res.writeHead(200, { "content-type": "application/json" });
		res.end(JSON.stringify({
			status: "success",
			query: "198.51.100.77",
			countryCode: "SG",
			timezone: "Asia/Singapore",
			city: "Singapore",
		}));
	});
	const geoPort = await listenServer(geoServer);

	const errRes = await lookupProxyGeo(`socks5://127.0.0.1:${socksPort}`, {
		endpoints: [`http://127.0.0.1:${geoPort}/err`],
		timeoutMs: 1000,
	});
	assert.equal(errRes.ok, false);
	assert.match(errRes.error, /HTTP 503/);

	const timeoutRes = await lookupProxyGeo(`socks5://127.0.0.1:${socksPort}`, {
		endpoints: [`http://127.0.0.1:${geoPort}/hang`],
		timeoutMs: 120,
	});
	assert.equal(timeoutRes.ok, false);
	assert.match(timeoutRes.error, /timed out/i);

	const okRes = await lookupProxyGeo(`socks5://127.0.0.1:${socksPort}`, {
		endpoints: [`http://127.0.0.1:${geoPort}/ok`],
		timeoutMs: 2000,
	});
	assert.equal(okRes.ok, true);
	assert.equal(okRes.countryCode, "SG");
	assert.equal(okRes.suggested.carrier, "Singtel");
	assert.equal(seenTargets.length, 3);
});

