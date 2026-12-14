// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Aditya Salunkhe
// Zero-dependency proxy-tunneled GeoIP resolver and 16-country telecom/locale mapper.
import net from "node:net";
import tls from "node:tls";
import { dialViaProxy } from "./proxy-dialer.mjs";

const DEFAULT_TIMEOUT_MS = 10_000;
const MAX_HEADER_BYTES = 16_384;
const MAX_BODY_BYTES = 65_536;

export const DEFAULT_GEO_ENDPOINTS = Object.freeze([
	"http://ip-api.com/json/?fields=status,message,countryCode,timezone,city,query",
	"https://ipwho.is/",
]);

export const COUNTRY_TELECOM_MAP = Object.freeze({
	US: Object.freeze({ locale: "en-US", carrier: "T-Mobile", mccMnc: "310260" }),
	GB: Object.freeze({ locale: "en-GB", carrier: "Vodafone UK", mccMnc: "23415" }),
	VN: Object.freeze({ locale: "vi-VN", carrier: "Viettel", mccMnc: "45204" }),
	SG: Object.freeze({ locale: "en-SG", carrier: "Singtel", mccMnc: "52501" }),
	JP: Object.freeze({ locale: "ja-JP", carrier: "NTT DOCOMO", mccMnc: "44010" }),
	DE: Object.freeze({ locale: "de-DE", carrier: "Telekom.de", mccMnc: "26201" }),
	FR: Object.freeze({ locale: "fr-FR", carrier: "Orange F", mccMnc: "20801" }),
	KR: Object.freeze({ locale: "ko-KR", carrier: "SKTelecom", mccMnc: "45005" }),
	CA: Object.freeze({ locale: "en-CA", carrier: "Rogers", mccMnc: "302720" }),
	AU: Object.freeze({ locale: "en-AU", carrier: "Telstra", mccMnc: "50501" }),
	NL: Object.freeze({ locale: "nl-NL", carrier: "KPN", mccMnc: "20408" }),
	TH: Object.freeze({ locale: "th-TH", carrier: "AIS", mccMnc: "52001" }),
	ID: Object.freeze({ locale: "id-ID", carrier: "Telkomsel", mccMnc: "51010" }),
	PH: Object.freeze({ locale: "en-PH", carrier: "Globe", mccMnc: "51502" }),
	IN: Object.freeze({ locale: "en-IN", carrier: "Jio", mccMnc: "405840" }),
	BR: Object.freeze({ locale: "pt-BR", carrier: "Vivo", mccMnc: "72406" }),
});

const DEFAULT_TELECOM = COUNTRY_TELECOM_MAP.US;

export function geoProfileForCountry(countryCode, timezone = "") {
	const raw = typeof countryCode === "string" ? countryCode.trim() : "";
	const validIso = /^[a-z]{2}$/i.test(raw);
	const upper = validIso ? raw.toUpperCase() : "US";
	const countryIso = validIso ? raw.toLowerCase() : "us";
	const telecom = COUNTRY_TELECOM_MAP[upper] ?? DEFAULT_TELECOM;
	return {
		timezone: typeof timezone === "string" ? timezone.trim() : "",
		countryIso,
		locale: telecom.locale,
		carrier: telecom.carrier,
		mccMnc: telecom.mccMnc,
	};
}

function parseHeaders(headerText) {
	const lines = headerText.split("\r\n");
	const statusLine = lines[0] ?? "";
	const m = /^HTTP\/1\.[01]\s+(\d{3})(?:\s+(.*))?$/i.exec(statusLine);
	if (!m) {
		throw new Error(`Malformed HTTP response: ${statusLine}`);
	}
	const status = Number(m[1]);
	const headers = Object.create(null);
	for (let i = 1; i < lines.length; i++) {
		const line = lines[i];
		const colon = line.indexOf(":");
		if (colon <= 0) continue;
		const key = line.slice(0, colon).trim().toLowerCase();
		const val = line.slice(colon + 1).trim();
		headers[key] = headers[key] !== undefined ? `${headers[key]}, ${val}` : val;
	}
	return { status, statusLine, headers };
}

function connectDirect(host, port, timeoutMs) {
	return new Promise((resolve, reject) => {
		const socket = net.connect({ host, port });
		socket.setNoDelay(true);
		let settled = false;

		const timer = setTimeout(() => {
			if (settled) return;
			settled = true;
			cleanup();
			socket.destroy();
			reject(new Error(`Direct connect timed out after ${timeoutMs}ms`));
		}, timeoutMs);
		timer.unref?.();

		const cleanup = () => {
			clearTimeout(timer);
			socket.off("connect", onConnect);
			socket.off("error", onError);
			socket.off("close", onClose);
		};

		const onConnect = () => {
			if (settled) return;
			settled = true;
			cleanup();
			resolve(socket);
		};

		const onError = (err) => {
			if (settled) return;
			settled = true;
			cleanup();
			socket.destroy();
			reject(err);
		};

		const onClose = () => {
			if (settled) return;
			settled = true;
			cleanup();
			socket.destroy();
			reject(new Error("Direct socket closed before connecting"));
		};

		socket.on("connect", onConnect);
		socket.on("error", onError);
		socket.on("close", onClose);
	});
}

async function httpGetViaSocket(proxyUrl, urlObj, { timeoutMs, dialImpl, strictProxy }) {
	const isHttps = urlObj.protocol === "https:";
	const isHttp = urlObj.protocol === "http:";
	if (!isHttps && !isHttp) {
		throw new Error(`Unsupported GeoIP endpoint protocol: ${urlObj.protocol}`);
	}
	const port = urlObj.port ? Number(urlObj.port) : (isHttps ? 443 : 80);
	const deadline = Date.now() + timeoutMs;

	let rawSocket;
	if (proxyUrl) {
		rawSocket = await dialImpl(proxyUrl, urlObj.hostname, port, { timeoutMs });
	} else {
		if (strictProxy) {
			throw new Error("Strict Kill-Switch requires a proxy URL");
		}
		rawSocket = await connectDirect(urlObj.hostname, port, timeoutMs);
	}

	const remainingMs = Math.max(1, deadline - Date.now());
	return new Promise((resolve, reject) => {
		let tlsSocket = null;
		let activeStream = rawSocket;
		let settled = false;
		let headParsed = false;
		let rawBuf = Buffer.alloc(0);

		let isChunked = false;
		let contentLength = null;
		let bodyChunks = [];
		let bodyBytes = 0;

		const destroyAll = () => {
			if (tlsSocket && !tlsSocket.destroyed) tlsSocket.destroy();
			if (rawSocket && !rawSocket.destroyed) rawSocket.destroy();
		};

		const cleanup = () => {
			clearTimeout(timer);
			rawSocket.off("error", onError);
			if (tlsSocket) {
				tlsSocket.off("secureConnect", onReady);
				tlsSocket.off("data", onData);
				tlsSocket.off("end", onEnd);
				tlsSocket.off("close", onClose);
				tlsSocket.off("error", onError);
			} else {
				rawSocket.off("data", onData);
				rawSocket.off("end", onEnd);
				rawSocket.off("close", onClose);
			}
		};

		const fail = (err) => {
			if (settled) return;
			settled = true;
			cleanup();
			destroyAll();
			reject(err);
		};

		const finish = (buf) => {
			if (settled) return;
			settled = true;
			cleanup();
			destroyAll();
			try {
				resolve(JSON.parse(buf.toString("utf8")));
			} catch (err) {
				reject(new Error(`Invalid GeoIP JSON response: ${err.message}`));
			}
		};

		const timer = setTimeout(() => {
			fail(new Error(`GeoIP request timed out after ${timeoutMs}ms`));
		}, remainingMs);
		timer.unref?.();

		const processChunked = () => {
			let pos = 0;
			while (pos < rawBuf.length) {
				const crlf = rawBuf.indexOf("\r\n", pos);
				if (crlf < 0) {
					if (rawBuf.length - pos > MAX_HEADER_BYTES) {
						return fail(new Error("Chunk header exceeded size limit"));
					}
					break;
				}
				const sizeLine = rawBuf.subarray(pos, crlf).toString("latin1");
				const semi = sizeLine.indexOf(";");
				const hexPart = (semi >= 0 ? sizeLine.slice(0, semi) : sizeLine).trim();
				if (!/^[0-9a-f]+$/i.test(hexPart)) {
					return fail(new Error(`Malformed chunk size: ${sizeLine}`));
				}
				const chunkSize = Number.parseInt(hexPart, 16);
				if (chunkSize === 0) {
					const afterZero = crlf + 2;
					if (rawBuf.length < afterZero + 2) break;
					if (rawBuf[afterZero] === 0x0d && rawBuf[afterZero + 1] === 0x0a) {
						rawBuf = Buffer.alloc(0);
						return finish(Buffer.concat(bodyChunks, bodyBytes));
					}
					const trailerEnd = rawBuf.indexOf("\r\n\r\n", afterZero);
					if (trailerEnd < 0) {
						if (rawBuf.length - afterZero > MAX_HEADER_BYTES) {
							return fail(new Error("Chunked trailer exceeded size limit"));
						}
						break;
					}
					rawBuf = Buffer.alloc(0);
					return finish(Buffer.concat(bodyChunks, bodyBytes));
				}
				if (bodyBytes + chunkSize > MAX_BODY_BYTES) {
					return fail(new Error(`GeoIP response exceeded ${MAX_BODY_BYTES} byte limit`));
				}
				const dataStart = crlf + 2;
				const dataEnd = dataStart + chunkSize;
				if (rawBuf.length < dataEnd + 2) break;
				if (rawBuf[dataEnd] !== 0x0d || rawBuf[dataEnd + 1] !== 0x0a) {
					return fail(new Error("Malformed chunk terminator"));
				}
				bodyChunks.push(rawBuf.subarray(dataStart, dataEnd));
				bodyBytes += chunkSize;
				pos = dataEnd + 2;
			}
			if (pos > 0) {
				rawBuf = rawBuf.subarray(pos);
			}
		};

		const processBody = () => {
			if (isChunked) {
				processChunked();
				return;
			}
			if (contentLength !== null) {
				if (rawBuf.length > MAX_BODY_BYTES) {
					return fail(new Error(`GeoIP response exceeded ${MAX_BODY_BYTES} byte limit`));
				}
				if (rawBuf.length >= contentLength) {
					const body = rawBuf.subarray(0, contentLength);
					rawBuf = Buffer.alloc(0);
					return finish(body);
				}
				return;
			}
			if (rawBuf.length > MAX_BODY_BYTES) {
				return fail(new Error(`GeoIP response exceeded ${MAX_BODY_BYTES} byte limit`));
			}
		};

		const onData = (chunk) => {
			if (settled) return;
			rawBuf = rawBuf.length ? Buffer.concat([rawBuf, chunk]) : chunk;

			if (!headParsed) {
				const headerEnd = rawBuf.indexOf("\r\n\r\n");
				if (headerEnd < 0) {
					if (rawBuf.length > MAX_HEADER_BYTES) {
						return fail(new Error("HTTP response headers exceeded limit"));
					}
					return;
				}
				const headerText = rawBuf.subarray(0, headerEnd).toString("latin1");
				rawBuf = rawBuf.subarray(headerEnd + 4);
				headParsed = true;

				let parsed;
				try {
					parsed = parseHeaders(headerText);
				} catch (err) {
					return fail(err);
				}
				if (parsed.status < 200 || parsed.status >= 300) {
					return fail(new Error(`HTTP ${parsed.status} from GeoIP endpoint: ${parsed.statusLine}`));
				}
				const te = parsed.headers["transfer-encoding"] ?? "";
				isChunked = /\bchunked\b/i.test(te);
				if (!isChunked && parsed.headers["content-length"] !== undefined) {
					const clStr = parsed.headers["content-length"].split(",")[0].trim();
					if (!/^\d+$/.test(clStr)) {
						return fail(new Error(`Invalid Content-Length: ${clStr}`));
					}
					contentLength = Number(clStr);
					if (contentLength > MAX_BODY_BYTES) {
						return fail(new Error(`GeoIP response exceeded ${MAX_BODY_BYTES} byte limit`));
					}
				}
			}

			processBody();
		};

		const onEnd = () => {
			if (settled) return;
			if (!headParsed) {
				return fail(new Error("GeoIP socket ended before HTTP headers arrived"));
			}
			if (isChunked) {
				return fail(new Error("GeoIP chunked response truncated before terminator"));
			}
			if (contentLength !== null) {
				if (rawBuf.length >= contentLength) {
					return finish(rawBuf.subarray(0, contentLength));
				}
				return fail(new Error("GeoIP response truncated before Content-Length"));
			}
			return finish(rawBuf);
		};

		const onClose = () => {
			if (settled) return;
			onEnd();
		};

		const onError = (err) => fail(err);

		const onReady = () => {
			if (settled) return;
			const reqPath = `${urlObj.pathname || "/"}${urlObj.search || ""}`;
			const req = [
				`GET ${reqPath} HTTP/1.1`,
				`Host: ${urlObj.host}`,
				"Accept: application/json",
				"Connection: close",
				"",
				"",
			].join("\r\n");
			activeStream.write(req);
		};

		rawSocket.on("error", onError);
		if (isHttps) {
			tlsSocket = tls.connect({
				socket: rawSocket,
				servername: urlObj.hostname,
			});
			activeStream = tlsSocket;
			tlsSocket.on("data", onData);
			tlsSocket.on("end", onEnd);
			tlsSocket.on("close", onClose);
			tlsSocket.on("error", onError);
			tlsSocket.once("secureConnect", onReady);
		} else {
			rawSocket.on("data", onData);
			rawSocket.on("end", onEnd);
			rawSocket.on("close", onClose);
			onReady();
		}
	});
}

export async function lookupProxyGeo(proxyUrl, opts = {}) {
	try {
		const normalizedProxy = typeof proxyUrl === "string" ? proxyUrl.trim() : "";
		const strictProxy = Boolean(opts.strictProxy);
		const timeoutMs = Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0
			? opts.timeoutMs
			: DEFAULT_TIMEOUT_MS;
		const dialImpl = opts.dialImpl ?? dialViaProxy;
		const endpoints = Array.isArray(opts.endpoints) && opts.endpoints.length > 0
			? opts.endpoints
			: DEFAULT_GEO_ENDPOINTS;

		if (!normalizedProxy && strictProxy) {
			return { ok: false, error: "Strict Kill-Switch requires a proxy URL" };
		}

		let lastError = "GeoIP lookup failed";
		for (const endpoint of endpoints) {
			let urlObj;
			try {
				urlObj = new URL(endpoint);
			} catch {
				lastError = `Invalid GeoIP endpoint URL: ${endpoint}`;
				continue;
			}
			try {
				const data = await httpGetViaSocket(normalizedProxy, urlObj, {
					timeoutMs,
					dialImpl,
					strictProxy,
				});
				if (!data || typeof data !== "object") {
					lastError = "Invalid GeoIP JSON payload";
					continue;
				}
				if (data.status === "fail" || data.success === false) {
					lastError = String(data.message || "GeoIP endpoint returned failure");
					continue;
				}
				const ip = String(data.ip ?? data.query ?? "").trim();
				const countryCode = String(data.countryCode ?? data.country_code ?? "").trim().toUpperCase();
				const timezone = (typeof data.timezone === "string"
					? data.timezone
					: data.timezone && typeof data.timezone.id === "string"
						? data.timezone.id
						: "").trim();
				const city = String(data.city ?? "").trim();
				if (!ip || !countryCode) {
					lastError = "Incomplete GeoIP response";
					continue;
				}
				return {
					ok: true,
					ip,
					countryCode,
					timezone,
					city,
					suggested: geoProfileForCountry(countryCode, timezone),
				};
			} catch (err) {
				lastError = err?.message || String(err);
			}
		}
		return { ok: false, error: lastError };
	} catch (err) {
		return { ok: false, error: err?.message || String(err) };
	}
}
