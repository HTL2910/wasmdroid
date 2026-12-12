// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Aditya Salunkhe
// Zero-dependency SOCKS5 (ATYP=0x03 remote DNS + RFC 1929 auth) and HTTP CONNECT proxy dialer.
import net from "node:net";
import tls from "node:tls";

const DEFAULT_TIMEOUT_MS = 15_000;
const MAX_HTTP_HEADER = 16_384;

const SOCKS5_ERR_CODE = {
	0x01: "ECONNREFUSED", // general SOCKS server failure
	0x02: "EBLOCKED",     // connection not allowed by ruleset
	0x03: "ENETUNREACH",  // network unreachable
	0x04: "EHOSTUNREACH", // host unreachable
	0x05: "ECONNREFUSED", // connection refused
	0x06: "ETIMEDOUT",    // TTL expired
	0x07: "EPROTO",       // command not supported
	0x08: "EPROTO",       // address type not supported
};

function makeError(message, code) {
	const err = new Error(message);
	err.code = code;
	return err;
}

function parseProxy(proxyUrl) {
	if (typeof proxyUrl !== "string" || !proxyUrl) {
		throw makeError("Proxy URL is required", "EINVAL");
	}
	let url;
	try {
		url = new URL(proxyUrl);
	} catch {
		throw makeError(`Invalid proxy URL: ${proxyUrl}`, "EINVAL");
	}
	const proto = url.protocol;
	if (proto !== "socks5:" && proto !== "socks5h:" && proto !== "http:" && proto !== "https:") {
		throw makeError(`Unsupported proxy protocol: ${proto}`, "EINVAL");
	}
	const host = url.hostname.replace(/^\[|\]$/g, "");
	if (!host) throw makeError(`Missing proxy host in ${proxyUrl}`, "EINVAL");
	const defaultPort = proto === "https:" ? 443 : proto === "http:" ? 80 : 1080;
	const port = url.port ? Number(url.port) : defaultPort;
	if (!Number.isInteger(port) || port < 1 || port > 65535) {
		throw makeError(`Invalid proxy port in ${proxyUrl}`, "EINVAL");
	}
	const hasAuth = url.username !== "" || url.password !== "";
	const username = hasAuth ? decodeURIComponent(url.username) : "";
	const password = hasAuth ? decodeURIComponent(url.password) : "";
	return { proto, host, port, hasAuth, username, password };
}

function buildSocks5Connect(host, port) {
	const hostBuf = Buffer.from(host, "utf8");
	if (hostBuf.length === 0 || hostBuf.length > 255) {
		throw makeError(`Invalid SOCKS5 target host length: ${hostBuf.length}`, "EINVAL");
	}
	// Always use ATYP=0x03 (DOMAINNAME) so DNS resolves on the proxy with zero local DNS leak.
	const req = Buffer.allocUnsafe(7 + hostBuf.length);
	req[0] = 0x05; // VER
	req[1] = 0x01; // CMD = CONNECT
	req[2] = 0x00; // RSV
	req[3] = 0x03; // ATYP = DOMAINNAME
	req[4] = hostBuf.length;
	hostBuf.copy(req, 5);
	req.writeUInt16BE(port, 5 + hostBuf.length);
	return req;
}

/**
 * Dials `host:port` through `proxyUrl` (`socks5://`, `socks5h://`, `http://`, or `https://`).
 * Resolves with a connected, paused-then-unshifted `net.Socket` ready for stream I/O.
 */
export function dialViaProxy(proxyUrl, host, port, opts = {}) {
	return new Promise((resolve, reject) => {
		let proxy;
		try {
			proxy = parseProxy(proxyUrl);
		} catch (err) {
			return reject(err);
		}
		if (typeof host !== "string" || !host || Buffer.byteLength(host) > 255) {
			return reject(makeError(`Invalid target host: ${JSON.stringify(host)}`, "EINVAL"));
		}
		if (!Number.isInteger(port) || port < 1 || port > 65535) {
			return reject(makeError(`Invalid target port: ${JSON.stringify(port)}`, "EINVAL"));
		}

		const timeoutMs = opts.timeoutMs ?? opts.timeout ?? DEFAULT_TIMEOUT_MS;
		const isHttps = proxy.proto === "https:";
		const isSocks = proxy.proto === "socks5:" || proxy.proto === "socks5h:";
		const socket = isHttps
			? tls.connect({
				host: proxy.host,
				port: proxy.port,
				servername: opts.servername ?? proxy.host,
				rejectUnauthorized: opts.rejectUnauthorized ?? true,
			})
			: net.connect({ host: proxy.host, port: proxy.port });
		socket.setNoDelay(true);

		let settled = false;
		let buf = Buffer.alloc(0);
		let state = isSocks ? "method" : "http";

		const timer = setTimeout(() => {
			fail(makeError(`Proxy handshake timed out after ${timeoutMs}ms`, "ETIMEDOUT"));
		}, timeoutMs);
		timer.unref?.();

		const cleanup = () => {
			clearTimeout(timer);
			socket.off("data", onData);
			socket.off("error", onError);
			socket.off("close", onClose);
			socket.off("end", onEnd);
			socket.off("connect", onConnect);
			socket.off("secureConnect", onConnect);
		};

		const fail = (err) => {
			if (settled) return;
			settled = true;
			cleanup();
			socket.destroy();
			reject(err);
		};

		const succeed = (extra) => {
			if (settled) return;
			settled = true;
			// Pause before detaching `data` and unshifting trailing payload so bytes aren't dropped before caller attaches listeners.
			socket.pause();
			cleanup();
			if (extra && extra.length > 0) socket.unshift(extra);
			// Auto-resume once the caller registers its first 'data' listener (since pause() sets flowing=false).
			const onNewListener = (ev) => {
				if (ev === "data") {
					socket.off("newListener", onNewListener);
					queueMicrotask(() => {
						if (!socket.destroyed) socket.resume();
					});
				} else if (ev === "readable") {
					socket.off("newListener", onNewListener);
				}
			};
			socket.on("newListener", onNewListener);
			socket.once("close", () => socket.off("newListener", onNewListener));
			resolve(socket);
		};

		const onError = (err) => fail(err);
		const onClose = () => fail(makeError("Proxy socket closed before tunnel established", "ECONNRESET"));
		const onEnd = () => fail(makeError("Proxy socket ended before tunnel established", "ECONNRESET"));

		const sendConnect = () => {
			if (isSocks) {
				try {
					socket.write(buildSocks5Connect(host, port));
				} catch (err) {
					return fail(err);
				}
				state = "reply";
				return;
			}
			const authority = host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
			const lines = [
				`CONNECT ${authority} HTTP/1.1`,
				`Host: ${authority}`,
				"Proxy-Connection: Keep-Alive",
			];
			if (proxy.hasAuth) {
				const token = Buffer.from(`${proxy.username}:${proxy.password}`, "utf8").toString("base64");
				lines.push(`Proxy-Authorization: Basic ${token}`);
			}
			lines.push("", "");
			socket.write(lines.join("\r\n"));
		};

		const stepSocks = () => {
			for (;;) {
				if (state === "method") {
					if (buf.length < 2) return;
					const ver = buf[0];
					const method = buf[1];
					if (ver !== 0x05) return fail(makeError(`Invalid SOCKS5 version: ${ver}`, "EPROTO"));
					buf = buf.subarray(2);
					if (method === 0x02) {
						if (!proxy.hasAuth) return fail(makeError("SOCKS5 proxy requires credentials", "EACCES"));
						const userBuf = Buffer.from(proxy.username, "utf8");
						const passBuf = Buffer.from(proxy.password, "utf8");
						if (userBuf.length > 255 || passBuf.length > 255) {
							return fail(makeError("SOCKS5 credentials exceed 255 bytes", "EINVAL"));
						}
						const authReq = Buffer.allocUnsafe(3 + userBuf.length + passBuf.length);
						authReq[0] = 0x01;
						authReq[1] = userBuf.length;
						userBuf.copy(authReq, 2);
						authReq[2 + userBuf.length] = passBuf.length;
						passBuf.copy(authReq, 3 + userBuf.length);
						socket.write(authReq);
						state = "auth";
						continue;
					}
					if (method !== 0x00) {
						return fail(makeError(`SOCKS5 authentication method rejected: 0x${method.toString(16)}`, "EACCES"));
					}
					sendConnect();
					continue;
				}
				if (state === "auth") {
					if (buf.length < 2) return;
					const ver = buf[0];
					const status = buf[1];
					if (ver !== 0x01 || status !== 0x00) {
						return fail(makeError(`SOCKS5 authentication failed (status=${status})`, "EACCES"));
					}
					buf = buf.subarray(2);
					sendConnect();
					continue;
				}
				if (state === "reply") {
					if (buf.length < 4) return;
					if (buf[0] !== 0x05) return fail(makeError(`Invalid SOCKS5 reply version: ${buf[0]}`, "EPROTO"));
					const rep = buf[1];
					const atyp = buf[3];
					let needed;
					if (atyp === 0x01) needed = 10;
					else if (atyp === 0x04) needed = 22;
					else if (atyp === 0x03) {
						if (buf.length < 5) return;
						needed = 7 + buf[4];
					} else {
						return fail(makeError(`Unsupported SOCKS5 reply ATYP: ${atyp}`, "EPROTO"));
					}
					if (buf.length < needed) return;
					if (rep !== 0x00) {
						const code = SOCKS5_ERR_CODE[rep] ?? "ECONNREFUSED";
						return fail(makeError(`SOCKS5 CONNECT failed with reply 0x${rep.toString(16)}`, code));
					}
					const extra = buf.subarray(needed);
					buf = Buffer.alloc(0);
					return succeed(extra);
				}
				return;
			}
		};

		const stepHttp = () => {
			if (buf.length > MAX_HTTP_HEADER) {
				return fail(makeError("HTTP proxy CONNECT response exceeded header limit", "EPROTO"));
			}
			const idx = buf.indexOf("\r\n\r\n");
			if (idx < 0) return;
			const headText = buf.subarray(0, idx).toString("latin1");
			const statusLine = headText.split("\r\n", 1)[0] ?? "";
			const m = /^HTTP\/1\.[01]\s+(\d{3})(?:\s+(.*))?$/i.exec(statusLine);
			if (!m) return fail(makeError(`Malformed HTTP proxy response: ${statusLine}`, "EPROTO"));
			const status = Number(m[1]);
			if (status !== 200) {
				const code = status === 407 || status === 401 || status === 403
					? "EACCES"
					: (status === 408 || status === 504 ? "ETIMEDOUT" : "ECONNREFUSED");
				return fail(makeError(`HTTP CONNECT failed: ${statusLine}`, code));
			}
			const extra = buf.subarray(idx + 4);
			buf = Buffer.alloc(0);
			return succeed(extra);
		};

		const onData = (chunk) => {
			if (settled) return;
			buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
			if (isSocks) stepSocks();
			else stepHttp();
		};

		const onConnect = () => {
			if (settled) return;
			if (isSocks) {
				const greeting = proxy.hasAuth
					? Buffer.from([0x05, 0x02, 0x00, 0x02])
					: Buffer.from([0x05, 0x01, 0x00]);
				socket.write(greeting);
			} else {
				sendConnect();
			}
		};

		socket.on("data", onData);
		socket.on("error", onError);
		socket.on("close", onClose);
		socket.on("end", onEnd);
		socket.once(isHttps ? "secureConnect" : "connect", onConnect);
	});
}
