// SPDX-License-Identifier: MIT
// Builds the local unkernel/web bundle (with our M1/M2/fleet changes) using the cached
// kernel, virgl, lineage, and android.erofs assets in local-data/, outputting local-data/site-opt/.
// Run: node local/build-local-site.mjs
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(HERE);
const DATA = path.join(ROOT, "local-data");
const STOCK_SITE = path.join(DATA, "site");
const OPT_SITE = path.join(DATA, "site-opt");
const UNKERNEL_WEB = path.join(ROOT, "unkernel", "web");
const VITE_BIN = path.join(UNKERNEL_WEB, "node_modules", "vite", "bin", "vite.js");

function findFirst(dir, re, msg) {
	const entries = existsSync(dir) ? readdirSync(dir) : [];
	const hit = entries.find((e) => re.test(e));
	if (!hit) throw new Error(`build-local-site: missing ${msg} in ${dir}`);
	return path.join(dir, hit);
}

if (!existsSync(VITE_BIN)) {
	throw new Error(`build-local-site: missing ${VITE_BIN} (run pnpm -C unkernel install)`);
}

const stockAssets = path.join(STOCK_SITE, "assets");
const baseKernel = findFirst(stockAssets, /^unkernel-(?!smp-)[A-Za-z0-9_-]+\.wasm$/, "base unkernel-*.wasm");
const virglDir = findFirst(stockAssets, /^virgl-[0-9a-f]+$/, "virgl-* directory");
const androidKernel = path.join(STOCK_SITE, "_android", "unkernel.wasm");
if (!existsSync(androidKernel)) throw new Error(`build-local-site: missing ${androidKernel}`);
const androidDistro = findFirst(DATA, /^android-[0-9a-f]{16}\.erofs$/, "android-<id>.erofs");
const distroName = path.basename(androidDistro);

const tmpDistros = path.join(DATA, ".build-distros");
rmSync(tmpDistros, { recursive: true, force: true });
mkdirSync(tmpDistros, { recursive: true });
// Minimal dummy image for pageSource() scanImages() so Vite does not copy a 983 MB image into .output/public/distros/.
writeFileSync(path.join(tmpDistros, "stub.erofs"), Buffer.alloc(64));

try {
	console.log("Building unkernel/web (KW_WASMDROID_LOCAL=1)...");
	execFileSync(process.execPath, [VITE_BIN, "build"], {
		cwd: UNKERNEL_WEB,
		stdio: "inherit",
		env: {
			...process.env,
			npm_config_update_notifier: "false",
			KW_WASMDROID_LOCAL: "1",
			KW_WISP: "ws://127.0.0.1:8497/wisp/",
			KW_TURNSTILE_SITE_KEY: "1x00000000000000000000AA",
			KW_TURNSTILE_TEST: "1",
			KW_KERNEL: baseKernel,
			KW_DISTROS: tmpDistros,
			KW_GL: virglDir,
			KW_VK: "0",
			KW_ANDROID_KERNEL: androidKernel,
			KW_ANDROID_DISTRO: androidDistro,
			KW_ANDROID_KERNEL_URL: "/_android/unkernel.wasm",
			KW_ANDROID_DISTRO_URL: `/files/distros/${distroName}`,
		},
	});
} finally {
	rmSync(tmpDistros, { recursive: true, force: true });
}

const pub = path.join(UNKERNEL_WEB, ".output", "public");
if (!existsSync(path.join(pub, "android.html"))) {
	throw new Error(`build-local-site: ${pub}/android.html was not emitted`);
}

const all = [];
(function walk(d) {
	for (const e of readdirSync(d, { withFileTypes: true })) {
		const f = path.join(d, e.name);
		if (e.isDirectory()) walk(f);
		else if (!/\.(br|gz|zst)$/.test(e.name)) all.push(path.relative(pub, f).replace(/\\/g, "/"));
	}
})(pub);

const byName = new Map();
for (const f of all) {
	const base = path.basename(f);
	if (!byName.has(base)) byName.set(base, []);
	byName.get(base).push(f);
}

const keep = new Set(["android.html"]);
const queue = ["android.html"];
while (queue.length) {
	const f = queue.pop();
	if (!/\.(html|js|mjs|css|json|webmanifest|svg|md)$/.test(f)) continue;
	const text = readFileSync(path.join(pub, f), "utf8");
	for (const m of text.matchAll(/[A-Za-z0-9_][A-Za-z0-9_.\-]*\.(?:js|mjs|css|wasm|png|json|webmanifest|svg|woff2?|ico|html|md|txt)\b/g)) {
		for (const hit of byName.get(m[0]) ?? []) {
			if (!keep.has(hit)) {
				keep.add(hit);
				queue.push(hit);
			}
		}
	}
}
for (const f of [...keep]) {
	if (/^distros\//.test(f)) keep.delete(f);
}

const nextSite = `${OPT_SITE}.new`;
rmSync(nextSite, { recursive: true, force: true });
mkdirSync(nextSite, { recursive: true });

for (const f of keep) {
	const to = path.join(nextSite, f === "android.html" ? "index.html" : f);
	mkdirSync(path.dirname(to), { recursive: true });
	cpSync(path.join(pub, f), to);
}

mkdirSync(path.join(nextSite, "_android"), { recursive: true });
cpSync(androidKernel, path.join(nextSite, "_android", "unkernel.wasm"));

const stockLineage = path.join(STOCK_SITE, "lineage");
if (existsSync(stockLineage)) {
	cpSync(stockLineage, path.join(nextSite, "lineage"), { recursive: true });
}

writeFileSync(
	path.join(nextSite, "_headers"),
	"/*\n  Cross-Origin-Opener-Policy: same-origin\n  Cross-Origin-Embedder-Policy: require-corp\n  Cross-Origin-Resource-Policy: cross-origin\n" +
		"/\n  Cache-Control: no-cache\n/index.html\n  Cache-Control: no-cache\n",
);

rmSync(OPT_SITE, { recursive: true, force: true });
renameSync(nextSite, OPT_SITE);
console.log(`Assembled ${keep.size} files + _android/unkernel.wasm + lineage/ into ${OPT_SITE}`);
