import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

test("fleet.html enables sync emit on all synced devices, handshakes ready, and guards focus switches", () => {
	const html = readFileSync(new URL("./fleet.html", import.meta.url), "utf8");

	assert.ok(html.includes('p.set("parent", location.origin);'), "buildPhoneUrl missing parent origin param");
	assert.ok(html.includes("emit: syncMode === \"sync\" && syncedIds.has(dev.id),"), "syncRoles must emit for all synced devices");
	assert.equal(html.includes("emit: syncMode === \"sync\" && dev.id === focusedId"), false);
	assert.ok(html.includes('d.type === "wasmdroid:ready"'), "message listener must handle wasmdroid:ready");
	assert.ok(
		html.includes('if (focusedId !== sourceId && d.event?.action !== "releaseAll") focusDevice(sourceId);'),
		"message listener must ignore releaseAll when auto-focusing source device"
	);
});

test("fleet.html wires Match Geo, Match All Geo, and Deep Audit score badges", () => {
	const html = readFileSync(new URL("./fleet.html", import.meta.url), "utf8");

	assert.ok(html.includes("wasmdroid:antidetect-audit"), "fleet.html missing wasmdroid:antidetect-audit");
	assert.ok(
		html.includes("/api/devices/${encodeURIComponent(id)}/audit-score"),
		"fleet.html missing /api/devices/:id/audit-score call"
	);
	assert.ok(
		html.includes("/api/devices/${encodeURIComponent(id)}/sync-geo"),
		"fleet.html missing /api/devices/:id/sync-geo call"
	);
	assert.ok(html.includes("data-audit-pill"), "fleet.html missing data-audit-pill badge");
	assert.ok(html.includes('data-action="sync-geo"'), "fleet.html missing per-card sync-geo button");
	assert.ok(html.includes("btn-bc-sync-geo"), "fleet.html missing btn-bc-sync-geo broadcast button");
	assert.ok(html.includes(".pill.audit-pass"), "fleet.html missing .pill.audit-pass style");
	assert.ok(html.includes(".pill.audit-warn"), "fleet.html missing .pill.audit-warn style");
	assert.ok(html.includes(".pill.audit-fail"), "fleet.html missing .pill.audit-fail style");
});
