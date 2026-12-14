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
