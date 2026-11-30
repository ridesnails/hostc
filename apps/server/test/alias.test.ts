import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";

import { tunnelIdFromAlias } from "../src/index.ts";
import { API, PROTOCOL } from "./helpers.ts";

describe("tunnelIdFromAlias", () => {
	it("maps an exact host to its tunnel, case-insensitively", () => {
		const aliases = '{"alias.example.com":"magpie"}';
		expect(tunnelIdFromAlias("alias.example.com", aliases)).toBe("magpie");
		expect(tunnelIdFromAlias("ALIAS.EXAMPLE.COM", aliases)).toBe("magpie");
	});

	it("returns undefined for unknown hosts and unusable mappings", () => {
		const aliases = '{"alias.example.com":"magpie"}';
		expect(tunnelIdFromAlias("other.example.com", aliases)).toBeUndefined();
		expect(tunnelIdFromAlias("alias.example.com", "not json")).toBeUndefined();
		expect(tunnelIdFromAlias("alias.example.com", '["alias.example.com"]')).toBeUndefined();
		expect(tunnelIdFromAlias("alias.example.com", '{"alias.example.com":"not a name!"}')).toBeUndefined();
		expect(tunnelIdFromAlias("alias.example.com", undefined)).toBeUndefined();
	});
});

describe("alias routing", () => {
	it("routes an aliased host to its tunnel instead of 404", async () => {
		const created = await SELF.fetch(`${API}/api/tunnels`, {
			method: "POST",
			headers: { ...PROTOCOL, authorization: "Bearer test-named-tunnel-token", "cf-connecting-ip": "203.0.113.9" },
			body: JSON.stringify({ name: "magpie" }),
		});
		expect(created.status).toBe(201);

		const offline = await SELF.fetch("https://alias.example.com/");
		expect(offline.status).toBe(502);
		expect(await offline.json()).toMatchObject({ error: "Tunnel offline" });
	});

	it("still 404s for hosts with no alias", async () => {
		const foreign = await SELF.fetch("https://other.example.com/");
		expect(foreign.status).toBe(404);
		expect(await foreign.json()).toMatchObject({ error: "Not found" });
	});
});
