import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
	plugins: [
		cloudflareTest({
			config: true,
			miniflare: {
				// Vitest renames the Worker; bind Tunnel to the test runner itself.
				durableObjects: {
					TUNNEL: { className: "Tunnel", useSQLite: true },
				},
				bindings: {
					TUNNEL_DOMAIN: "tunnel.test",
					TUNNEL_ALIASES: '{"alias.example.com":"magpie"}',
					TOKEN_SECRET: "test-secret-that-is-at-least-32-bytes-long",
					NAMED_TUNNEL_TOKEN: "test-named-tunnel-token",
				},
			},
		}),
	],
});
