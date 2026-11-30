import {
	API_TUNNELS_PATH,
	type CreateTunnelResponse,
	isTunnelId,
	isTunnelLabel,
	isTunnelName,
	isTunnelPrefix,
	PROTOCOL_HEADER,
	PROTOCOL_VERSION,
	tunnelIdFromLabel,
} from "@hostc/protocol";

import { resolveTunnelLimits } from "./limits.ts";
import { locationHintFromCf } from "./location.ts";
import { errorResponse, pages } from "./pages.ts";
import { createTunnelId, signConnectToken, verifyConnectToken, verifyTunnelId } from "./token.ts";
import { CONNECT_URL, TUNNEL_MISSING_HEADER } from "./tunnel.ts";

export { Tunnel } from "./tunnel.ts";

/** Expired tunnel ids are never reused; caching their 404 keeps repeat visits off the Durable Object. */
const EXPIRED_CACHE_TTL_SECONDS = 3600;

export default {
	async fetch(request, env, ctx): Promise<Response> {
		const url = new URL(request.url);
		const fromHost = tunnelIdFromHost(url.host, env.TUNNEL_DOMAIN);
		const tunnelId = fromHost === undefined ? tunnelIdFromAlias(url.host, env.TUNNEL_ALIASES) : fromHost;
		if (tunnelId !== undefined) {
			return handleTunnelRequest(request, env, ctx, tunnelId);
		}

		if (url.pathname === "/api/health") {
			return Response.json({ ok: true });
		}
		if (url.pathname.startsWith(API_TUNNELS_PATH)) {
			// Checked before routing, so clients on any older protocol (including their old paths)
			// get the 426 they know how to show as "please upgrade".
			const mismatch = checkProtocol(request);
			if (mismatch) {
				return mismatch;
			}
		}
		if (url.pathname === API_TUNNELS_PATH) {
			return request.method === "POST" ? createTunnel(request, env, ctx, url) : jsonError(405, "Method not allowed");
		}
		const connect = url.pathname.match(/^\/api\/tunnels\/([^/]+)\/connect$/);
		if (connect?.[1]) {
			return connectTunnel(request, env, ctx, connect[1]);
		}
		return jsonError(404, "Not found");
	},
} satisfies ExportedHandler<Env>;

/**
 * `undefined` when the host is not under the tunnel domain,
 * `null` when it is but the label does not name a tunnel.
 */
export function tunnelIdFromHost(host: string, tunnelDomain: string): string | null | undefined {
	const suffix = `.${tunnelDomain.toLowerCase()}`;
	const normalized = host.toLowerCase();
	if (!normalized.endsWith(suffix)) {
		return undefined;
	}
	const label = normalized.slice(0, -suffix.length);
	// A known prefix (e.g. codex-) names the bare id; a bare label is the id itself.
	const id = tunnelIdFromLabel(label);
	if (id !== null) {
		return id;
	}
	// Otherwise the label is a claimed name — unless it ends in `-` + a 12-char
	// id, which is an unknown prefix in front of a random id (e.g. paypal-<id>)
	// and must not resolve. A name ending that way is indistinguishable from
	// that, so it is not treated as a name either.
	const dash = label.lastIndexOf("-");
	if (dash > 0 && isTunnelId(label.slice(dash + 1))) {
		return null;
	}
	return isTunnelLabel(label) ? label : null;
}

/**
 * Fork extension: exact-host aliases for hostnames outside the tunnel domain.
 * `TUNNEL_ALIASES` is a JSON object mapping a lowercase hostname to a tunnel
 * id or name, e.g. `{"magpie.example.com":"magpie"}`. This lets a tunnel also
 * answer on a first-level domain already covered by Universal SSL, which a
 * multi-level `<name>.<tunnel-domain>` hostname is not. Returns `undefined`
 * when the host has no alias or the mapping is unusable; never throws.
 */
export function tunnelIdFromAlias(host: string, aliases: unknown): string | undefined {
	if (typeof aliases !== "string") {
		return undefined;
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(aliases);
	} catch {
		return undefined;
	}
	if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
		return undefined;
	}
	const id = (parsed as Record<string, unknown>)[host.toLowerCase()];
	return typeof id === "string" && isTunnelLabel(id) ? id : undefined;
}

async function handleTunnelRequest(
	request: Request,
	env: Env,
	ctx: ExecutionContext,
	tunnelId: string | null,
): Promise<Response> {
	// Named tunnels (fork extension) carry no HMAC tag, so they skip the
	// random-id check; the connect token still authenticates them on connect,
	// and an unclaimed name still 404s at the Durable Object.
	if (tunnelId === null || (!isTunnelName(tunnelId) && !(await verifyTunnelId(env.TOKEN_SECRET, tunnelId)))) {
		return errorResponse(request, pages.notFound);
	}
	const cache = caches.default;
	const cacheKey = expiredCacheKey(tunnelId);
	if (await cache.match(cacheKey)) {
		return errorResponse(request, pages.notFound);
	}
	try {
		const response = await env.TUNNEL.getByName(tunnelId).fetch(request);
		return cacheIfMissing(response, cache, cacheKey, ctx);
	} catch (error) {
		recordUnavailable(env, "proxy", error);
		return errorResponse(request, pages.unavailable);
	}
}

async function createTunnel(request: Request, env: Env, ctx: ExecutionContext, url: URL): Promise<Response> {
	const client = request.headers.get("cf-connecting-ip") ?? "local";
	const { success } = await env.CREATE_LIMIT.limit({ key: client });
	if (!success) {
		return jsonError(429, "Too many tunnels created. Try again in a minute.");
	}

	// The body is read once: it may carry `name` (fork extension: claim a
	// fixed tunnel name) and/or `prefix` (e.g. codex-).
	const reqBody = await readCreateBody(request);
	if (reqBody instanceof Response) {
		return reqBody;
	}
	const { name, prefix: asked } = reqBody;

	// Fork extension: an optional `name` claims a fixed tunnel name.
	// Random tunnels (no name) stay anonymous; a name is only handed out to a
	// caller presenting the NAMED_TUNNEL_TOKEN secret, so names cannot be squatted.
	let id: string;
	if (name !== undefined) {
		if (typeof name !== "string") {
			return jsonError(400, "Tunnel name must be a string.");
		}
		if (!isTunnelName(name)) {
			return jsonError(400, `Invalid tunnel name "${name}". Use 3-32 lowercase letters, digits or hyphens.`);
		}
		if (!(await isNamedTunnelAdmin(request, env))) {
			return jsonError(401, "Claiming a tunnel name requires the named-tunnel token.");
		}
		id = name;
	} else {
		// Random ids carry an HMAC tag (upstream v2.2.0), so the Worker can
		// reject random subdomain probes without waking a Durable Object.
		// An unknown prefix gets a plain address: a newer client still works against this server.
		id = await createTunnelId(env.TOKEN_SECRET);
	}
	const locationHint = locationHintFromCf(request.cf);
	try {
		await env.TUNNEL.getByName(id, locationHint ? { locationHint } : undefined).init({
			tier: "free",
			limits: resolveTunnelLimits("free", env.TUNNEL_LIMITS),
		});
	} catch (error) {
		recordUnavailable(env, "create", error);
		return jsonError(503, "Tunnel service is temporarily unavailable. Try again later.");
	}
	ctx.waitUntil(caches.default.delete(expiredCacheKey(id)));

	const connectUrl = new URL(`${API_TUNNELS_PATH}/${id}/connect`, url);
	connectUrl.protocol = url.protocol === "https:" ? "wss:" : "ws:";
	const body: CreateTunnelResponse = {
		id,
		url: `${url.protocol}//${isTunnelPrefix(asked) ? `${asked}-` : ""}${id}.${env.TUNNEL_DOMAIN}`,
		connectUrl: connectUrl.toString(),
		token: await signConnectToken(env.TOKEN_SECRET, id),
	};
	return Response.json(body, { status: 201 });
}

async function connectTunnel(request: Request, env: Env, ctx: ExecutionContext, id: string): Promise<Response> {
	// Named tunnels (fork extension) carry no HMAC tag, so they skip the
	// random-id check; the connect token below still authenticates them.
	if (!isTunnelName(id) && !(await verifyTunnelId(env.TOKEN_SECRET, id))) {
		return jsonError(404, "Tunnel not found");
	}
	if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
		return jsonError(426, "Expected a WebSocket upgrade");
	}
	const token = request.headers.get("authorization")?.match(/^Bearer (\S+)$/)?.[1];
	if (!token || !(await verifyConnectToken(env.TOKEN_SECRET, id, token))) {
		return jsonError(401, "Invalid tunnel token");
	}
	const cache = caches.default;
	const cacheKey = expiredCacheKey(id);
	if (await cache.match(cacheKey)) {
		return jsonError(404, "Tunnel not found");
	}
	try {
		const response = await env.TUNNEL.getByName(id).fetch(new Request(CONNECT_URL, request));
		return cacheIfMissing(response, cache, cacheKey, ctx);
	} catch (error) {
		recordUnavailable(env, "connect", error);
		return jsonError(503, "Tunnel service is temporarily unavailable. Try again later.");
	}
}

function recordUnavailable(env: Env, op: "create" | "connect" | "proxy", error: unknown): void {
	console.error(
		JSON.stringify({
			event: "do_error",
			op,
			error: error instanceof Error ? error.message : String(error),
		}),
	);
	try {
		env.ERRORS.writeDataPoint({ blobs: [pages.unavailable.title], indexes: [pages.unavailable.title] });
	} catch {
		// Analytics Engine write limits must not mask the 503 fallback.
	}
}

function cacheIfMissing(response: Response, cache: Cache, cacheKey: Request, ctx: ExecutionContext): Response {
	if (!response.headers.has(TUNNEL_MISSING_HEADER)) {
		return response;
	}
	ctx.waitUntil(
		cache.put(
			cacheKey,
			new Response("gone", {
				status: 200,
				headers: { "cache-control": `public, max-age=${EXPIRED_CACHE_TTL_SECONDS}` },
			}),
		),
	);
	const headers = new Headers(response.headers);
	headers.delete(TUNNEL_MISSING_HEADER);
	return new Response(response.body, { status: response.status, headers });
}

function expiredCacheKey(tunnelId: string): Request {
	return new Request(`https://expired.hostc.internal/${tunnelId}`);
}

function checkProtocol(request: Request): Response | null {
	if (request.headers.get(PROTOCOL_HEADER) === String(PROTOCOL_VERSION)) {
		return null;
	}
	return jsonError(426, "This hostc version is not supported by the server. Run `npx hostc@latest` to upgrade.");
}

/**
 * The JSON body of a create request. Returns an empty object for a body-less
 * (anonymous, random) tunnel, or an error Response when the body is present
 * but not valid JSON.
 */
async function readCreateBody(request: Request): Promise<{ name?: unknown; prefix?: unknown } | Response> {
	const text = await request.text();
	if (!text) {
		return {};
	}
	try {
		return JSON.parse(text) as { name?: unknown; prefix?: unknown };
	} catch {
		return jsonError(400, "Create request body must be JSON.");
	}
}

/** Named tunnels are authorized by `Authorization: Bearer <NAMED_TUNNEL_TOKEN>`. */
async function isNamedTunnelAdmin(request: Request, env: Env): Promise<boolean> {
	const secret = (env as { NAMED_TUNNEL_TOKEN?: string }).NAMED_TUNNEL_TOKEN;
	if (!secret) {
		return false;
	}
	const token = request.headers.get("authorization")?.match(/^Bearer (\S+)$/)?.[1];
	if (!token) {
		return false;
	}
	// Compare SHA-256 digests so the comparison time does not leak the secret.
	const encoder = new TextEncoder();
	const [given, expected] = await Promise.all([
		crypto.subtle.digest("SHA-256", encoder.encode(token)),
		crypto.subtle.digest("SHA-256", encoder.encode(secret)),
	]);
	const a = new Uint8Array(given);
	const b = new Uint8Array(expected);
	let diff = 0;
	for (let i = 0; i < a.length; i++) {
		diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
	}
	return diff === 0;
}
function jsonError(status: number, error: string): Response {
	return Response.json({ error }, { status });
}
