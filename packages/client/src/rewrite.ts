import type { HeaderList } from "@hostc/protocol";

/**
 * Makes a public request look like it was made to the local server directly,
 * so dev servers that check Host or Origin (Vite, Next.js) accept it.
 */
export function toLocalRequestHeaders(headers: HeaderList, publicOrigin: string, target: URL): HeaderList {
	const result: HeaderList = [["host", target.host]];
	// The tunnel may be reached under names the client was never told about:
	// the server routes by hostname, so an alias (custom domain) fronting the
	// tunnel arrives here with the alias as Host. An Origin/Referer addressed
	// to that Host is ours, not foreign, so it gets the same local rewrite as
	// the assigned public origin. A foreign origin (any other host) is still
	// left alone, so the rewrite never launders a cross-site request into a
	// same-origin one.
	const requestHost = requestHostHeader(headers);
	for (const [name, value] of headers) {
		const lower = name.toLowerCase();
		if (lower === "host") {
			continue;
		}
		if (lower === "origin" || lower === "referer") {
			const ownOrigin = ownOriginPrefix(value, publicOrigin, requestHost);
			if (ownOrigin !== undefined) {
				result.push([name, target.origin + value.slice(ownOrigin.length)]);
				continue;
			}
		}
		result.push([name, value]);
	}
	return result;
}

/** The request's own Host header, if any. */
function requestHostHeader(headers: HeaderList): string | undefined {
	for (const [name, value] of headers) {
		if (name.toLowerCase() === "host") {
			return value;
		}
	}
	return undefined;
}

/**
 * The origin prefix of `value` when it names this tunnel: either the assigned
 * public origin, or the origin addressed to the request's own Host. Returns
 * undefined for foreign or unparsable values. Hosts compare by hostname, so a
 * redundant default port never decides. The prefix is always a true prefix of
 * `value` (exact, or followed by `/`), never a longer hostname.
 */
function ownOriginPrefix(value: string, publicOrigin: string, requestHost: string | undefined): string | undefined {
	if (value === publicOrigin || value.startsWith(`${publicOrigin}/`)) {
		return publicOrigin;
	}
	if (requestHost === undefined) {
		return undefined;
	}
	let url: URL;
	let hostUrl: URL;
	try {
		url = new URL(value);
		hostUrl = new URL(`http://${requestHost}`);
	} catch {
		return undefined;
	}
	if (url.hostname !== hostUrl.hostname) {
		return undefined;
	}
	const hostOrigin = url.origin;
	if (value === hostOrigin || value.startsWith(`${hostOrigin}/`)) {
		return hostOrigin;
	}
	return undefined;
}

/** Points redirects at the local server back at the public URL. */
export function toPublicResponseHeaders(headers: HeaderList, publicOrigin: string, target: URL): HeaderList {
	const localOrigins = localOriginsFor(target);
	return headers.map(([name, value]) => {
		if (name.toLowerCase() !== "location") {
			return [name, value];
		}
		// Parsed as browsers do, so only the origin changes and `http://localhost:3000@evil.example` is not local.
		const authority = LOCATION_AUTHORITY.exec(value)?.[0];
		const origin = authority && URL.parse(value, target.href)?.origin;
		if (authority && origin && localOrigins.includes(origin)) {
			return [name, publicOrigin + value.slice(authority.length)];
		}
		return [name, value];
	});
}

/** The start of a Location that names a host: `http://host`, `//host`. Browsers read `\\` as `/` here. */
const LOCATION_AUTHORITY = /^(?:[a-z][a-z0-9+.-]*:)?[\\/]{2,}[^\\/?#]*/i;

/** `http://localhost:3000` is also reachable as 127.0.0.1 and [::1]; apps redirect to any of them. */
function localOriginsFor(target: URL): string[] {
	const origins = new Set([target.origin]);
	const loopback = ["localhost", "127.0.0.1", "[::1]"];
	if (loopback.includes(target.hostname)) {
		for (const host of loopback) {
			origins.add(`${target.protocol}//${host}${target.port ? `:${target.port}` : ""}`);
		}
	}
	return [...origins];
}

/** Node's rawHeaders format: `[name, value, name, value, ...]`. */
export function fromRawHeaders(raw: string[]): HeaderList {
	const result: HeaderList = [];
	for (let index = 0; index + 1 < raw.length; index += 2) {
		result.push([raw[index] as string, raw[index + 1] as string]);
	}
	return result;
}

export function toRawHeaders(headers: HeaderList): string[] {
	return headers.flat();
}
