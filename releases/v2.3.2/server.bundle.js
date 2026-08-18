/**
 * HYPERLINKS SEO MCP Server — v2.3.2
 *
 * FIX (v2.3.2, over v2.3.1): upload_media's response parser checked only
 * uploadResp.data.id for the attachment identifier. The real plugin
 * (v2.2.5, confirmed live on blueprintly.tech) returns attachment_id, not
 * id — so every genuine plugin success was being reported as
 * MEDIA_UPLOAD_FAILED. Replaced with parseUploadResponse(), which treats
 * attachment_id as primary, falls back to id only for backward
 * compatibility, and requires success===true plus a positive integer id
 * and a syntactically valid source_url before accepting a response as a
 * real success. Covered by 7 new self-test cases (attachment_id, legacy
 * id fallback, attachment_id priority over id, success=false rejection,
 * missing-id rejection, missing-source_url rejection, non-integer/
 * non-positive id rejection).
 *
 * INVESTIGATION (v2.3.2): the separate 1200x630 "not valid base64" failure
 * from v2.3.1 was investigated with controlled tests before touching any
 * plugin code, per instruction. Findings: it is NOT base64 length (a
 * 516,912-char payload succeeded; the failing payload was 3,636 chars) and
 * NOT byte/character diversity (a 7,944-char high-entropy payload
 * succeeded). It correlates cleanly with long runs of a single repeated
 * base64 character: failing payloads had max runs of 55 and 108 identical
 * characters; succeeding payloads (including much longer ones) had max
 * runs of 26 or fewer. Consistent with a PHP PCRE catastrophic-
 * backtracking failure in the plugin's own base64 validation regex on
 * blueprintly.tech. This is plugin-side code this session has no access
 * to; not modified here, per instruction not to touch the plugin until the
 * failure was proven plugin-side.
 *
 * FIX (v2.3.1, over v2.3.0-staging): upload_media's mediaEndpoint handling
 * corrupted the request URL when the plugin reported an absolute endpoint
 * (e.g. plugin v2.2.5 on blueprintly.tech returns a full
 * "https://.../wp-json/hyperlinks-seo/v1/media" URL), because the old code
 * always concatenated it onto websiteUrl as if it were a relative path.
 * Replaced with resolveMediaEndpoint(), which uses only the WHATWG URL
 * constructor: absolute endpoints are used directly, relative ones (with or
 * without a leading slash) are resolved against the site's own origin,
 * malformed values are rejected, and any endpoint whose host doesn't match
 * the website's own host (www/non-www treated as equivalent) is rejected as
 * a foreign-domain endpoint. No manual string concatenation anywhere in this
 * path. Covered by a `--self-test` mode (7 cases) run as a deploy-time gate.
 *
 * NOT YET DEPLOYED. Prepared against the real, currently-live 7-tool
 * server.bundle.js (AYBBKF/hyperlinks-seo-mcp-staging @ main, blob sha
 * 7757a6529a3c7b7cae3fafe3edc9c5b4dc2a458c). Not pushed to any repo, not
 * built into an image, not run against staging or production, not tested
 * against a live WordPress site. Ready for an engineer with GitHub write
 * access to commit to a dedicated branch/repo, pin by commit SHA, and
 * deploy to hyperlinks-seo-mcp-staging only.
 *
 * CHANGE LOG (this revision, v2.3.0-staging):
 * - Added the 8th MCP tool: upload_media (website_id, image_base64,
 *   filename, mime_type, alt_text, role: featured|inline). Resolves the
 *   website via Firestore, calls the plugin's authenticated /health first
 *   to discover mediaRouteRegistered / sourceMediaUploadReady / the real
 *   mediaEndpoint path (never hardcoded), uploads the real bytes to that
 *   endpoint, verifies the resulting attachment via WordPress's own
 *   /wp/v2/media/{id}, rejects any source_url whose host doesn't match the
 *   website's own host (blocks provider/CDN URLs such as
 *   *.replicate.delivery), then actually downloads source_url and checks
 *   for HTTP 200 + image/* content-type + valid PNG/JPEG/WebP magic bytes
 *   before accepting it — catches soft-404s that return 200 with an HTML
 *   body. Returns MEDIA_UPLOAD_FAILED (never a synthesized success) on any
 *   failure at any step. Enforces a 12 MB decoded-size ceiling and a 90s
 *   timeout on both the upload call and the verification fetch. Declared
 *   mime_type is cross-checked against sniffed magic bytes and rejected on
 *   mismatch. Image bytes/base64 are never written to logs.
 * - check_connection now calls GET /wp-json/hyperlinks-seo/v1/health
 *   (previously /wp-json/hyperlinks-seo/v1/status) and returns
 *   plugin_version, media_route_registered, source_media_upload_ready,
 *   webp_supported, maximum_upload_size, media_endpoint, website_url.
 *   NOTE: this assumes plugin v2.2.5 actually implements /health with this
 *   response shape — that has not been verified against a live site in
 *   this session. Confirm against the real plugin before relying on it.
 * - Added GET /healthz returning only { version, toolCount, uptime,
 *   buildCommit } — no secrets, no environment values. buildCommit is read
 *   from process.env.BUILD_COMMIT (set by the deploying compose file to
 *   the pinned commit SHA); falls back to "unknown" if unset.
 * - Fixed the createMcpExpressApp(...) call, which the current deploy
 *   script silently patches at container-boot time via `sed` because the
 *   installed SDK version does not export it. Fixed properly in source
 *   (plain `express()` + `app.set('trust proxy', 1)`); the runtime sed
 *   patch is no longer needed for this bundle.
 * - Bumped McpServer name/version to hyperlinks-seo-mcp-server-staging /
 *   2.3.0-staging.
 * - All 7 existing tools (list_websites, get_website, create_blog_post,
 *   delete_post, update_post, list_posts, and check_connection's request/
 *   response shape aside from the endpoint switch above) are otherwise
 *   byte-for-byte unchanged from the live version.
 *
 * SECURITY NOTE: Firebase Admin credentials are still read only from
 * process.env (unchanged pattern). This bundle does not read, log, or
 * transmit them anywhere beyond the existing firebase-admin SDK init call.
 */

import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import * as z from 'zod';
import { initializeApp, cert, getApps } from 'firebase-admin/app';
import { getFirestore, FieldValue } from 'firebase-admin/firestore';

/* -------------------------------------------------------------------- */
/* Build metadata                                                        */
/* -------------------------------------------------------------------- */

const SERVER_VERSION = '2.3.2';
const BUILD_COMMIT = process.env.BUILD_COMMIT || 'unknown';
const TOOL_COUNT = 8;
const START_TIME = Date.now();

/* -------------------------------------------------------------------- */
/* Firebase / Firestore                                                  */
/* -------------------------------------------------------------------- */

const WEBSITES_COLLECTION = 'websites';
const APPROVED_STATUS = 'approved';

function getDb() {
	if (getApps().length === 0) {
		const projectId = process.env.FIREBASE_PROJECT_ID;
		const clientEmail = process.env.FIREBASE_CLIENT_EMAIL;
		const privateKey = (process.env.FIREBASE_PRIVATE_KEY || '').replace(/\\n/g, '\n');

		if (!projectId || !clientEmail || !privateKey) {
			throw new Error('Missing Firebase credentials. Please set FIREBASE_PROJECT_ID, FIREBASE_CLIENT_EMAIL, and FIREBASE_PRIVATE_KEY.');
		}

		initializeApp({ credential: cert({ projectId, clientEmail, privateKey }) });
	}

	if (process.env.FIRESTORE_DATABASE_ID) {
		return getFirestore(process.env.FIRESTORE_DATABASE_ID);
	}
	return getFirestore();
}

function sanitizeWebsite(doc) {
	const data = doc.data() || {};
	return {
		id: doc.id,
		websiteName: data.websiteName ?? null,
		websiteUrl: data.websiteUrl ?? null,
		status: data.status ?? null,
		mcpConnected: Boolean(data.mcpConnected),
		pluginVersion: data.pluginVersion ?? null,
		dr: data.dr ?? null,
		da: data.da ?? null,
		organicTraffic: data.organicTraffic ?? null,
		creditsPerPost: data.creditsPerPost ?? null,
		language: data.language ?? null,
		country: data.country ?? null,
		niche: data.niche ?? null
	};
}

async function listApprovedWebsites() {
	const db = getDb();
	const snapshot = await db.collection(WEBSITES_COLLECTION).where('status', '==', APPROVED_STATUS).get();
	return snapshot.docs.map(sanitizeWebsite);
}

async function getWebsiteSanitized(websiteId) {
	const db = getDb();
	const doc = await db.collection(WEBSITES_COLLECTION).doc(websiteId).get();
	if (!doc.exists) return null;
	return sanitizeWebsite(doc);
}

async function getWebsiteWithToken(websiteId) {
	const db = getDb();
	const doc = await db.collection(WEBSITES_COLLECTION).doc(websiteId).get();
	if (!doc.exists) return null;
	const data = doc.data() || {};
	return {
		id: doc.id,
		websiteName: data.websiteName ?? null,
		websiteUrl: data.websiteUrl ?? null,
		apiToken: data.apiToken ?? null,
		status: data.status ?? null
	};
}

function isApproved(website) {
	return Boolean(website) && website.status === APPROVED_STATUS;
}

async function updateWebsiteMeta(websiteId, fields) {
	const db = getDb();
	await db
		.collection(WEBSITES_COLLECTION)
		.doc(websiteId)
		.set({ ...fields, updatedAt: FieldValue.serverTimestamp() }, { merge: true });
}

/* -------------------------------------------------------------------- */
/* WordPress REST client                                                 */
/* -------------------------------------------------------------------- */

const REQUEST_TIMEOUT_MS = 15000;
const MEDIA_TIMEOUT_MS = 90000; // per spec: upload + verification get 90s, not the default 15s
const MEDIA_MAX_BYTES = 12 * 1024 * 1024; // per spec: at least 12 MB

async function fetchWithTimeout(url, options, timeoutMs) {
	const controller = new AbortController();
	const timeout = setTimeout(() => controller.abort(), timeoutMs);
	try {
		return await fetch(url, { ...options, signal: controller.signal });
	} finally {
		clearTimeout(timeout);
	}
}

async function callWordPress(websiteUrl, apiToken, path, options = {}, timeoutMs = REQUEST_TIMEOUT_MS) {
	const baseUrl = (websiteUrl || '').replace(/\/+$/, '');
	const url = `${baseUrl}${path}`;

	try {
		const response = await fetchWithTimeout(
			url,
			{
				...options,
				headers: {
					'Content-Type': 'application/json',
					'X-Hyperlinks-SEO-Token': apiToken,
					...(options.headers || {})
				}
			},
			timeoutMs
		);

		let data;
		try {
			data = await response.json();
		} catch (err) {
			data = { message: 'Non-JSON response from WordPress site.' };
		}

		return { ok: response.ok, status: response.status, data };
	} catch (err) {
		if (err.name === 'AbortError') {
			return { ok: false, status: 0, data: { message: `Request timed out after ${timeoutMs}ms.` } };
		}
		return { ok: false, status: 0, data: { message: err.message || 'Network error contacting WordPress site.' } };
	}
}

function checkStatus(websiteUrl, apiToken) {
	// Legacy status endpoint — kept only in case a site's plugin predates /health.
	return callWordPress(websiteUrl, apiToken, '/wp-json/hyperlinks-seo/v1/status', { method: 'GET' });
}

function getPluginHealth(websiteUrl, apiToken) {
	return callWordPress(websiteUrl, apiToken, '/wp-json/hyperlinks-seo/v1/health', { method: 'GET' });
}

function createPost(websiteUrl, apiToken, payload) {
	return callWordPress(websiteUrl, apiToken, '/wp-json/hyperlinks-seo/v1/create-post', {
		method: 'POST',
		body: JSON.stringify(payload)
	});
}

function updatePost(websiteUrl, apiToken, postId, payload) {
	return callWordPress(websiteUrl, apiToken, `/wp-json/hyperlinks-seo/v1/update-post/${encodeURIComponent(postId)}`, {
		method: 'PUT',
		body: JSON.stringify(payload)
	});
}

function deletePost(websiteUrl, apiToken, postId) {
	return callWordPress(websiteUrl, apiToken, `/wp-json/hyperlinks-seo/v1/delete-post/${encodeURIComponent(postId)}`, {
		method: 'DELETE'
	});
}

function listPosts(websiteUrl, apiToken, query = {}) {
	const params = new URLSearchParams();
	if (query.page) params.set('page', String(query.page));
	if (query.perPage) params.set('per_page', String(query.perPage));
	if (query.status) params.set('status', query.status);
	const qs = params.toString();
	const path = `/wp-json/hyperlinks-seo/v1/list-posts${qs ? `?${qs}` : ''}`;
	return callWordPress(websiteUrl, apiToken, path, { method: 'GET' });
}

function verifyAttachment(websiteUrl, apiToken, attachmentId) {
	return callWordPress(websiteUrl, apiToken, `/wp-json/wp/v2/media/${encodeURIComponent(attachmentId)}`, { method: 'GET' });
}

/* Calls an ALREADY-RESOLVED absolute URL directly. Distinct from callWordPress,
   which builds a URL by concatenating a relative path onto websiteUrl — that
   concatenation is exactly what corrupted requests when a plugin reported an
   already-absolute mediaEndpoint (v2.3.0 bug). This helper never touches the
   URL string once resolveMediaEndpoint has produced it. */
async function callWordPressAbsolute(url, apiToken, options = {}, timeoutMs = REQUEST_TIMEOUT_MS) {
	try {
		const response = await fetchWithTimeout(
			url,
			{
				...options,
				headers: {
					'Content-Type': 'application/json',
					'X-Hyperlinks-SEO-Token': apiToken,
					...(options.headers || {})
				}
			},
			timeoutMs
		);
		let data;
		try {
			data = await response.json();
		} catch (err) {
			data = { message: 'Non-JSON response from WordPress site.' };
		}
		return { ok: response.ok, status: response.status, data };
	} catch (err) {
		if (err.name === 'AbortError') {
			return { ok: false, status: 0, data: { message: `Request timed out after ${timeoutMs}ms.` } };
		}
		return { ok: false, status: 0, data: { message: err.message || 'Network error contacting WordPress site.' } };
	}
}

function canonicalHost(hostname) {
	return String(hostname || '').toLowerCase().replace(/^www\./, '');
}

/* Validates a plugin upload response WITHOUT assuming a specific field name
   for the attachment identifier. v2.3.1 checked only uploadResp.data.id,
   but the real plugin (v2.2.5) returns attachment_id — every genuine
   success was therefore reported as MEDIA_UPLOAD_FAILED. Fixed in v2.3.2:
   attachment_id is primary, id is kept only as a legacy fallback. Requires
   success === true, a positive integer id, and a syntactically valid
   source_url (host-matching against the website happens separately, since
   that check needs the resolved website, not just the raw response). */
function parseUploadResponse(data) {
	if (!data || typeof data !== 'object') {
		return { error: 'plugin response was not a JSON object' };
	}
	if (data.success !== true) {
		return { error: `plugin reported success=${JSON.stringify(data.success)}` };
	}

	let attachmentId = data.attachment_id;
	if (attachmentId === undefined || attachmentId === null) {
		attachmentId = data.id; // legacy fallback only — real plugin uses attachment_id
	}
	if (typeof attachmentId !== 'number' || !Number.isInteger(attachmentId) || attachmentId <= 0) {
		return { error: `attachment id missing or not a positive integer (attachment_id=${JSON.stringify(data.attachment_id)}, id=${JSON.stringify(data.id)})` };
	}

	if (!data.source_url || typeof data.source_url !== 'string') {
		return { error: 'source_url missing or not a string' };
	}
	try {
		// eslint-disable-next-line no-new
		new URL(data.source_url);
	} catch (err) {
		return { error: `source_url is not a syntactically valid URL: ${err.message}` };
	}

	return { attachmentId, sourceUrl: data.source_url };
}

function runUploadResponseParserTests() {
	const cases = [
		[
			'A. attachment_id (real plugin field) accepted',
			() => {
				const r = parseUploadResponse({ success: true, attachment_id: 705, source_url: 'https://blueprintly.tech/wp-content/uploads/x.webp' });
				return !r.error && r.attachmentId === 705 && r.sourceUrl === 'https://blueprintly.tech/wp-content/uploads/x.webp';
			}
		],
		[
			'B. legacy id field accepted as fallback when attachment_id absent',
			() => {
				const r = parseUploadResponse({ success: true, id: 42, source_url: 'https://blueprintly.tech/wp-content/uploads/y.webp' });
				return !r.error && r.attachmentId === 42;
			}
		],
		[
			'C. attachment_id takes priority over id when both present',
			() => {
				const r = parseUploadResponse({ success: true, attachment_id: 705, id: 999, source_url: 'https://blueprintly.tech/wp-content/uploads/z.webp' });
				return !r.error && r.attachmentId === 705;
			}
		],
		[
			'D. success=false rejected even with a valid-looking id',
			() => {
				const r = parseUploadResponse({ success: false, attachment_id: 705, source_url: 'https://blueprintly.tech/wp-content/uploads/x.webp' });
				return Boolean(r.error);
			}
		],
		[
			'E. incomplete response (no id at all) rejected',
			() => {
				const r = parseUploadResponse({ success: true, source_url: 'https://blueprintly.tech/wp-content/uploads/x.webp' });
				return Boolean(r.error);
			}
		],
		[
			'F. incomplete response (no source_url) rejected',
			() => {
				const r = parseUploadResponse({ success: true, attachment_id: 705 });
				return Boolean(r.error);
			}
		],
		[
			'G. non-integer / non-positive attachment id rejected',
			() => {
				const r1 = parseUploadResponse({ success: true, attachment_id: 0, source_url: 'https://blueprintly.tech/x.webp' });
				const r2 = parseUploadResponse({ success: true, attachment_id: 'abc', source_url: 'https://blueprintly.tech/x.webp' });
				const r3 = parseUploadResponse({ success: true, attachment_id: -5, source_url: 'https://blueprintly.tech/x.webp' });
				return Boolean(r1.error) && Boolean(r2.error) && Boolean(r3.error);
			}
		]
	];

	let failed = 0;
	for (const [label, fn] of cases) {
		let pass = false;
		let errMsg = '';
		try {
			pass = Boolean(fn());
		} catch (err) {
			pass = false;
			errMsg = ` (threw: ${err.message})`;
		}
		console.log(`[self-test] ${pass ? 'PASS' : 'FAIL'} - ${label}${errMsg}`);
		if (!pass) failed += 1;
	}
	return failed === 0;
}

/* Resolves a plugin-reported mediaEndpoint (absolute URL OR relative path,
   with or without a leading slash) against the website's own origin, using
   only the WHATWG URL constructor — never manual string concatenation.
   Rejects anything that fails to parse, any non-http(s) scheme, and any
   endpoint whose host doesn't match the website's own host (www/non-www of
   the same domain are treated as equivalent). Returns { url } on success or
   { error } on any rejection — callers must check .error before use. */
function resolveMediaEndpoint(mediaEndpointRaw, websiteUrl) {
	if (!mediaEndpointRaw || typeof mediaEndpointRaw !== 'string') {
		return { error: 'mediaEndpoint is missing or not a string.' };
	}

	let siteUrl;
	try {
		siteUrl = new URL(websiteUrl);
	} catch (err) {
		return { error: `website.websiteUrl is not a valid URL: ${err.message}` };
	}

	let resolved;
	try {
		// First, try as an absolute URL in its own right.
		resolved = new URL(mediaEndpointRaw);
	} catch (err) {
		// Not absolute on its own — try resolving it as a relative reference
		// against the site's origin. This correctly handles both "/wp-json/..."
		// and "wp-json/..." (no leading slash) per WHATWG URL resolution.
		try {
			resolved = new URL(mediaEndpointRaw, siteUrl.origin);
		} catch (err2) {
			return { error: `mediaEndpoint "${mediaEndpointRaw}" is not a valid absolute URL or relative path: ${err2.message}` };
		}
	}

	if (resolved.protocol !== 'https:' && resolved.protocol !== 'http:') {
		return { error: `mediaEndpoint resolved to an unsupported protocol "${resolved.protocol}".` };
	}

	if (canonicalHost(resolved.hostname) !== canonicalHost(siteUrl.hostname)) {
		return { error: `mediaEndpoint host "${resolved.hostname}" does not match the website's own host "${siteUrl.hostname}" — refusing a foreign-domain endpoint.` };
	}

	return { url: resolved.toString() };
}

/* -------------------------------------------------------------------- */
/* Self-test: mediaEndpoint resolution (run via `node server.js --self-test`) */
/* -------------------------------------------------------------------- */

function runMediaEndpointResolutionTests() {
	const cases = [
		[
			'1. Absolute endpoint',
			() => {
				const r = resolveMediaEndpoint('https://blueprintly.tech/wp-json/hyperlinks-seo/v1/media', 'https://blueprintly.tech');
				return !r.error && r.url === 'https://blueprintly.tech/wp-json/hyperlinks-seo/v1/media';
			}
		],
		[
			'2. Relative endpoint with leading slash (/wp-json/...)',
			() => {
				const r = resolveMediaEndpoint('/wp-json/hyperlinks-seo/v1/media', 'https://blueprintly.tech');
				return !r.error && r.url === 'https://blueprintly.tech/wp-json/hyperlinks-seo/v1/media';
			}
		],
		[
			'3. Relative endpoint without leading slash (wp-json/...)',
			() => {
				const r = resolveMediaEndpoint('wp-json/hyperlinks-seo/v1/media', 'https://blueprintly.tech');
				return !r.error && r.url === 'https://blueprintly.tech/wp-json/hyperlinks-seo/v1/media';
			}
		],
		[
			'4. Malformed endpoint rejected',
			() => {
				const r = resolveMediaEndpoint('http://[::1', 'https://blueprintly.tech');
				return Boolean(r.error);
			}
		],
		[
			'5. Foreign-domain endpoint rejected',
			() => {
				const r = resolveMediaEndpoint('https://evil-attacker.example/wp-json/hyperlinks-seo/v1/media', 'https://blueprintly.tech');
				return Boolean(r.error);
			}
		],
		[
			'6. www/non-www of same domain treated as equivalent',
			() => {
				const r = resolveMediaEndpoint('https://blueprintly.tech/wp-json/hyperlinks-seo/v1/media', 'https://www.blueprintly.tech');
				return !r.error && r.url === 'https://blueprintly.tech/wp-json/hyperlinks-seo/v1/media';
			}
		],
		[
			'7. Missing/non-string endpoint rejected',
			() => {
				const r1 = resolveMediaEndpoint(undefined, 'https://blueprintly.tech');
				const r2 = resolveMediaEndpoint('', 'https://blueprintly.tech');
				return Boolean(r1.error) && Boolean(r2.error);
			}
		]
	];

	let failed = 0;
	for (const [label, fn] of cases) {
		let pass = false;
		let errMsg = '';
		try {
			pass = Boolean(fn());
		} catch (err) {
			pass = false;
			errMsg = ` (threw: ${err.message})`;
		}
		console.log(`[self-test] ${pass ? 'PASS' : 'FAIL'} - ${label}${errMsg}`);
		if (!pass) failed += 1;
	}
	return failed === 0;
}

if (process.argv.includes('--self-test')) {
	const okEndpoint = runMediaEndpointResolutionTests();
	const okParser = runUploadResponseParserTests();
	const ok = okEndpoint && okParser;
	console.log(ok ? '[self-test] ALL TESTS PASSED' : '[self-test] TESTS FAILED');
	process.exit(ok ? 0 : 1);
}

/* -------------------------------------------------------------------- */
/* Image byte handling — decode, size-check, magic-byte sniff            */
/* -------------------------------------------------------------------- */

function decodeAndSizeCheck(imageBase64) {
	let buffer;
	try {
		buffer = Buffer.from(imageBase64, 'base64');
	} catch (err) {
		return { error: 'Invalid base64 payload.' };
	}
	if (buffer.length === 0) return { error: 'Empty image payload.' };
	if (buffer.length > MEDIA_MAX_BYTES) {
		return { error: `Image exceeds the ${MEDIA_MAX_BYTES}-byte limit (got ${buffer.length} bytes).` };
	}
	return { buffer, size: buffer.length };
}

function sniffImageMime(buffer) {
	if (buffer.length >= 8 && buffer.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
	if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) return 'image/jpeg';
	if (buffer.length >= 12 && buffer.slice(0, 4).toString('ascii') === 'RIFF' && buffer.slice(8, 12).toString('ascii') === 'WEBP') return 'image/webp';
	return null;
}

/* Downloads source_url and rejects anything that isn't a real, decodable
   image served with 200 + image/* — catches soft-404s a CDN or WordPress
   itself can return with a 200 status and an HTML body. */
async function verifyUploadedImage(sourceUrl) {
	let response;
	try {
		response = await fetchWithTimeout(sourceUrl, { method: 'GET' }, MEDIA_TIMEOUT_MS);
	} catch (err) {
		return { ok: false, reason: `Could not fetch source_url: ${err.message}` };
	}
	if (response.status !== 200) return { ok: false, reason: `source_url returned HTTP ${response.status}.` };
	const contentType = response.headers.get('content-type') || '';
	if (!contentType.startsWith('image/')) return { ok: false, reason: `source_url content-type is "${contentType}", not an image (likely a soft-404 page).` };
	let bytes;
	try {
		bytes = Buffer.from(await response.arrayBuffer());
	} catch (err) {
		return { ok: false, reason: `Could not read source_url body: ${err.message}` };
	}
	if (bytes.length === 0) return { ok: false, reason: 'source_url returned an empty body.' };
	const sniffed = sniffImageMime(bytes);
	if (!sniffed) return { ok: false, reason: 'source_url body failed the PNG/JPEG/WebP magic-byte check (likely a soft-404 or HTML error page mislabeled as an image).' };
	return { ok: true, bytes: bytes.length, sniffedMime: sniffed };
}

/* -------------------------------------------------------------------- */
/* Validation schemas                                                    */
/* -------------------------------------------------------------------- */

const websiteId = z.string().min(1).describe('The Firestore document id of the website.');
const postStatus = z.enum(['draft', 'publish']).default('draft').describe('Whether to save the post as a draft or publish it immediately.');
const tags = z.union([z.array(z.string()), z.string()]).optional().describe('Optional tags, as an array of strings or a comma-separated string.');

const featuredImageUrl = z.string().url()
	.describe('Publicly reachable HTTPS URL of an image to download and set as the WordPress Featured Image. Ignored if featured_media_id is also supplied.');

const featuredMediaId = z.number().int().positive()
	.describe('An existing WordPress Media Library attachment ID on the SAME site to set as the Featured Image. Takes precedence over featured_image_url if both are supplied.');

const featuredImageAlt = z.string().max(300).optional()
	.describe('ALT text to store on the featured image attachment.');

const metaTitle = z.string().min(1).max(70).optional().describe('SEO title.');
const metaDescription = z.string().min(1).max(320).optional().describe('SEO meta description.');

const imageItem = z.object({
	url: z.string().url().describe('Publicly reachable HTTPS URL of the image to download and insert into the article body.'),
	alt: z.string().max(300).describe('ALT text for this image.'),
	caption: z.string().max(500).optional().describe('Optional visible caption rendered in a <figcaption>.'),
	position: z.enum(['after_intro', 'after_h2_1', 'after_h2_2', 'after_h2_3', 'before_faq', 'before_conclusion']).optional()
		.describe('Where to insert this image. If omitted or not found, the image is appended before the conclusion and a warning is returned.')
});

const images = z.array(imageItem).max(10).optional()
	.describe('Structured in-article images — distinct from featured_image_url/featured_media_id, which control the Featured Image only.');

const slug = z.string().max(200).optional().describe('Custom URL slug.');
const excerpt = z.string().max(500).optional().describe('Post excerpt (post_excerpt).');

const listWebsitesInputSchema = {};
const getWebsiteInputSchema = { website_id: websiteId };
const checkConnectionInputSchema = { website_id: websiteId };

const createBlogPostInputSchema = {
	website_id: websiteId,
	title: z.string().min(1).describe('Post title.'),
	content: z.string().min(1).describe('Full HTML post content. Must contain backlink_url and anchor_text somewhere inside it.'),
	status: postStatus,
	backlink_url: z.string().url().describe('The backlink URL that must appear inside content.'),
	anchor_text: z.string().min(1).describe('The anchor text that must appear inside content.'),
	category: z.string().optional().describe('Optional category name.'),
	tags,
	featured_image_url: featuredImageUrl.optional(),
	featured_media_id: featuredMediaId.optional(),
	featured_image_alt: featuredImageAlt,
	meta_title: metaTitle,
	meta_description: metaDescription,
	images,
	slug,
	excerpt
};

const updatePostInputSchema = {
	website_id: websiteId,
	post_id: z.union([z.string(), z.number()]).describe('The WordPress post ID to update.'),
	title: z.string().min(1).optional(),
	content: z.string().min(1).optional(),
	status: z.enum(['draft', 'publish']).optional(),
	backlink_url: z.string().url().optional(),
	anchor_text: z.string().min(1).optional(),
	category: z.string().optional(),
	tags,
	featured_image_url: featuredImageUrl.optional(),
	featured_media_id: featuredMediaId.optional(),
	featured_image_alt: featuredImageAlt,
	meta_title: metaTitle,
	meta_description: metaDescription,
	images,
	slug,
	excerpt
};

const deletePostInputSchema = {
	website_id: websiteId,
	post_id: z.union([z.string(), z.number()]).describe('The WordPress post ID to delete.')
};

const listPostsInputSchema = {
	website_id: websiteId,
	page: z.number().int().min(1).default(1),
	per_page: z.number().int().min(1).max(100).default(10),
	status: z.enum(['draft', 'publish', 'any']).default('any')
};

const uploadMediaInputSchema = {
	website_id: websiteId,
	image_base64: z.string().min(1).describe('Base64-encoded image bytes (no data: URI prefix). Max 12 MB decoded.'),
	filename: z.string().min(1).max(200).describe('Desired filename, e.g. "team-photo.jpg". The plugin derives the final SEO-friendly, lowercase, hyphenated filename.'),
	mime_type: z.enum(['image/png', 'image/jpeg', 'image/webp']).describe('Declared MIME type — cross-checked against the actual file signature and rejected on mismatch.'),
	alt_text: z.string().max(300).describe('Alt text to store on the WordPress attachment.'),
	role: z.enum(['featured', 'inline']).describe('Whether this image is the post Featured Image or an inline content image.')
};

function rejectConflictingFeaturedImageFields(payload) {
	if (payload.featured_image_url && payload.featured_media_id) {
		return toolError('Provide either featured_image_url or featured_media_id, not both.');
	}
	return null;
}

/* -------------------------------------------------------------------- */
/* Rate limiter (in-memory, per website_id)                              */
/* -------------------------------------------------------------------- */

const DEFAULT_MAX_REQUESTS = Number(process.env.TOOL_RATE_LIMIT_MAX || 30);
const DEFAULT_WINDOW_MS = Number(process.env.TOOL_RATE_LIMIT_WINDOW_MS || 60_000);
const buckets = new Map();

setInterval(() => {
	const now = Date.now();
	for (const [key, bucket] of buckets.entries()) {
		if (now - bucket.windowStart > DEFAULT_WINDOW_MS * 2) buckets.delete(key);
	}
}, 5 * 60_000).unref();

function checkRateLimit(key, options = {}) {
	const max = options.max ?? DEFAULT_MAX_REQUESTS;
	const windowMs = options.windowMs ?? DEFAULT_WINDOW_MS;
	const now = Date.now();
	let bucket = buckets.get(key);
	if (!bucket || now - bucket.windowStart >= windowMs) {
		bucket = { windowStart: now, count: 0 };
		buckets.set(key, bucket);
	}
	bucket.count += 1;
	if (bucket.count > max) {
		return { allowed: false, retryAfterMs: windowMs - (now - bucket.windowStart) };
	}
	return { allowed: true, retryAfterMs: 0 };
}

/* -------------------------------------------------------------------- */
/* MCP tools                                                             */
/* -------------------------------------------------------------------- */

function toolError(message) {
	return { content: [{ type: 'text', text: message }], isError: true };
}

function toolSuccess(text, structured) {
	return { content: [{ type: 'text', text }], structuredContent: structured };
}

function enforceRateLimit(action, websiteId) {
	const result = checkRateLimit(`${action}:${websiteId}`);
	if (!result.allowed) {
		const retryAfterSeconds = Math.ceil(result.retryAfterMs / 1000);
		return toolError(`Rate limit exceeded for this website. Please retry in ${retryAfterSeconds}s.`);
	}
	return null;
}

async function loadApprovedWebsiteOrError(websiteId) {
	const website = await getWebsiteWithToken(websiteId);
	if (!website) return { error: toolError(`No website found with id "${websiteId}".`) };
	if (!isApproved(website)) return { error: toolError(`Website "${websiteId}" is not approved. Current status: ${website.status ?? 'unknown'}.`) };
	if (!website.apiToken) return { error: toolError(`Website "${websiteId}" has no API token on file. Ask the site owner to reconnect the HYPERLINKS SEO plugin.`) };
	return { website };
}

/* Structured logging: field PRESENCE only, never values — and never
   image_base64 or any credential. */
function logFieldPresence(event, websiteId, payload) {
	console.log(JSON.stringify({
		event,
		website_id: websiteId,
		has_featured_image_url: Boolean(payload.featured_image_url),
		has_featured_media_id: Boolean(payload.featured_media_id),
		has_meta_title: Boolean(payload.meta_title),
		has_meta_description: Boolean(payload.meta_description),
		images_count: Array.isArray(payload.images) ? payload.images.length : 0,
		has_slug: Boolean(payload.slug),
		has_excerpt: Boolean(payload.excerpt),
		status_requested: payload.status,
		timestamp: new Date().toISOString()
	}));
}

function logMediaUploadAttempt(websiteId, filename, mimeType, role, byteSize) {
	console.log(JSON.stringify({
		event: 'upload_media.attempt',
		website_id: websiteId,
		filename,
		mime_type: mimeType,
		role,
		byte_size: byteSize,
		timestamp: new Date().toISOString()
	}));
}

function registerHyperlinksSeoTools(server) {
	server.registerTool(
		'list_websites',
		{
			title: 'List approved HYPERLINKS SEO websites',
			description: 'Returns every approved website connected to HYPERLINKS SEO. Never includes the API token. Use this to discover which website_id to pass to the other tools.',
			inputSchema: listWebsitesInputSchema
		},
		async () => {
			try {
				const websites = await listApprovedWebsites();
				const summary = websites.map((site) => ({
					website_id: site.id,
					website_name: site.websiteName,
					website_url: site.websiteUrl,
					dr: site.dr,
					organic_traffic: site.organicTraffic,
					niche: site.niche,
					language: site.language
				}));
				return toolSuccess(`Found ${summary.length} approved website(s).`, { websites: summary });
			} catch (err) {
				return toolError(`Failed to list websites: ${err.message}`);
			}
		}
	);

	server.registerTool(
		'get_website',
		{
			title: 'Get HYPERLINKS SEO website details',
			description: 'Returns full details for a single website by id. Never includes the API token.',
			inputSchema: getWebsiteInputSchema
		},
		async ({ website_id }) => {
			try {
				const website = await getWebsiteSanitized(website_id);
				if (!website) return toolError(`No website found with id "${website_id}".`);
				return toolSuccess(`Website "${website.websiteName ?? website_id}" details retrieved.`, website);
			} catch (err) {
				return toolError(`Failed to get website: ${err.message}`);
			}
		}
	);

	server.registerTool(
		'check_connection',
		{
			title: 'Check HYPERLINKS SEO plugin connection',
			description: 'Verifies the WordPress site is reachable, the stored API token is valid, and reports the plugin\'s media-upload readiness via GET /wp-json/hyperlinks-seo/v1/health.',
			inputSchema: checkConnectionInputSchema
		},
		async ({ website_id }) => {
			const { website, error } = await loadApprovedWebsiteOrError(website_id);
			if (error) return error;

			const result = await getPluginHealth(website.websiteUrl, website.apiToken);

			if (!result.ok) {
				await updateWebsiteMeta(website_id, { mcpConnected: false }).catch(() => {});
				return toolError(`Connection check failed (HTTP ${result.status}): ${result.data && result.data.message ? result.data.message : JSON.stringify(result.data)}`);
			}

			await updateWebsiteMeta(website_id, {
				mcpConnected: true,
				...(result.data.pluginVersion ? { pluginVersion: result.data.pluginVersion } : {})
			}).catch(() => {});

			return toolSuccess(`Website "${website.websiteName ?? website_id}" is connected.`, {
				connected: true,
				plugin_version: result.data.pluginVersion ?? null,
				media_route_registered: Boolean(result.data.mediaRouteRegistered),
				source_media_upload_ready: Boolean(result.data.sourceMediaUploadReady),
				webp_supported: Boolean(result.data.webpSupported),
				maximum_upload_size: result.data.maximumUploadSize ?? null,
				media_endpoint: result.data.mediaEndpoint ?? null,
				website_url: website.websiteUrl
			});
		}
	);

	server.registerTool(
		'create_blog_post',
		{
			title: 'Create a WordPress blog post with a backlink',
			description: 'Creates a blog post on an approved website. The content must literally contain both backlink_url and anchor_text (e.g. as an <a> tag), or the WordPress site will reject the request. Optionally sets a WordPress Featured Image, SEO meta title/description, structured in-article images, slug, and excerpt.',
			inputSchema: createBlogPostInputSchema
		},
		async ({ website_id, ...payload }) => {
			const { website, error } = await loadApprovedWebsiteOrError(website_id);
			if (error) return error;

			const limited = enforceRateLimit('create_blog_post', website_id);
			if (limited) return limited;

			const conflict = rejectConflictingFeaturedImageFields(payload);
			if (conflict) return conflict;

			logFieldPresence('create_blog_post.forward', website_id, payload);

			const result = await createPost(website.websiteUrl, website.apiToken, payload);

			if (!result.ok) {
				return toolError(`Post creation failed (HTTP ${result.status}): ${result.data && result.data.message ? result.data.message : JSON.stringify(result.data)}`);
			}

			return toolSuccess(`Post created on "${website.websiteName ?? website_id}": ${result.data.post_url ?? result.data.url ?? ''}`, result.data);
		}
	);

	server.registerTool(
		'delete_post',
		{
			title: 'Delete a WordPress post',
			description: 'Deletes (trashes) a post on an approved website by post_id.',
			inputSchema: deletePostInputSchema
		},
		async ({ website_id, post_id }) => {
			const { website, error } = await loadApprovedWebsiteOrError(website_id);
			if (error) return error;

			const limited = enforceRateLimit('delete_post', website_id);
			if (limited) return limited;

			const result = await deletePost(website.websiteUrl, website.apiToken, post_id);

			if (!result.ok) {
				return toolError(`Post deletion failed (HTTP ${result.status}): ${result.data && result.data.message ? result.data.message : JSON.stringify(result.data)}`);
			}

			return toolSuccess(`Post ${post_id} deleted on "${website.websiteName ?? website_id}".`, {
				post_id: result.data.post_id ?? post_id,
				status: result.data.status ?? 'deleted'
			});
		}
	);

	server.registerTool(
		'update_post',
		{
			title: 'Update a WordPress post',
			description: 'Updates one or more fields of an existing post on an approved website. Supports partial updates. Can also update the Featured Image, SEO meta title/description, slug, excerpt, and structured images.',
			inputSchema: updatePostInputSchema
		},
		async ({ website_id, post_id, ...payload }) => {
			const { website, error } = await loadApprovedWebsiteOrError(website_id);
			if (error) return error;

			const limited = enforceRateLimit('update_post', website_id);
			if (limited) return limited;

			const conflict = rejectConflictingFeaturedImageFields(payload);
			if (conflict) return conflict;

			const fieldsToUpdate = Object.fromEntries(Object.entries(payload).filter(([, value]) => value !== undefined));

			logFieldPresence('update_post.forward', website_id, fieldsToUpdate);

			const result = await updatePost(website.websiteUrl, website.apiToken, post_id, fieldsToUpdate);

			if (!result.ok) {
				return toolError(`Post update failed (HTTP ${result.status}): ${result.data && result.data.message ? result.data.message : JSON.stringify(result.data)}`);
			}

			return toolSuccess(`Post ${post_id} updated on "${website.websiteName ?? website_id}".`, result.data);
		}
	);

	server.registerTool(
		'list_posts',
		{
			title: 'List WordPress posts',
			description: 'Lists recent posts on an approved website, with pagination and status filtering.',
			inputSchema: listPostsInputSchema
		},
		async ({ website_id, page, per_page, status }) => {
			const { website, error } = await loadApprovedWebsiteOrError(website_id);
			if (error) return error;

			const result = await listPosts(website.websiteUrl, website.apiToken, { page, perPage: per_page, status });

			if (!result.ok) {
				return toolError(`Listing posts failed (HTTP ${result.status}): ${result.data && result.data.message ? result.data.message : JSON.stringify(result.data)}`);
			}

			return toolSuccess(`Found ${(result.data.posts || []).length} post(s) on "${website.websiteName ?? website_id}".`, result.data);
		}
	);

	server.registerTool(
		'upload_media',
		{
			title: 'Upload a real image to a WordPress Media Library',
			description: 'Uploads real image bytes to the SOURCE WordPress website via the HYPERLINKS SEO plugin\'s media endpoint (discovered from the plugin\'s own /health response, never hardcoded), verifies the resulting attachment through the WordPress REST API, downloads source_url to confirm it is a real decodable image on the website\'s own host, and returns MEDIA_UPLOAD_FAILED — never a synthesized success — on any failure.',
			inputSchema: uploadMediaInputSchema
		},
		async ({ website_id, image_base64, filename, mime_type, alt_text, role }) => {
			const { website, error } = await loadApprovedWebsiteOrError(website_id);
			if (error) return error;

			const limited = enforceRateLimit('upload_media', website_id);
			if (limited) return limited;

			const sizeCheck = decodeAndSizeCheck(image_base64);
			if (sizeCheck.error) return toolError(`MEDIA_UPLOAD_FAILED: ${sizeCheck.error}`);

			const sniffed = sniffImageMime(sizeCheck.buffer);
			if (!sniffed) return toolError('MEDIA_UPLOAD_FAILED: image bytes do not match a supported PNG/JPEG/WebP signature.');
			if (sniffed !== mime_type) {
				return toolError(`MEDIA_UPLOAD_FAILED: declared mime_type "${mime_type}" does not match the actual file signature "${sniffed}".`);
			}

			logMediaUploadAttempt(website_id, filename, mime_type, role, sizeCheck.size);

			// Step 1: authenticated plugin /health — discover real capabilities and the real media endpoint.
			const health = await getPluginHealth(website.websiteUrl, website.apiToken);
			if (!health.ok) {
				return toolError(`MEDIA_UPLOAD_FAILED: plugin health check failed (HTTP ${health.status}): ${health.data && health.data.message ? health.data.message : JSON.stringify(health.data)}`);
			}
			if (!health.data.mediaRouteRegistered || !health.data.sourceMediaUploadReady) {
				return toolError('MEDIA_UPLOAD_FAILED: plugin reports the media upload route is not ready on this site. Upgrade the HYPERLINKS SEO plugin on this site first.');
			}
			// Step 1b: safely resolve mediaEndpoint — it may be absolute or relative
			// (with or without a leading slash). Never string-concatenated; only
			// ever built via the URL constructor, and rejected outright if it
			// doesn't resolve to the website's own host.
			const resolvedEndpoint = resolveMediaEndpoint(health.data.mediaEndpoint, website.websiteUrl);
			if (resolvedEndpoint.error) {
				return toolError(`MEDIA_UPLOAD_FAILED: ${resolvedEndpoint.error}`);
			}

			// Step 2: upload the real bytes to the endpoint the plugin itself reported.
			const uploadResp = await callWordPressAbsolute(
				resolvedEndpoint.url,
				website.apiToken,
				{ method: 'POST', body: JSON.stringify({ image_base64, filename, mime_type, alt_text, role }) },
				MEDIA_TIMEOUT_MS
			);

			if (!uploadResp.ok || !uploadResp.data) {
				return toolError(`MEDIA_UPLOAD_FAILED: plugin upload response incomplete (HTTP ${uploadResp.status}): ${uploadResp.data && uploadResp.data.message ? uploadResp.data.message : JSON.stringify(uploadResp.data)}`);
			}
			const parsed = parseUploadResponse(uploadResp.data);
			if (parsed.error) {
				return toolError(`MEDIA_UPLOAD_FAILED: ${parsed.error} (raw response: ${JSON.stringify(uploadResp.data)})`);
			}

			// Step 3: verify via WordPress's own Media REST API — never trust the plugin's claim alone.
			const verifyResp = await verifyAttachment(website.websiteUrl, website.apiToken, parsed.attachmentId);
			if (!verifyResp.ok || !verifyResp.data || verifyResp.data.id !== parsed.attachmentId) {
				return toolError(`MEDIA_UPLOAD_FAILED: could not verify attachment ${parsed.attachmentId} via /wp/v2/media (HTTP ${verifyResp.status}).`);
			}

			const reportedSourceUrl = verifyResp.data.source_url || parsed.sourceUrl;

			// Reject provider/CDN URLs outright — final URLs must be this website's own Media Library.
			let websiteHost = null;
			let sourceHost = null;
			try { websiteHost = new URL(website.websiteUrl).host; } catch (err) { /* leave null */ }
			try { sourceHost = new URL(reportedSourceUrl).host; } catch (err) { /* leave null */ }
			if (!websiteHost || !sourceHost || canonicalHost(sourceHost) !== canonicalHost(websiteHost)) {
				return toolError(`MEDIA_UPLOAD_FAILED: source_url host "${sourceHost}" does not match the website's own host "${websiteHost}" — refusing an externally-hosted or provider URL.`);
			}

			// Step 4: actually download the bytes back and confirm a real, decodable image — catches soft-404s.
			const download = await verifyUploadedImage(reportedSourceUrl);
			if (!download.ok) {
				return toolError(`MEDIA_UPLOAD_FAILED: ${download.reason}`);
			}

			const details = verifyResp.data.media_details || {};

			return toolSuccess(
				`Image uploaded and verified on "${website.websiteName ?? website_id}": ${reportedSourceUrl}`,
				{
					attachment_id: parsed.attachmentId,
					source_url: reportedSourceUrl,
					mime_type: verifyResp.data.mime_type || sniffed,
					width: details.width ?? null,
					height: details.height ?? null,
					file_size_bytes: details.filesize ?? sizeCheck.size,
					role
				}
			);
		}
	);
}

/* -------------------------------------------------------------------- */
/* Express app / Streamable HTTP MCP route                               */
/* -------------------------------------------------------------------- */

const PORT = Number(process.env.PORT || 3000);

for (const key of ['FIREBASE_PROJECT_ID', 'FIREBASE_CLIENT_EMAIL', 'FIREBASE_PRIVATE_KEY']) {
	if (!process.env[key]) {
		console.error(`Missing required environment variable: ${key}`);
		process.exit(1);
	}
}

function buildServer() {
	const server = new McpServer({ name: 'hyperlinks-seo-mcp-server', version: SERVER_VERSION });
	registerHyperlinksSeoTools(server);
	return server;
}

function jsonRpcMethodNotAllowed(res) {
	res.writeHead(405, { 'Content-Type': 'application/json' }).end(
		JSON.stringify({ jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed.' }, id: null })
	);
}

// Fixed in source: the installed SDK does not export createMcpExpressApp.
// The live deploy script currently patches this at container-boot time via
// `sed`; this bundle no longer needs that patch.
const app = express();
app.set('trust proxy', 1);
app.use(helmet());
app.use(express.json({ limit: '20mb' })); // headroom for a 12MB image at ~1.37x base64 overhead plus JSON-RPC envelope

const globalLimiter = rateLimit({
	windowMs: Number(process.env.HTTP_RATE_LIMIT_WINDOW_MS || 60_000),
	max: Number(process.env.HTTP_RATE_LIMIT_MAX || 120),
	standardHeaders: true,
	legacyHeaders: false,
	message: { jsonrpc: '2.0', error: { code: -32000, message: 'Too many requests. Please slow down.' }, id: null }
});
app.use(globalLimiter);

app.get('/health', (req, res) => {
	res.status(200).json({ status: 'ok', service: 'hyperlinks-seo-mcp-server', timestamp: new Date().toISOString() });
});

// Safe, secret-free health surface for external monitoring / deploy verification.
app.get('/healthz', (req, res) => {
	res.status(200).json({
		version: SERVER_VERSION,
		toolCount: TOOL_COUNT,
		uptime: Math.floor((Date.now() - START_TIME) / 1000),
		buildCommit: BUILD_COMMIT
	});
});

app.post('/mcp', async (req, res) => {
	try {
		const server = buildServer();
		const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
		await server.connect(transport);
		await transport.handleRequest(req, res, req.body);
		res.on('close', () => {
			transport.close();
			server.close();
		});
	} catch (err) {
		console.error('Error handling MCP request:', err);
		if (!res.headersSent) {
			res.status(500).json({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal server error' }, id: null });
		}
	}
});
app.get('/mcp', (req, res) => jsonRpcMethodNotAllowed(res));
app.delete('/mcp', (req, res) => jsonRpcMethodNotAllowed(res));

app.listen(PORT, () => {
	console.log(`HYPERLINKS SEO MCP server listening on port ${PORT}`);
	console.log(`[boot] version=${SERVER_VERSION} toolCount=${TOOL_COUNT} buildCommit=${BUILD_COMMIT}`);
	console.log(`MCP endpoint: http://localhost:${PORT}/mcp`);
	console.log(`Health check: http://localhost:${PORT}/health`);
	console.log(`Healthz: http://localhost:${PORT}/healthz`);
});

function shutdown(signal) {
	console.log(`Received ${signal}, shutting down.`);
	process.exit(0);
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
