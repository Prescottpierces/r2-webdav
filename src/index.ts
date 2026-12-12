/**
 * r2-webdav — hardened fork (prescot-hardened).
 *
 * Security model: single-user Basic Auth over HTTPS, one Worker + one R2
 * bucket per application, fail-closed configuration, no CORS, no public
 * routes. See SECURITY-HARDENING.md for the threat model and the full
 * list of changes relative to upstream abersheeran/r2-webdav.
 */

import { DOMParser } from '@xmldom/xmldom';

export interface RateLimitBinding {
	limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
	bucket: R2Bucket;

	// Secrets (wrangler secret put). The Worker refuses to serve anything
	// (fail-closed) unless both are set and PASSWORD is long enough.
	USERNAME?: string;
	PASSWORD?: string;

	// Optional limits, as decimal strings in [vars].
	MAX_UPLOAD_BYTES?: string;
	MAX_STORAGE_BYTES?: string;
	MAX_LIST_ENTRIES?: string;

	// Optional Cloudflare Workers Rate Limiting binding. When bound,
	// failed authentication attempts are rate-limited per client IP.
	AUTH_RATE_LIMITER?: RateLimitBinding;
}

const MIN_PASSWORD_LENGTH = 16;
const MAX_XML_BODY_BYTES = 64 * 1024;
const DEFAULT_MAX_UPLOAD_BYTES = 100_000_000; // Cloudflare Free/Pro request-body ceiling
const DEFAULT_MAX_LIST_ENTRIES = 20_000;
const MAX_DEAD_PROPERTIES = 64;
const MAX_DEAD_PROPERTY_BYTES = 8 * 1024;
const MAX_CUSTOM_METADATA_BYTES = 7_000; // R2 customMetadata total limit is ~8 KB
const MAX_LOCKS_PER_RESOURCE = 16;
const MAX_LOCK_OWNER_LENGTH = 512;
const RECURSIVE_CONCURRENCY = 8;

function parsePositiveInt(value: string | undefined, fallback: number): number {
	if (value === undefined) {
		return fallback;
	}
	let parsed = Number(value);
	return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
}

function maxUploadBytes(env: Env): number {
	return Math.min(parsePositiveInt(env.MAX_UPLOAD_BYTES, DEFAULT_MAX_UPLOAD_BYTES), DEFAULT_MAX_UPLOAD_BYTES);
}

function maxListEntries(env: Env): number {
	return parsePositiveInt(env.MAX_LIST_ENTRIES, DEFAULT_MAX_LIST_ENTRIES);
}

/** Read a request body with a hard byte cap; returns null when exceeded. */
async function readBodyWithLimit(request: Request, limit: number): Promise<ArrayBuffer | null> {
	let contentLength = request.headers.get('Content-Length');
	if (contentLength !== null) {
		let declared = Number(contentLength);
		if (!Number.isSafeInteger(declared) || declared < 0) {
			return null;
		}
		if (declared > limit) {
			return null;
		}
	}
	if (request.body === null) {
		return new ArrayBuffer(0);
	}
	let reader = request.body.getReader();
	let chunks: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		let { done, value } = await reader.read();
		if (done || value === undefined) {
			break;
		}
		total += value.byteLength;
		if (total > limit) {
			await reader.cancel();
			return null;
		}
		chunks.push(value);
	}
	let body = new Uint8Array(total);
	let offset = 0;
	for (let chunk of chunks) {
		body.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return body.buffer;
}

async function readTextWithLimit(request: Request, limit: number): Promise<string | null> {
	let body = await readBodyWithLimit(request, limit);
	return body === null ? null : new TextDecoder().decode(body);
}

/**
 * A resource path is valid when every segment is a plain name: no empty,
 * "." or ".." segments, no control characters, no backslash (Windows
 * clients treat it as a separator), and the whole key fits R2's
 * 1024-byte key limit. The empty path (root collection) is valid.
 */
function isValidResourcePath(resourcePath: string): boolean {
	if (resourcePath === '') {
		return true;
	}
	if (new TextEncoder().encode(resourcePath).byteLength > 1024) {
		return false;
	}
	return resourcePath
		.split('/')
		.every(
			(segment) => segment !== '' && segment !== '.' && segment !== '..' && !/[\\\u0000-\u001f\u007f]/.test(segment),
		);
}

function applySecurityHeaders(response: Response): Response {
	let headers = response.headers;
	headers.set('X-Content-Type-Options', 'nosniff');
	headers.set('Referrer-Policy', 'no-referrer');
	headers.set('X-Frame-Options', 'DENY');
	headers.set('Cross-Origin-Resource-Policy', 'same-origin');
	// Authenticated sync payloads must never be stored by shared caches,
	// whatever Cache-Control a client tried to store with the object.
	headers.set('Cache-Control', 'private, no-store');
	if (!headers.has('Content-Security-Policy')) {
		// Stored files (HTML/SVG/XML) must not execute script in this origin
		// when a browser opens them with cached Basic credentials.
		headers.set('Content-Security-Policy', 'sandbox');
	}
	return response;
}

async function mapWithConcurrency<T>(items: T[], limit: number, fn: (item: T) => Promise<void>): Promise<void> {
	let index = 0;
	let workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
		while (index < items.length) {
			let item = items[index++];
			await fn(item);
		}
	});
	await Promise.all(workers);
}

async function* listAll(bucket: R2Bucket, prefix: string, isRecursive: boolean = false) {
	let cursor: string | undefined = undefined;
	do {
		var r2_objects = await bucket.list({
			prefix: prefix,
			delimiter: isRecursive ? undefined : '/',
			cursor: cursor,
			// @ts-ignore https://developers.cloudflare.com/r2/api/workers/workers-api-reference/#r2listoptions
			include: ['httpMetadata', 'customMetadata'],
		});

		for (let object of r2_objects.objects) {
			yield object;
		}

		if (r2_objects.truncated) {
			cursor = r2_objects.cursor;
			if (cursor === undefined) {
				break;
			}
		}
	} while (r2_objects.truncated);
}

/**
 * Collect a full (paginated) listing, including implicit collections
 * (prefixes with no marker object, reported by R2 as delimitedPrefixes).
 * Returns null when the entry cap is exceeded, so callers fail loudly
 * instead of silently truncating — a truncated PROPFIND can make sync
 * clients believe files were deleted.
 */
async function collectList(
	bucket: R2Bucket,
	prefix: string,
	isRecursive: boolean,
	maxEntries: number,
): Promise<{ objects: R2Object[]; implicitDirs: string[] } | null> {
	let objects: R2Object[] = [];
	let implicitDirs = new Set<string>();
	let cursor: string | undefined = undefined;
	for (;;) {
		let page = await bucket.list({
			prefix: prefix,
			delimiter: isRecursive ? undefined : '/',
			cursor: cursor,
			// @ts-ignore https://developers.cloudflare.com/r2/api/workers/workers-api-reference/#r2listoptions
			include: ['httpMetadata', 'customMetadata'],
		});
		objects.push(...page.objects);
		for (let delimited of page.delimitedPrefixes ?? []) {
			implicitDirs.add(delimited.endsWith('/') ? delimited.slice(0, -1) : delimited);
		}
		if (objects.length + implicitDirs.size > maxEntries) {
			return null;
		}
		if (!page.truncated || page.cursor === undefined) {
			break;
		}
		cursor = page.cursor;
	}
	let markerKeys = new Set(objects.map((object) => object.key));
	return {
		objects,
		implicitDirs: [...implicitDirs].filter((dir) => !markerKeys.has(dir)),
	};
}

type DavProperties = {
	creationdate: string | undefined;
	displayname: string | undefined;
	getcontentlanguage: string | undefined;
	getcontentlength: string | undefined;
	getcontenttype: string | undefined;
	getetag: string | undefined;
	getlastmodified: string | undefined;
	resourcetype: string;
	supportedlock: string;
	lockdiscovery: string;
};

type LockDetails = {
	token: string;
	owner: string | undefined;
	scope: 'exclusive' | 'shared';
	depth: '0' | 'infinity';
	timeout: string;
	expiresAt: number;
	root: string;
};

type DeadProperty = {
	namespaceURI: string;
	localName: string;
	prefix: string | null;
	valueXml: string;
};

type PropfindRequest =
	| {
			mode: 'allprop';
	  }
	| {
			mode: 'propname';
	  }
	| {
			mode: 'prop';
			properties: DeadProperty[];
	  };

type ProppatchOperation = {
	action: 'set' | 'remove';
	property: DeadProperty;
};

const DEFAULT_LOCK_TIMEOUT = 3600;
const MAX_LOCK_TIMEOUT = 24 * 60 * 60; // hardened: was 365 days (lock DoS)
const VALID_LOCK_DEPTHS = ['0', 'infinity'] as const;
const LOCK_METADATA_KEYS = [
	'lock_token',
	'lock_owner',
	'lock_scope',
	'lock_depth',
	'lock_timeout',
	'lock_expires_at',
	'lock_root',
	'lock_records',
];
const RAW_XML_DAV_PROPERTIES = new Set(['resourcetype', 'supportedlock', 'lockdiscovery']);
const DAV_NAMESPACE = 'DAV:';
const DEAD_PROPERTY_PREFIX = 'dead_property:';
const LOCK_RECORDS_METADATA_KEY = 'lock_records';

function escapeXml(value: string): string {
	return value
		.replaceAll('&', '&amp;')
		.replaceAll('<', '&lt;')
		.replaceAll('>', '&gt;')
		.replaceAll('"', '&quot;')
		.replaceAll("'", '&apos;');
}

function getResourceHref(key: string, isCollection: boolean): string {
	const encodeHrefPath = (href: string): string => {
		if (href === '/') {
			return '/';
		}
		return href
			.split('/')
			.map((segment, index) => (index === 0 ? segment : encodeURIComponent(segment)))
			.join('/');
	};

	if (key === '') {
		return '/';
	}
	return encodeHrefPath(`/${key + (isCollection ? '/' : '')}`);
}

function decodeResourcePath(pathname: string): string {
	let resourcePath = pathname.slice(1);
	resourcePath = resourcePath.endsWith('/') ? resourcePath.slice(0, -1) : resourcePath;
	if (resourcePath === '') {
		return '';
	}
	return resourcePath
		.split('/')
		.map((segment) => {
			try {
				return decodeURIComponent(segment);
			} catch {
				return segment;
			}
		})
		.join('/');
}

function getParentPath(resourcePath: string): string {
	let normalizedPath = resourcePath.endsWith('/') ? resourcePath.slice(0, -1) : resourcePath;
	return normalizedPath.split('/').slice(0, -1).join('/');
}

async function hasCollectionResource(bucket: R2Bucket, resourcePath: string): Promise<boolean> {
	if (resourcePath === '') {
		return true;
	}

	let resource = await bucket.head(resourcePath);
	if (resource !== null) {
		return resource.customMetadata?.resourcetype === '<collection />';
	}

	let descendants = await bucket.list({
		prefix: resourcePath + '/',
		limit: 1,
	});
	return descendants.objects.length > 0;
}

function parseDestinationPath(destinationHeader: string, requestUrl: string): string | null {
	try {
		let destinationUrl = new URL(destinationHeader, requestUrl);
		if (destinationUrl.origin !== new URL(requestUrl).origin) {
			return null;
		}
		let destinationPath = decodeResourcePath(destinationUrl.pathname);
		return isValidResourcePath(destinationPath) ? destinationPath : null;
	} catch {
		return null;
	}
}

function isSameOrDescendantPath(resourcePath: string, destinationPath: string): boolean {
	if (destinationPath === resourcePath) {
		return true;
	}
	if (resourcePath === '') {
		return destinationPath !== '';
	}
	return destinationPath.startsWith(`${resourcePath}/`);
}

function createdResponse(
	resourcePath: string,
	isCollection: boolean,
	body: BodyInit | null = '',
	headers: HeadersInit = {},
): Response {
	let responseHeaders = new Headers(headers);
	responseHeaders.set('Location', getResourceHref(resourcePath, isCollection));
	return new Response(body, {
		status: 201,
		headers: responseHeaders,
	});
}

function renderDavProperty(propName: string, value: string): string {
	let content = RAW_XML_DAV_PROPERTIES.has(propName) ? value : escapeXml(value);
	return `<${propName}>${content}</${propName}>`;
}

function serializeNodeChildren(node: Node): string {
	let xml = '';
	for (let child = node.firstChild; child !== null; child = child.nextSibling) {
		xml += child.toString();
	}
	return xml;
}

function getDeadPropertyKey(namespaceURI: string, localName: string): string {
	return `${DEAD_PROPERTY_PREFIX}${encodeURIComponent(namespaceURI)}:${encodeURIComponent(localName)}`;
}

function parseDeadProperty(value: string): DeadProperty | null {
	try {
		let parsed = JSON.parse(value) as Partial<DeadProperty>;
		if (
			typeof parsed.namespaceURI !== 'string' ||
			typeof parsed.localName !== 'string' ||
			typeof parsed.valueXml !== 'string' ||
			(parsed.prefix !== null && typeof parsed.prefix !== 'string') ||
			!isValidXmlTagName(parsed.localName) ||
			(parsed.prefix !== null && parsed.prefix !== undefined && !isValidXmlTagName(parsed.prefix))
		) {
			return null;
		}
		return {
			namespaceURI: parsed.namespaceURI,
			localName: parsed.localName,
			prefix: parsed.prefix ?? null,
			valueXml: parsed.valueXml,
		};
	} catch {
		return null;
	}
}

function getDeadProperty(
	metadata: Record<string, string> | undefined,
	namespaceURI: string,
	localName: string,
): DeadProperty | null {
	let value = metadata?.[getDeadPropertyKey(namespaceURI, localName)];
	if (value === undefined) {
		return null;
	}
	return parseDeadProperty(value);
}

function getDeadProperties(metadata: Record<string, string> | undefined): DeadProperty[] {
	if (metadata === undefined) {
		return [];
	}
	return Object.entries(metadata)
		.filter(([key]) => key.startsWith(DEAD_PROPERTY_PREFIX))
		.flatMap(([, value]) => {
			let property = parseDeadProperty(value);
			return property === null ? [] : [property];
		});
}

function renderPropertyElement(property: DeadProperty): string {
	let qualifiedName = property.prefix ? `${property.prefix}:${property.localName}` : property.localName;
	let namespaceDeclaration =
		property.namespaceURI === ''
			? ' xmlns=""'
			: property.prefix
				? ` xmlns:${property.prefix}="${escapeXml(property.namespaceURI)}"`
				: ` xmlns="${escapeXml(property.namespaceURI)}"`;
	return `<${qualifiedName}${namespaceDeclaration}>${property.valueXml}</${qualifiedName}>`;
}

function renderEmptyPropertyElement(property: DeadProperty): string {
	let qualifiedName = property.prefix ? `${property.prefix}:${property.localName}` : property.localName;
	let namespaceDeclaration =
		property.namespaceURI === ''
			? ' xmlns=""'
			: property.prefix
				? ` xmlns:${property.prefix}="${escapeXml(property.namespaceURI)}"`
				: ` xmlns="${escapeXml(property.namespaceURI)}"`;
	return `<${qualifiedName}${namespaceDeclaration} />`;
}

function getElementProperty(element: Element): DeadProperty | null {
	if (element.prefix && (element.namespaceURI === null || element.namespaceURI === '')) {
		return null;
	}
	return {
		namespaceURI: element.namespaceURI ?? '',
		localName: element.localName,
		prefix: element.prefix,
		valueXml: serializeNodeChildren(element),
	};
}

function parseXmlDocument(body: string): Document | null {
	// WebDAV request bodies never need a DTD. Rejecting DOCTYPE outright
	// removes entity-expansion / external-entity surface from the parser.
	if (/<!DOCTYPE/i.test(body) || /<!ENTITY/i.test(body)) {
		return null;
	}
	let errors: string[] = [];
	let document = new DOMParser({
		errorHandler: {
			warning: () => {},
			error: (message) => errors.push(message),
			fatalError: (message) => errors.push(message),
		},
	}).parseFromString(body, 'application/xml');
	if (errors.length > 0) {
		return null;
	}
	return document;
}

function getChildElements(element: Element): Element[] {
	let children: Element[] = [];
	for (let child = element.firstChild; child !== null; child = child.nextSibling) {
		if (child.nodeType === child.ELEMENT_NODE) {
			children.push(child as Element);
		}
	}
	return children;
}

function parsePropfindRequest(body: string): PropfindRequest | null {
	if (body.trim() === '') {
		return { mode: 'allprop' };
	}
	let document = parseXmlDocument(body);
	if (document === null || document.documentElement.localName.toLowerCase() !== 'propfind') {
		return null;
	}
	let propfindChildren = getChildElements(document.documentElement);
	if (propfindChildren.some((child) => child.localName.toLowerCase() === 'propname')) {
		return { mode: 'propname' };
	}
	let propElement = propfindChildren.find((child) => child.localName.toLowerCase() === 'prop');
	if (propElement !== undefined) {
		let properties = getChildElements(propElement).map(getElementProperty);
		if (properties.some((property) => property === null)) {
			return null;
		}
		return {
			mode: 'prop',
			properties: properties as DeadProperty[],
		};
	}
	if (propfindChildren.some((child) => child.localName.toLowerCase() === 'allprop')) {
		return { mode: 'allprop' };
	}
	return null;
}

function parseProppatchRequest(body: string): { operations: ProppatchOperation[] } | null {
	let document = parseXmlDocument(body);
	if (document === null || document.documentElement.localName.toLowerCase() !== 'propertyupdate') {
		return null;
	}
	let operations: ProppatchOperation[] = [];
	for (const actionElement of getChildElements(document.documentElement)) {
		let action = actionElement.localName.toLowerCase();
		if (action !== 'set' && action !== 'remove') {
			continue;
		}
		let propElement = getChildElements(actionElement).find((child) => child.localName.toLowerCase() === 'prop');
		if (propElement === undefined) {
			continue;
		}
		for (const propertyElement of getChildElements(propElement)) {
			let property = getElementProperty(propertyElement);
			if (property === null) {
				return null;
			}
			operations.push({ action, property });
		}
	}
	return { operations };
}

function getSupportedLock(): string {
	return [
		'<lockentry><lockscope><exclusive /></lockscope><locktype><write /></locktype></lockentry>',
		'<lockentry><lockscope><shared /></lockscope><locktype><write /></locktype></lockentry>',
	].join('');
}

function determineLockDepth(
	resourceType: string | undefined,
	depthHeader: (typeof VALID_LOCK_DEPTHS)[number] | null,
): '0' | 'infinity' {
	if (resourceType === '<collection />') {
		return depthHeader ?? 'infinity';
	}
	return depthHeader === 'infinity' ? 'infinity' : '0';
}

function normalizeLockToken(lockToken: string): string {
	return lockToken
		.trim()
		.replace(/^<|>$/g, '')
		.replace(/^(?:urn:uuid:|opaquelocktoken:)/, '');
}

function normalizeLockDetails(lockDetails: Partial<LockDetails> & Pick<LockDetails, 'token'>): LockDetails | null {
	let expiresAt = Number(lockDetails.expiresAt ?? 0);
	if (!Number.isFinite(expiresAt) || expiresAt <= 0) {
		expiresAt = Date.now() + DEFAULT_LOCK_TIMEOUT * 1000;
	}
	if (expiresAt <= Date.now()) {
		return null;
	}

	return {
		token: lockDetails.token,
		owner: lockDetails.owner,
		scope: lockDetails.scope === 'shared' ? 'shared' : 'exclusive',
		depth: lockDetails.depth === 'infinity' ? 'infinity' : '0',
		timeout: lockDetails.timeout ?? `Second-${DEFAULT_LOCK_TIMEOUT}`,
		expiresAt,
		root: lockDetails.root ?? '/',
	};
}

function getLockDetails(customMetadata: Record<string, string> | undefined): LockDetails[] {
	let records = customMetadata?.[LOCK_RECORDS_METADATA_KEY];
	if (records !== undefined) {
		try {
			let parsed = JSON.parse(records);
			if (Array.isArray(parsed)) {
				return parsed.flatMap((lockDetails) => {
					if (lockDetails && typeof lockDetails === 'object' && typeof lockDetails.token === 'string') {
						let normalized = normalizeLockDetails(lockDetails as Partial<LockDetails> & Pick<LockDetails, 'token'>);
						return normalized === null ? [] : [normalized];
					}
					return [];
				});
			}
		} catch {}
	}

	let token = customMetadata?.lock_token;
	if (token === undefined) {
		return [];
	}

	let normalized = normalizeLockDetails({
		token,
		owner: customMetadata?.lock_owner,
		scope: customMetadata?.lock_scope === 'shared' ? 'shared' : 'exclusive',
		depth: customMetadata?.lock_depth === 'infinity' ? 'infinity' : '0',
		timeout: customMetadata?.lock_timeout ?? `Second-${DEFAULT_LOCK_TIMEOUT}`,
		expiresAt: Number(customMetadata?.lock_expires_at ?? 0),
		root: customMetadata?.lock_root ?? '/',
	});
	return normalized === null ? [] : [normalized];
}

function getLockDiscovery(lockDetails: LockDetails | LockDetails[]): string {
	let lockDetailList = Array.isArray(lockDetails) ? lockDetails : [lockDetails];
	return lockDetailList
		.map(
			(lockDetail) =>
				`<activelock><locktype><write /></locktype><lockscope><${lockDetail.scope} /></lockscope><depth>${lockDetail.depth}</depth>${lockDetail.owner ? `<owner>${escapeXml(lockDetail.owner)}</owner>` : ''}<timeout>${escapeXml(lockDetail.timeout)}</timeout><locktoken><href>urn:uuid:${escapeXml(lockDetail.token)}</href></locktoken><lockroot><href>${escapeXml(lockDetail.root)}</href></lockroot></activelock>`,
		)
		.join('');
}

function stripLockMetadata(customMetadata: Record<string, string> | undefined): Record<string, string> {
	let metadata = customMetadata ? { ...customMetadata } : {};
	for (const key of LOCK_METADATA_KEYS) {
		delete metadata[key];
	}
	return metadata;
}

function withLockMetadata(
	customMetadata: Record<string, string> | undefined,
	lockDetails: LockDetails | LockDetails[],
): Record<string, string> {
	let lockDetailList = Array.isArray(lockDetails) ? lockDetails : [lockDetails];
	if (lockDetailList.length === 0) {
		return stripLockMetadata(customMetadata);
	}
	return {
		...stripLockMetadata(customMetadata),
		[LOCK_RECORDS_METADATA_KEY]: JSON.stringify(lockDetailList),
	};
}

function getPreservedCustomMetadata(customMetadata: Record<string, string> | undefined): Record<string, string> {
	let lockDetails = getLockDetails(customMetadata);
	if (lockDetails.length === 0) {
		return stripLockMetadata(customMetadata);
	}
	return withLockMetadata(customMetadata, lockDetails);
}

const DAV_LIVE_PROPERTIES = new Set([
	'creationdate',
	'displayname',
	'getcontentlanguage',
	'getcontentlength',
	'getcontenttype',
	'getetag',
	'getlastmodified',
	'resourcetype',
	'supportedlock',
	'lockdiscovery',
]);

function isProtectedProperty(propName: string | DeadProperty): boolean {
	let localPropName = typeof propName === 'string' ? (propName.split(':').pop() ?? propName) : propName.localName;
	if (LOCK_METADATA_KEYS.includes(localPropName)) {
		return true;
	}
	// Live DAV properties must not be shadowed by dead properties.
	return (
		typeof propName !== 'string' && propName.namespaceURI === DAV_NAMESPACE && DAV_LIVE_PROPERTIES.has(localPropName)
	);
}

function isValidXmlTagName(propName: string): boolean {
	return /^[A-Za-z_][A-Za-z0-9._:-]*$/.test(propName);
}

function parseTimeout(timeoutHeader: string | null): { timeout: string; expiresAt: number } {
	if (timeoutHeader === null) {
		return {
			timeout: `Second-${DEFAULT_LOCK_TIMEOUT}`,
			expiresAt: Date.now() + DEFAULT_LOCK_TIMEOUT * 1000,
		};
	}

	for (const item of timeoutHeader.split(',').map((value) => value.trim())) {
		if (item.toLowerCase() === 'infinite') {
			return {
				timeout: `Second-${MAX_LOCK_TIMEOUT}`,
				expiresAt: Date.now() + MAX_LOCK_TIMEOUT * 1000,
			};
		}

		let seconds = Number(item.match(/^Second-(\d+)$/i)?.[1] ?? NaN);
		if (Number.isFinite(seconds) && seconds > 0) {
			seconds = Math.min(seconds, MAX_LOCK_TIMEOUT);
			return {
				timeout: `Second-${seconds}`,
				expiresAt: Date.now() + seconds * 1000,
			};
		}
	}

	return {
		timeout: `Second-${DEFAULT_LOCK_TIMEOUT}`,
		expiresAt: Date.now() + DEFAULT_LOCK_TIMEOUT * 1000,
	};
}

function getRequestLockTokens(request: Request): string[] {
	let lockTokens: string[] = [];
	let directLockToken = request.headers.get('Lock-Token');
	if (directLockToken) {
		lockTokens.push(normalizeLockToken(directLockToken));
	}

	let ifHeader = request.headers.get('If');
	if (ifHeader) {
		for (const match of ifHeader.matchAll(/<([^>]+)>/g)) {
			let token = normalizeLockToken(match[1]);
			if (token !== '') {
				lockTokens.push(token);
			}
		}
	}

	return [...new Set(lockTokens)];
}

function hasAlwaysFalseIfCondition(request: Request): boolean {
	let ifHeader = request.headers.get('If') ?? '';
	return ifHeader.includes('<DAV:no-lock>') && !ifHeader.includes('Not <DAV:no-lock>');
}

function timingSafeEqual(left: Uint8Array, right: Uint8Array): boolean {
	if (left.byteLength !== right.byteLength) {
		return false;
	}
	let mismatch = 0;
	for (let index = 0; index < left.byteLength; index++) {
		mismatch |= left[index] ^ right[index];
	}
	return mismatch === 0;
}

function findChildElement(element: Element, localName: string): Element | null {
	let lowerCaseLocalName = localName.toLowerCase();
	for (const child of getChildElements(element)) {
		if (child.localName.toLowerCase() === lowerCaseLocalName) {
			return child;
		}
	}
	return null;
}

function findDescendantElement(element: Element, localName: string): Element | null {
	let lowerCaseLocalName = localName.toLowerCase();
	// Iterative traversal: the body is client-controlled, and deeply nested XML
	// would overflow the call stack with a recursive implementation.
	let stack: Element[] = [element];
	while (stack.length > 0) {
		let current = stack.pop() as Element;
		for (const child of getChildElements(current)) {
			if (child.localName.toLowerCase() === lowerCaseLocalName) {
				return child;
			}
			stack.push(child);
		}
	}
	return null;
}

function parseLockRequestBody(body: string): { scope: 'exclusive' | 'shared'; owner: string | undefined } | null {
	let document: Document | null;
	try {
		document = parseXmlDocument(body);
		// Match on local names so namespace-prefixed elements (e.g. macOS webdavfs's
		// <D:locktype><D:write/></D:locktype>) are recognized as well as unprefixed ones.
		if (document === null || document.documentElement === null) {
			return null;
		}
		if (findDescendantElement(document.documentElement, 'write') === null) {
			return null;
		}
		let lockscopeElement = findDescendantElement(document.documentElement, 'lockscope');
		let scope: 'exclusive' | 'shared' = 'exclusive';
		if (lockscopeElement !== null && findChildElement(lockscopeElement, 'shared') !== null) {
			scope = 'shared';
		}
		let ownerElement = findDescendantElement(document.documentElement, 'owner');
		let owner = ownerElement === null ? undefined : serializeNodeChildren(ownerElement).trim();
		return {
			scope,
			owner: owner === '' ? undefined : owner,
		};
	} catch {
		// Hostile bodies can make the XML parser itself throw (e.g. its internal
		// tree normalization on extreme nesting); degrade to a 400, not a 500.
		return null;
	}
}

function fromR2Object(object: R2Object | null | undefined): DavProperties {
	if (object === null || object === undefined) {
		return {
			creationdate: new Date().toUTCString(),
			displayname: undefined,
			getcontentlanguage: undefined,
			getcontentlength: '0',
			getcontenttype: undefined,
			getetag: undefined,
			getlastmodified: new Date().toUTCString(),
			resourcetype: '<collection />',
			supportedlock: getSupportedLock(),
			lockdiscovery: '',
		};
	}

	let isCollection = object.customMetadata?.resourcetype === '<collection />';
	let lockDetails = getLockDetails(object.customMetadata);
	return {
		creationdate: object.uploaded.toUTCString(),
		displayname: object.key.split('/').pop(),
		getcontentlanguage: object.httpMetadata?.contentLanguage,
		getcontentlength: object.size.toString(),
		getcontenttype: object.httpMetadata?.contentType,
		getetag: object.httpEtag ?? `"${object.etag}"`,
		getlastmodified: object.uploaded.toUTCString(),
		resourcetype: object.customMetadata?.resourcetype ?? '',
		supportedlock: getSupportedLock(),
		lockdiscovery:
			lockDetails.length === 0
				? ''
				: getLockDiscovery(
						lockDetails.map((lockDetail) => ({
							...lockDetail,
							root: getResourceHref(object.key, isCollection),
						})),
					),
	};
}

function getLivePropertyValue(object: R2Object | null, property: DeadProperty): string | undefined {
	if (property.namespaceURI !== DAV_NAMESPACE) {
		return undefined;
	}
	return fromR2Object(object)[property.localName as keyof DavProperties];
}

function renderPropstat(status: string, properties: string[]): string {
	if (properties.length === 0) {
		return '';
	}
	return `
		<propstat>
			<prop>
			${properties.join('\n				')}
			</prop>
			<status>${status}</status>
		</propstat>`;
}

function make_resource_path(request: Request): string {
	return decodeResourcePath(new URL(request.url).pathname);
}

async function assertLockPermission(
	request: Request,
	bucket: R2Bucket,
	resourcePath: string,
	options: { ignoreSharedLocksOnTarget?: boolean } = {},
): Promise<Response | null> {
	if (hasAlwaysFalseIfCondition(request)) {
		return new Response('Precondition Failed', { status: 412 });
	}
	let lockTokens = getRequestLockTokens(request);
	let candidates: string[] = [];

	for (let current = resourcePath; current !== ''; current = current.split('/').slice(0, -1).join('/')) {
		candidates.push(current);
	}

	for (const candidate of candidates) {
		let object = await bucket.head(candidate);
		let lockDetails = getLockDetails(object?.customMetadata).filter(
			(lockDetail) =>
				(candidate === resourcePath || lockDetail.depth === 'infinity') &&
				!(options.ignoreSharedLocksOnTarget && candidate === resourcePath && lockDetail.scope === 'shared'),
		);
		if (lockDetails.length === 0) {
			continue;
		}

		if (!lockDetails.some((lockDetail) => lockTokens.includes(lockDetail.token))) {
			return new Response('Locked', { status: 423 });
		}
	}

	return null;
}

async function assertRecursiveDeletePermission(
	request: Request,
	bucket: R2Bucket,
	resourcePath: string,
	env: Env,
): Promise<Response | null> {
	let lockResponse = await assertLockPermission(request, bucket, resourcePath);
	if (lockResponse !== null) {
		return lockResponse;
	}

	let lockTokens = getRequestLockTokens(request);
	let prefix = resourcePath === '' ? '' : resourcePath + '/';
	let seen = 0;
	for await (let descendant of listAll(bucket, prefix, true)) {
		if (++seen > maxListEntries(env)) {
			return new Response('Insufficient Storage', { status: 507 });
		}
		let lockDetails = getLockDetails(descendant.customMetadata);
		if (lockDetails.length > 0 && !lockDetails.some((lockDetail) => lockTokens.includes(lockDetail.token))) {
			return new Response('Locked', { status: 423 });
		}
	}

	return null;
}

async function findMatchingLock(
	request: Request,
	bucket: R2Bucket,
	resourcePath: string,
): Promise<{ resource: R2Object; lockDetails: LockDetails } | null> {
	let lockTokens = getRequestLockTokens(request);
	for (let current = resourcePath; ; current = current.split('/').slice(0, -1).join('/')) {
		let resource = await bucket.head(current);
		let lockDetails = getLockDetails(resource?.customMetadata).find(
			(lockDetail) =>
				lockTokens.includes(lockDetail.token) && (current === resourcePath || lockDetail.depth === 'infinity'),
		);
		if (resource !== null && lockDetails !== undefined) {
			return { resource, lockDetails };
		}
		if (current === '') {
			break;
		}
	}
	return null;
}

async function handle_head(request: Request, bucket: R2Bucket, env: Env): Promise<Response> {
	let response = await handle_get(request, bucket, env);
	return new Response(null, {
		status: response.status,
		statusText: response.statusText,
		headers: response.headers,
	});
}

const DANGEROUS_CONTENT_TYPES = new Set(['text/html', 'application/xhtml+xml', 'image/svg+xml']);

async function handle_get(request: Request, bucket: R2Bucket, env: Env): Promise<Response> {
	let resource_path = make_resource_path(request);
	let isTrailingSlash = new URL(request.url).pathname.endsWith('/');

	if (isTrailingSlash) {
		if (resource_path !== '' && !(await hasCollectionResource(bucket, resource_path))) {
			return new Response('Not Found', { status: 404 });
		}

		let prefix = resource_path === '' ? '' : `${resource_path}/`;
		let listing = await collectList(bucket, prefix, false, maxListEntries(env));
		if (listing === null) {
			return new Response('Insufficient Storage', { status: 507 });
		}

		let page = '';
		if (resource_path !== '') {
			page += `<a href="../">..</a><br>`;
		}
		for (let dir of listing.implicitDirs) {
			let href = getResourceHref(dir, true);
			page += `<a href="${escapeXml(href)}">${escapeXml(dir.slice(prefix.length))}/</a><br>`;
		}
		for (const object of listing.objects) {
			if (object.key === resource_path) {
				continue;
			}
			let isCollection = object.customMetadata?.resourcetype === '<collection />';
			let href = getResourceHref(object.key, isCollection);
			page += `<a href="${escapeXml(href)}">${escapeXml(object.key.slice(prefix.length))}${isCollection ? '/' : ''}</a><br>`;
		}
		var pageSource = `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>R2Storage</title><style>*{box-sizing:border-box;}body{padding:10px;font-family:'Segoe UI','Circular','Roboto','Lato','Helvetica Neue','Arial Rounded MT Bold','sans-serif';}a{display:inline-block;width:100%;color:#000;text-decoration:none;padding:5px 10px;cursor:pointer;border-radius:5px;}a:hover{background-color:#60C590;color:white;}a[href="../"]{background-color:#cbd5e1;}</style></head><body><h1>R2 Storage</h1><div>${page}</div></body></html>`;

		return new Response(pageSource, {
			status: 200,
			headers: {
				'Content-Type': 'text/html; charset=utf-8',
				'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; sandbox",
			},
		});
	}

	// A collection addressed without a trailing slash redirects to the
	// slash form instead of returning the empty marker object as a file.
	let head = await bucket.head(resource_path);
	if (head !== null && head.customMetadata?.resourcetype === '<collection />') {
		return new Response(null, {
			status: 301,
			headers: { Location: getResourceHref(resource_path, true) },
		});
	}

	let object = await bucket.get(resource_path, {
		onlyIf: request.headers,
		range: request.headers,
	});

	let isR2ObjectBody = (object: R2Object | R2ObjectBody): object is R2ObjectBody => {
		return 'body' in object;
	};

	if (object === null) {
		return new Response('Not Found', { status: 404 });
	} else if (!isR2ObjectBody(object)) {
		// A satisfied If-None-Match means "not modified"; every other failed precondition is 412.
		return new Response(null, {
			status: request.headers.has('If-None-Match') ? 304 : 412,
			headers: { ETag: object.httpEtag ?? `"${object.etag}"` },
		});
	} else {
		const { rangeOffset, rangeEnd } = calcContentRange(object);
		const contentLength = rangeEnd - rangeOffset + 1;
		const rangeRequested = request.headers.has('Range') && object.range !== undefined;
		const contentType = object.httpMetadata?.contentType ?? 'application/octet-stream';
		const baseContentType = contentType.split(';')[0].trim().toLowerCase();
		return new Response(object.body, {
			status: rangeRequested ? 206 : 200,
			headers: {
				'Accept-Ranges': 'bytes',
				'Content-Type': contentType,
				'Content-Length': contentLength.toString(),
				ETag: object.httpEtag ?? `"${object.etag}"`,
				'Last-Modified': object.uploaded.toUTCString(),
				...(rangeRequested ? { 'Content-Range': `bytes ${rangeOffset}-${rangeEnd}/${object.size}` } : {}),
				// Script-capable stored types are forced to download; the
				// sandbox CSP (added centrally) is the second layer.
				...(DANGEROUS_CONTENT_TYPES.has(baseContentType) ? { 'Content-Disposition': 'attachment' } : {}),
			},
		});
	}
}

function calcContentRange(object: R2ObjectBody) {
	let rangeOffset = 0;
	let rangeEnd = object.size - 1;
	if (object.range) {
		if ('suffix' in object.range) {
			// Case 3: {suffix: number}
			rangeOffset = object.size - object.range.suffix;
		} else {
			// Case 1: {offset: number, length?: number}
			// Case 2: {offset?: number, length: number}
			rangeOffset = object.range.offset ?? 0;
			let length = object.range.length ?? object.size - rangeOffset;
			rangeEnd = Math.min(rangeOffset + length - 1, object.size - 1);
		}
	}
	return { rangeOffset, rangeEnd };
}

function sanitizeContentType(value: string | null): string {
	if (value === null) {
		return 'application/octet-stream';
	}
	let trimmed = value.trim();
	// Only a plain media type with simple parameters; anything else is
	// dropped so stored metadata cannot smuggle header-like content.
	return /^[\w.+-]+\/[\w.+-]+(\s*;\s*[\w-]+=[\w.+-]+)*$/.test(trimmed) && trimmed.length <= 128
		? trimmed
		: 'application/octet-stream';
}

async function handle_put(request: Request, bucket: R2Bucket, env: Env): Promise<Response> {
	if (new URL(request.url).pathname.endsWith('/')) {
		return new Response('Method Not Allowed', { status: 405 });
	}

	let resource_path = make_resource_path(request);
	if (resource_path === '') {
		return new Response('Method Not Allowed', { status: 405 });
	}
	let lockResponse = await assertLockPermission(request, bucket, resource_path);
	if (lockResponse !== null) {
		return lockResponse;
	}
	let existing = await bucket.head(resource_path);
	if (existing !== null && existing.customMetadata?.resourcetype === '<collection />') {
		// Refuse to turn a collection marker into a file (orphans children).
		return new Response('Method Not Allowed', { status: 405 });
	}

	let dirpath = getParentPath(resource_path);
	if (!(await hasCollectionResource(bucket, dirpath))) {
		return new Response('Conflict', { status: 409 });
	}

	let limit = maxUploadBytes(env);
	let body = await readBodyWithLimit(request, limit);
	if (body === null) {
		return new Response('Payload Too Large', { status: 413 });
	}

	let maxStorage = parsePositiveInt(env.MAX_STORAGE_BYTES, 0);
	if (maxStorage > 0) {
		let total = 0;
		let seen = 0;
		for await (let object of listAll(bucket, '', true)) {
			total += object.size;
			if (++seen > maxListEntries(env)) {
				return new Response('Insufficient Storage', { status: 507 });
			}
		}
		if (total - (existing?.size ?? 0) + body.byteLength > maxStorage) {
			return new Response('Insufficient Storage', { status: 507 });
		}
	}

	// Only Content-Type is taken from the client. Cache-Control,
	// Content-Disposition, Content-Encoding etc. are deliberately not
	// stored, so a sync client cannot poison how objects are served.
	let result = await bucket.put(resource_path, body, {
		onlyIf: request.headers,
		httpMetadata: { contentType: sanitizeContentType(request.headers.get('Content-Type')) },
		customMetadata: getPreservedCustomMetadata(existing?.customMetadata),
	});
	if (result === null) {
		// A conditional PUT (If-Match / If-None-Match / ...) failed:
		// report the conflict instead of silently pretending success.
		return new Response('Precondition Failed', { status: 412 });
	}
	return new Response(null, {
		status: existing === null ? 201 : 204,
		headers: {
			ETag: result.httpEtag ?? `"${result.etag}"`,
			'Last-Modified': result.uploaded.toUTCString(),
		},
	});
}

/** Recursively delete a resource (file, collection, or implicit dir). */
async function deleteResourceRecursive(
	bucket: R2Bucket,
	resourcePath: string,
	env: Env,
): Promise<'deleted' | 'not-found' | 'too-many'> {
	let resource = await bucket.head(resourcePath);
	let listing = await collectList(bucket, resourcePath + '/', true, maxListEntries(env));
	if (listing === null) {
		return 'too-many';
	}
	if (resource === null && listing.objects.length === 0) {
		return 'not-found';
	}
	let keys = listing.objects.map((object) => object.key);
	for (let i = 0; i < keys.length; i += 1000) {
		await bucket.delete(keys.slice(i, i + 1000));
	}
	if (resource !== null) {
		await bucket.delete(resourcePath);
	}
	return 'deleted';
}

async function handle_delete(request: Request, bucket: R2Bucket, env: Env): Promise<Response> {
	let resource_path = make_resource_path(request);
	if (resource_path === '') {
		// Deleting the root would wipe the whole bucket; no sync client
		// legitimately needs this.
		return new Response('Forbidden', { status: 403 });
	}
	let lockResponse = await assertRecursiveDeletePermission(request, bucket, resource_path, env);
	if (lockResponse !== null) {
		return lockResponse;
	}

	let result = await deleteResourceRecursive(bucket, resource_path, env);
	if (result === 'not-found') {
		return new Response('Not Found', { status: 404 });
	}
	if (result === 'too-many') {
		return new Response('Insufficient Storage', { status: 507 });
	}
	return new Response(null, { status: 204 });
}

async function handle_mkcol(request: Request, bucket: R2Bucket, env: Env): Promise<Response> {
	let body = await readBodyWithLimit(request, 0);
	if (body === null || body.byteLength > 0) {
		return new Response('Unsupported Media Type', { status: 415 });
	}

	let resource_path = make_resource_path(request);
	if (resource_path === '') {
		return new Response('Method Not Allowed', { status: 405 });
	}
	let lockResponse = await assertLockPermission(request, bucket, resource_path);
	if (lockResponse !== null) {
		return lockResponse;
	}

	let resource = await bucket.head(resource_path);
	if (resource !== null || (await hasCollectionResource(bucket, resource_path))) {
		return new Response('Method Not Allowed', { status: 405 });
	}

	let parent_dir = getParentPath(resource_path);
	if (!(await hasCollectionResource(bucket, parent_dir))) {
		return new Response('Conflict', { status: 409 });
	}

	await bucket.put(resource_path, new Uint8Array(), {
		customMetadata: { resourcetype: '<collection />' },
	});
	return new Response('', { status: 201 });
}

function generate_propfind_response(
	object: R2Object | null,
	propfindRequest: PropfindRequest,
	hrefOverride?: string,
): string {
	let href =
		hrefOverride ??
		(object === null ? '/' : getResourceHref(object.key, object.customMetadata?.resourcetype === '<collection />'));
	let deadProperties = getDeadProperties(object?.customMetadata);
	let liveProperties = Object.entries(fromR2Object(object)).flatMap(([key, value]) =>
		value === undefined ? [] : [renderDavProperty(key, value)],
	);

	let okProperties: string[] = [];
	let missingProperties: string[] = [];

	switch (propfindRequest.mode) {
		case 'allprop': {
			okProperties = [...liveProperties, ...deadProperties.map(renderPropertyElement)];
			break;
		}
		case 'propname': {
			okProperties = [
				...Object.entries(fromR2Object(object)).flatMap(([key, value]) =>
					value === undefined ? [] : [renderDavProperty(key, '')],
				),
				...deadProperties.map((property) => renderEmptyPropertyElement({ ...property, valueXml: '' })),
			];
			break;
		}
		case 'prop': {
			for (const property of propfindRequest.properties) {
				let liveValue = getLivePropertyValue(object, property);
				if (liveValue !== undefined) {
					okProperties.push(renderDavProperty(property.localName, liveValue));
					continue;
				}
				let deadProperty = getDeadProperty(object?.customMetadata, property.namespaceURI, property.localName);
				if (deadProperty !== null) {
					okProperties.push(renderPropertyElement(deadProperty));
				} else {
					missingProperties.push(renderEmptyPropertyElement({ ...property, valueXml: '' }));
				}
			}
			break;
		}
	}

	return `
	<response>
		<href>${escapeXml(href)}</href>${renderPropstat('HTTP/1.1 200 OK', okProperties)}${renderPropstat('HTTP/1.1 404 Not Found', missingProperties)}
	</response>`;
}

async function handle_propfind(request: Request, bucket: R2Bucket, env: Env): Promise<Response> {
	let resource_path = make_resource_path(request);
	let body = await readTextWithLimit(request, MAX_XML_BODY_BYTES);
	if (body === null) {
		return new Response('Payload Too Large', { status: 413 });
	}
	let propfindRequest = parsePropfindRequest(body);
	if (propfindRequest === null) {
		return new Response('Bad Request', { status: 400 });
	}

	let depth = (request.headers.get('Depth') ?? 'infinity').trim().toLowerCase();
	if (depth !== '0' && depth !== '1' && depth !== 'infinity') {
		return new Response('Bad Request', { status: 400 });
	}

	let is_collection: boolean;
	let page = `<?xml version="1.0" encoding="utf-8"?>
<multistatus xmlns="DAV:">`;

	if (resource_path === '') {
		page += generate_propfind_response(null, propfindRequest);
		is_collection = true;
	} else {
		let object = await bucket.head(resource_path);
		if (object === null) {
			if (!(await hasCollectionResource(bucket, resource_path))) {
				return new Response('Not Found', { status: 404 });
			}
			// Implicit collection (children exist, no marker object).
			is_collection = true;
			page += generate_propfind_response(null, propfindRequest, getResourceHref(resource_path, true));
		} else {
			is_collection = object.customMetadata?.resourcetype === '<collection />';
			page += generate_propfind_response(object, propfindRequest);
		}
	}

	if (is_collection && depth !== '0') {
		let prefix = resource_path === '' ? '' : resource_path + '/';
		let listing = await collectList(bucket, prefix, depth === 'infinity', maxListEntries(env));
		if (listing === null) {
			// Never silently truncate: sync clients would read missing
			// entries as deletions.
			return new Response('Insufficient Storage', { status: 507 });
		}
		for (let dir of listing.implicitDirs) {
			page += generate_propfind_response(null, propfindRequest, getResourceHref(dir, true));
		}
		for (let object of listing.objects) {
			page += generate_propfind_response(object, propfindRequest);
		}
	}

	page += '\n</multistatus>\n';
	return new Response(page, {
		status: 207,
		headers: {
			'Content-Type': 'application/xml; charset=utf-8',
		},
	});
}

async function handle_proppatch(request: Request, bucket: R2Bucket): Promise<Response> {
	const resource_path = make_resource_path(request);
	let lockResponse = await assertLockPermission(request, bucket, resource_path);
	if (lockResponse !== null) {
		return lockResponse;
	}

	// 检查资源是否存在
	let object = await bucket.head(resource_path);
	if (object === null) {
		return new Response('Not Found', { status: 404 });
	}

	const body = await readTextWithLimit(request, MAX_XML_BODY_BYTES);
	if (body === null) {
		return new Response('Payload Too Large', { status: 413 });
	}
	let parsedRequest = parseProppatchRequest(body);
	if (parsedRequest === null) {
		return new Response('Bad Request', { status: 400 });
	}
	const { operations } = parsedRequest;
	if (operations.length > MAX_DEAD_PROPERTIES) {
		return new Response('Payload Too Large', { status: 413 });
	}

	// 复制原有的自定义元数据
	const customMetadata = getPreservedCustomMetadata(object.customMetadata);
	const successfulSetProperties: DeadProperty[] = [];
	const failedSetProperties: DeadProperty[] = [];
	const successfulRemoveProperties: DeadProperty[] = [];
	const failedRemoveProperties: DeadProperty[] = [];

	// 更新元数据
	for (const operation of operations) {
		if (isProtectedProperty(operation.property)) {
			if (operation.action === 'set') {
				failedSetProperties.push(operation.property);
			} else {
				failedRemoveProperties.push(operation.property);
			}
			continue;
		}
		if (
			operation.action === 'set' &&
			(new TextEncoder().encode(operation.property.valueXml).byteLength > MAX_DEAD_PROPERTY_BYTES ||
				operation.property.valueXml.includes('<!--') ||
				operation.property.valueXml.includes('<?'))
		) {
			failedSetProperties.push(operation.property);
			continue;
		}
		if (operation.action === 'set') {
			customMetadata[getDeadPropertyKey(operation.property.namespaceURI, operation.property.localName)] =
				JSON.stringify(operation.property);
			successfulSetProperties.push(operation.property);
		} else {
			delete customMetadata[getDeadPropertyKey(operation.property.namespaceURI, operation.property.localName)];
			successfulRemoveProperties.push(operation.property);
		}
	}

	let deadPropertyCount = Object.keys(customMetadata).filter((key) => key.startsWith(DEAD_PROPERTY_PREFIX)).length;
	let metadataBytes = new TextEncoder().encode(JSON.stringify(customMetadata)).byteLength;
	if (deadPropertyCount > MAX_DEAD_PROPERTIES || metadataBytes > MAX_CUSTOM_METADATA_BYTES) {
		return new Response('Insufficient Storage', { status: 507 });
	}

	const hasFailures = failedSetProperties.length > 0 || failedRemoveProperties.length > 0;
	if (!hasFailures) {
		// 更新对象的元数据
		const src = await bucket.get(object.key);
		if (src === null) {
			return new Response('Not Found', { status: 404 });
		}

		// Metadata-only updates rewrite the object in R2; guard with the
		// etag we read so a concurrent PUT is never clobbered by stale data.
		let rewritten = await bucket.put(object.key, src.body, {
			onlyIf: { etagMatches: object.etag },
			httpMetadata: object.httpMetadata,
			customMetadata: customMetadata,
		});
		if (rewritten === null) {
			return new Response('Precondition Failed', { status: 412 });
		}
	}

	// 构造响应
	let propstats = new Map<string, string[]>();
	const appendPropstat = (property: DeadProperty, status: string) => {
		let props = propstats.get(status) ?? [];
		props.push(renderEmptyPropertyElement({ ...property, valueXml: '' }));
		propstats.set(status, props);
	};
	const successStatus = hasFailures ? 'HTTP/1.1 424 Failed Dependency' : 'HTTP/1.1 200 OK';

	for (const property of successfulSetProperties) {
		appendPropstat(property, successStatus);
	}

	for (const property of successfulRemoveProperties) {
		appendPropstat(property, successStatus);
	}

	for (const property of failedSetProperties) {
		appendPropstat(property, 'HTTP/1.1 403 Forbidden');
	}

	for (const property of failedRemoveProperties) {
		appendPropstat(property, 'HTTP/1.1 403 Forbidden');
	}

	let responseXML = `<?xml version="1.0" encoding="utf-8"?>\n<multistatus xmlns="DAV:">\n\t<response>\n\t\t<href>${escapeXml(getResourceHref(object.key, object.customMetadata?.resourcetype === '<collection />'))}</href>`;
	for (const [status, propNames] of propstats) {
		responseXML += `\n\t\t<propstat>\n\t\t\t<prop>\n${propNames.map((propName) => `\t\t\t\t${propName}`).join('\n')}\n\t\t\t</prop>\n\t\t\t<status>${status}</status>\n\t\t</propstat>`;
	}
	responseXML += '\n\t</response>\n</multistatus>';

	return new Response(responseXML, {
		status: 207,
		headers: {
			'Content-Type': 'application/xml; charset=utf-8',
		},
	});
}

type CopyMovePlan = {
	resource: R2Object | null;
	isCollection: boolean;
	children: R2Object[];
	destinationExists: boolean;
};

/** Validate a COPY/MOVE and collect the work, with entry caps. */
async function planCopyMove(
	request: Request,
	bucket: R2Bucket,
	env: Env,
): Promise<{ plan: CopyMovePlan; resourcePath: string; destination: string } | Response> {
	let resourcePath = make_resource_path(request);
	let destinationHeader = request.headers.get('Destination');
	if (destinationHeader === null) {
		return new Response('Bad Request', { status: 400 });
	}
	let destination = parseDestinationPath(destinationHeader, request.url);
	if (destination === null || destination === '' || resourcePath === '') {
		return new Response('Bad Request', { status: 400 });
	}
	if (isSameOrDescendantPath(resourcePath, destination)) {
		return new Response('Bad Request', { status: 400 });
	}
	if (request.method === 'MOVE') {
		let sourceLockResponse = await assertLockPermission(request, bucket, resourcePath);
		if (sourceLockResponse !== null) {
			return sourceLockResponse;
		}
	}
	let destinationLockResponse = await assertLockPermission(request, bucket, destination);
	if (destinationLockResponse !== null) {
		return destinationLockResponse;
	}

	let destinationParent = getParentPath(destination);
	if (!(await hasCollectionResource(bucket, destinationParent))) {
		return new Response('Conflict', { status: 409 });
	}

	let overwrite = (request.headers.get('Overwrite') ?? 'T').trim().toUpperCase() !== 'F';
	let destinationExists =
		(await bucket.head(destination)) !== null || (await hasCollectionResource(bucket, destination));
	if (!overwrite && destinationExists) {
		return new Response('Precondition Failed', { status: 412 });
	}

	let resource = await bucket.head(resourcePath);
	let isCollection =
		resource !== null
			? resource.customMetadata?.resourcetype === '<collection />'
			: await hasCollectionResource(bucket, resourcePath);
	if (resource === null && !isCollection) {
		return new Response('Not Found', { status: 404 });
	}

	let depth = (request.headers.get('Depth') ?? 'infinity').trim().toLowerCase();
	let children: R2Object[] = [];
	if (isCollection) {
		if (request.method === 'COPY' && depth !== '0' && depth !== 'infinity') {
			return new Response('Bad Request', { status: 400 });
		}
		if (request.method === 'MOVE' && depth !== 'infinity') {
			return new Response('Bad Request', { status: 400 });
		}
		if (depth === 'infinity') {
			let listing = await collectList(bucket, resourcePath + '/', true, maxListEntries(env));
			if (listing === null) {
				return new Response('Insufficient Storage', { status: 507 });
			}
			children = listing.objects;
		}
	}

	return {
		plan: { resource, isCollection, children, destinationExists },
		resourcePath,
		destination,
	};
}

async function executeCopyMove(request: Request, bucket: R2Bucket, env: Env): Promise<Response> {
	let planned = await planCopyMove(request, bucket, env);
	if (planned instanceof Response) {
		return planned;
	}
	let { plan, resourcePath, destination } = planned;
	let isMove = request.method === 'MOVE';

	// Overwrite means replace: remove the destination tree first so no
	// stale descendants survive a COPY/MOVE onto an existing collection.
	if (plan.destinationExists) {
		let deleted = await deleteResourceRecursive(bucket, destination, env);
		if (deleted === 'too-many') {
			return new Response('Insufficient Storage', { status: 507 });
		}
	}

	let copyOne = async (object: R2Object, target: string) => {
		let src = await bucket.get(object.key);
		if (src === null) {
			throw new Error('source vanished during copy/move');
		}
		await bucket.put(target, src.body, {
			httpMetadata: object.httpMetadata,
			customMetadata: isMove
				? getPreservedCustomMetadata(object.customMetadata)
				: stripLockMetadata(object.customMetadata),
		});
		if (isMove) {
			await bucket.delete(object.key);
		}
	};

	if (plan.isCollection) {
		await bucket.put(destination, new Uint8Array(), {
			customMetadata: {
				...(plan.resource === null
					? {}
					: isMove
						? getPreservedCustomMetadata(plan.resource.customMetadata)
						: stripLockMetadata(plan.resource.customMetadata)),
				resourcetype: '<collection />',
			},
		});
		let prefix = resourcePath + '/';
		await mapWithConcurrency(plan.children, RECURSIVE_CONCURRENCY, async (object) => {
			let target = destination + '/' + object.key.slice(prefix.length);
			target = target.endsWith('/') ? target.slice(0, -1) : target;
			await copyOne(object, target);
		});
		if (isMove && plan.resource !== null) {
			await bucket.delete(plan.resource.key);
		}
		return plan.destinationExists ? new Response(null, { status: 204 }) : createdResponse(destination, true);
	}

	await copyOne(plan.resource as R2Object, destination);
	return plan.destinationExists ? new Response(null, { status: 204 }) : createdResponse(destination, false);
}

async function handle_copy(request: Request, bucket: R2Bucket, env: Env): Promise<Response> {
	return executeCopyMove(request, bucket, env);
}

async function handle_move(request: Request, bucket: R2Bucket, env: Env): Promise<Response> {
	return executeCopyMove(request, bucket, env);
}

async function handle_lock(request: Request, bucket: R2Bucket): Promise<Response> {
	let resource_path = make_resource_path(request);
	let depthHeader = request.headers.get('Depth');
	if (depthHeader !== null && !VALID_LOCK_DEPTHS.includes(depthHeader as (typeof VALID_LOCK_DEPTHS)[number])) {
		return new Response('Bad Request', { status: 400 });
	}
	let { timeout, expiresAt } = parseTimeout(request.headers.get('Timeout'));
	let body = await readTextWithLimit(request, MAX_XML_BODY_BYTES);
	if (body === null) {
		return new Response('Payload Too Large', { status: 413 });
	}
	// Per WebDAV, an empty LOCK request body indicates a lock refresh operation.
	let lockInfo = body === '' ? null : parseLockRequestBody(body);
	if (body !== '' && lockInfo === null) {
		return new Response('Bad Request', { status: 400 });
	}
	if (lockInfo?.owner !== undefined && lockInfo.owner.length > MAX_LOCK_OWNER_LENGTH) {
		return new Response('Payload Too Large', { status: 413 });
	}
	let requestedScope: LockDetails['scope'] = lockInfo?.scope ?? 'exclusive';
	let requestLockTokens = getRequestLockTokens(request);
	let owner = lockInfo?.owner;
	let lockResponse = await assertLockPermission(request, bucket, resource_path, {
		ignoreSharedLocksOnTarget: body !== '' && requestedScope === 'shared',
	});
	if (lockResponse !== null) {
		return lockResponse;
	}

	let refreshTarget = body === '' ? await findMatchingLock(request, bucket, resource_path) : null;
	let resource = refreshTarget?.resource ?? (await bucket.head(resource_path));
	let currentLocks = getLockDetails(resource?.customMetadata);
	let existingLock = refreshTarget?.lockDetails;
	let createdResource = false;
	if (
		refreshTarget === null &&
		body === '' &&
		resource !== null &&
		currentLocks.length > 0 &&
		!currentLocks.some((currentLock) => requestLockTokens.includes(currentLock.token))
	) {
		return new Response('Locked', { status: 423 });
	}
	if (resource === null) {
		if (body === '') {
			return new Response('Bad Request', { status: 400 });
		}
		if (!(await hasCollectionResource(bucket, getParentPath(resource_path)))) {
			return new Response('Conflict', { status: 409 });
		}
		if (request.url.endsWith('/')) {
			return new Response('Conflict', { status: 409 });
		}

		let created = await bucket.put(resource_path, new Uint8Array(), {
			onlyIf: { etagDoesNotMatch: '*' },
			customMetadata: {},
		});
		if (created === null) {
			return new Response('Conflict', { status: 409 });
		}
		resource = await bucket.head(resource_path);
		currentLocks = [];
		createdResource = true;
	}

	if (resource === null) {
		return new Response('Not Found', { status: 404 });
	}
	if (existingLock === undefined) {
		if (requestedScope === 'exclusive' && currentLocks.length > 0) {
			return new Response('Locked', { status: 423 });
		}
		if (requestedScope === 'shared' && currentLocks.some((lockDetail) => lockDetail.scope === 'exclusive')) {
			return new Response('Locked', { status: 423 });
		}
	}
	let depth: (typeof VALID_LOCK_DEPTHS)[number];
	if (existingLock !== undefined && depthHeader === null && body === '') {
		// Refreshing an existing lock without an explicit Depth header:
		// preserve the original lock depth instead of broadening it.
		depth = existingLock.depth;
	} else {
		depth = determineLockDepth(
			resource.customMetadata?.resourcetype,
			depthHeader as (typeof VALID_LOCK_DEPTHS)[number] | null,
		);
	}

	let lockDetails: LockDetails = {
		token: existingLock?.token ?? crypto.randomUUID(),
		owner: owner ?? existingLock?.owner,
		scope: existingLock?.scope ?? requestedScope,
		depth,
		timeout,
		expiresAt,
		root: getResourceHref(resource.key, resource.customMetadata?.resourcetype === '<collection />'),
	};
	if (existingLock === undefined && currentLocks.length >= MAX_LOCKS_PER_RESOURCE) {
		return new Response('Insufficient Storage', { status: 507 });
	}
	let updatedLocks =
		existingLock === undefined
			? [...currentLocks, lockDetails]
			: currentLocks.map((currentLock) => (currentLock.token === existingLock.token ? lockDetails : currentLock));
	if (
		new TextEncoder().encode(JSON.stringify(withLockMetadata(resource.customMetadata, updatedLocks))).byteLength >
		MAX_CUSTOM_METADATA_BYTES
	) {
		return new Response('Insufficient Storage', { status: 507 });
	}

	let source = await bucket.get(resource.key);
	if (source === null) {
		return new Response('Not Found', { status: 404 });
	}

	let lockWritten = await bucket.put(resource.key, source.body, {
		onlyIf: { etagMatches: resource.etag },
		httpMetadata: source.httpMetadata,
		customMetadata: withLockMetadata(resource.customMetadata, updatedLocks),
	});
	if (lockWritten === null) {
		return new Response('Precondition Failed', { status: 412 });
	}

	return new Response(
		`<?xml version="1.0" encoding="utf-8"?>\n<prop xmlns="DAV:"><lockdiscovery>${getLockDiscovery(updatedLocks)}</lockdiscovery></prop>`,
		{
			// RFC 4918 §7.3/§9.10.6: 201 only when the LOCK created a new resource;
			// a new lock on an existing resource and a refresh are both 200.
			status: createdResource ? 201 : 200,
			headers: {
				'Content-Type': 'application/xml; charset=utf-8',
				'Lock-Token': `<urn:uuid:${lockDetails.token}>`,
				...(existingLock
					? {}
					: {
							Location: getResourceHref(resource.key, resource.customMetadata?.resourcetype === '<collection />'),
						}),
			},
		},
	);
}

async function handle_unlock(request: Request, bucket: R2Bucket): Promise<Response> {
	let resource_path = make_resource_path(request);
	let resource = await bucket.head(resource_path);
	if (resource === null) {
		return new Response('Not Found', { status: 404 });
	}

	let lockToken = request.headers.get('Lock-Token');
	if (lockToken === null) {
		return new Response('Bad Request', { status: 400 });
	}
	let lockResponse = await assertLockPermission(request, bucket, resource_path);
	if (lockResponse !== null) {
		return lockResponse;
	}

	let lockDetails = getLockDetails(resource.customMetadata);
	let normalizedToken = normalizeLockToken(lockToken);
	if (!lockDetails.some((lockDetail) => lockDetail.token === normalizedToken)) {
		return new Response('Conflict', { status: 409 });
	}

	let source = await bucket.get(resource.key);
	if (source === null) {
		return new Response('Not Found', { status: 404 });
	}

	let unlockWritten = await bucket.put(resource.key, source.body, {
		onlyIf: { etagMatches: resource.etag },
		httpMetadata: source.httpMetadata,
		customMetadata: withLockMetadata(
			resource.customMetadata,
			lockDetails.filter((lockDetail) => lockDetail.token !== normalizedToken),
		),
	});
	if (unlockWritten === null) {
		return new Response('Precondition Failed', { status: 412 });
	}

	return new Response(null, { status: 204 });
}

const DAV_CLASS = '1, 2';
const SUPPORT_METHODS = [
	'OPTIONS',
	'PROPFIND',
	'PROPPATCH',
	'MKCOL',
	'GET',
	'HEAD',
	'PUT',
	'DELETE',
	'COPY',
	'MOVE',
	'LOCK',
	'UNLOCK',
];

async function dispatch_handler(request: Request, bucket: R2Bucket, env: Env): Promise<Response> {
	switch (request.method) {
		case 'OPTIONS': {
			return new Response(null, {
				status: 200,
				headers: {
					Allow: SUPPORT_METHODS.join(', '),
					DAV: DAV_CLASS,
				},
			});
		}
		case 'HEAD': {
			return await handle_head(request, bucket, env);
		}
		case 'GET': {
			return await handle_get(request, bucket, env);
		}
		case 'PUT': {
			return await handle_put(request, bucket, env);
		}
		case 'DELETE': {
			return await handle_delete(request, bucket, env);
		}
		case 'MKCOL': {
			return await handle_mkcol(request, bucket, env);
		}
		case 'PROPFIND': {
			return await handle_propfind(request, bucket, env);
		}
		case 'PROPPATCH': {
			return await handle_proppatch(request, bucket);
		}
		case 'COPY': {
			return await handle_copy(request, bucket, env);
		}
		case 'MOVE': {
			return await handle_move(request, bucket, env);
		}
		case 'LOCK': {
			return await handle_lock(request, bucket);
		}
		case 'UNLOCK': {
			return await handle_unlock(request, bucket);
		}
		default: {
			return new Response('Method Not Allowed', {
				status: 405,
				headers: {
					Allow: SUPPORT_METHODS.join(', '),
					DAV: DAV_CLASS,
				},
			});
		}
	}
}

/**
 * Fail-closed configuration check. Upstream treated an unset
 * USERNAME/PASSWORD as the literal credentials "undefined:undefined";
 * here a missing or weak configuration refuses to serve anything.
 */
function isConfigValid(env: Env): boolean {
	return (
		typeof env.USERNAME === 'string' &&
		env.USERNAME.length > 0 &&
		!env.USERNAME.includes(':') &&
		!/[\\\u0000-\u001f\u007f]/.test(env.USERNAME) &&
		typeof env.PASSWORD === 'string' &&
		env.PASSWORD.length >= MIN_PASSWORD_LENGTH
	);
}

async function sha256(value: string): Promise<Uint8Array> {
	return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)));
}

/**
 * Parse HTTP Basic credentials as UTF-8 (RFC 7617) and compare SHA-256
 * digests in constant time, so neither length nor content leaks through
 * timing. Both fields are always hashed and compared.
 */
async function is_authorized(authorizationHeader: string, username: string, password: string): Promise<boolean> {
	let match = authorizationHeader.match(/^Basic\s+([A-Za-z0-9+/=]+)$/i);
	let presentedUser = '';
	let presentedPassword = '';
	if (match !== null) {
		try {
			let decoded = new TextDecoder('utf-8', { fatal: true }).decode(
				Uint8Array.from(atob(match[1]), (char) => char.charCodeAt(0)),
			);
			let separator = decoded.indexOf(':');
			if (separator >= 0) {
				presentedUser = decoded.slice(0, separator);
				presentedPassword = decoded.slice(separator + 1);
			}
		} catch {
			// Malformed credentials fall through to the digest comparison
			// against empty strings, keeping timing uniform.
		}
	}
	let [presentedUserHash, expectedUserHash, presentedPasswordHash, expectedPasswordHash] = await Promise.all([
		sha256(presentedUser),
		sha256(username),
		sha256(presentedPassword),
		sha256(password),
	]);
	let userMatches = timingSafeEqual(presentedUserHash, expectedUserHash);
	let passwordMatches = timingSafeEqual(presentedPasswordHash, expectedPasswordHash);
	return match !== null && userMatches && passwordMatches;
}

export default {
	async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
		try {
			if (!isConfigValid(env)) {
				return applySecurityHeaders(new Response('Server Misconfigured', { status: 500 }));
			}

			// Every method, including OPTIONS, requires authentication:
			// no unauthenticated fingerprinting or CORS preflight surface.
			let authorized = await is_authorized(
				request.headers.get('Authorization') ?? '',
				env.USERNAME as string,
				env.PASSWORD as string,
			);
			if (!authorized) {
				if (env.AUTH_RATE_LIMITER !== undefined) {
					// Count only failures, per client IP, so brute force is
					// throttled without locking out the legitimate client.
					let { success } = await env.AUTH_RATE_LIMITER.limit({
						key: request.headers.get('CF-Connecting-IP') ?? 'unknown',
					});
					if (!success) {
						return applySecurityHeaders(
							new Response('Too Many Requests', {
								status: 429,
								headers: { 'Retry-After': '60' },
							}),
						);
					}
				}
				return applySecurityHeaders(
					new Response('Unauthorized', {
						status: 401,
						headers: {
							'WWW-Authenticate': 'Basic realm="webdav", charset="UTF-8"',
						},
					}),
				);
			}

			if (!isValidResourcePath(make_resource_path(request))) {
				return applySecurityHeaders(new Response('Bad Request', { status: 400 }));
			}

			// No CORS headers are emitted: sync clients are not browsers,
			// and reflecting Origin only helped cross-site abuse of cached
			// Basic credentials.
			let response = await dispatch_handler(request, env.bucket, env);
			return applySecurityHeaders(response);
		} catch {
			return applySecurityHeaders(new Response('Internal Server Error', { status: 500 }));
		}
	},
};
