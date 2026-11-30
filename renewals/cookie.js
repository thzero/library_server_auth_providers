const DEFAULT_NAME = 'renewal';
// A cookie name is an RFC 6265 token.
const NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const PATH = /^\/[^;\s\u0000-\u001f\u007f]*$/;
const SAME_SITE = { lax: 'Lax', strict: 'Strict' };

// The renewal key as an HttpOnly cookie, for a browser sign-in, so the page's script never holds
// it. Framework neutral: the app's routes send the Set-Cookie header this builds, and hand it the
// request's Cookie header to read.
// Config auth.renewal.cookie:
//  - name: 'renewal' by default. Cookies don't keep ports apart, so two apps on one host (a dev
//    machine) need a name each.
//  - path: the path the cookie is sent to; by default the [path] the app's routes give, the common
//    parent of its renew and sign-out routes. Set it when a proxy serves those under another path.
//  - sameSite: 'Strict' (the default) or 'Lax'.
//  - secure: true by default; false only for a dev server on plain http.
class RenewalCookie {
	constructor(config, path = '/') {
		const settings = config?.get('auth.renewal.cookie') ?? {};
		this.name = NAME.test(String(settings.name ?? '')) ? settings.name : DEFAULT_NAME;
		this.path = [ settings.path, path ].find(value => PATH.test(String(value ?? ''))) ?? '/';
		this.sameSite = SAME_SITE[String(settings.sameSite ?? '').toLowerCase()] ?? SAME_SITE.strict;
		this.secure = !((settings.secure === false) || (settings.secure === 'false'));
	}

	// The Set-Cookie header that deletes the cookie.
	clear() {
		return this._serialize('', 0);
	}

	// The renewal key in [header], the request's Cookie header; null when it has none.
	read(header) {
		for (const part of String(header ?? '').split(';')) {
			const index = part.indexOf('=');
			if ((index > 0) && (part.slice(0, index).trim() === this.name)) {
				const value = part.slice(index + 1).trim();
				return value.length ? value : null;
			}
		}
		return null;
	}

	// The Set-Cookie header for [renewal], kept until [expiresAt] (milliseconds since the epoch).
	serialize(renewal, expiresAt) {
		const maxAge = Math.max(0, Math.floor((Number(expiresAt) - Date.now()) / 1000));
		return this._serialize(Number.isFinite(maxAge) ? renewal : '', Number.isFinite(maxAge) ? maxAge : 0);
	}

	// Whether [contentType] is JSON. The renewal routes accept nothing else: a page on another
	// origin can't post JSON without a CORS preflight the server has to allow.
	static isJson(contentType) {
		return /^application\/json\s*(;|$)/i.test(String(contentType ?? '').trim());
	}

	_serialize(value, maxAge) {
		const parts = [ `${this.name}=${value}`, `Path=${this.path}`, `Max-Age=${maxAge}`, 'HttpOnly', `SameSite=${this.sameSite}` ];
		if (this.secure)
			parts.push('Secure');
		return parts.join('; ');
	}
}

export default RenewalCookie;
