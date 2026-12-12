# r2-webdav (hardened fork)

Use Cloudflare Workers to provide a WebDAV interface for Cloudflare R2.
WebDAV Class 1 and Class 2 (LOCK/UNLOCK) are supported.

This is a security-hardened fork of
[abersheeran/r2-webdav](https://github.com/abersheeran/r2-webdav) for
small-file sync (password-manager vaults, app configs, browser-extension
configs), one Worker + one R2 bucket + one independent password per
application. See [SECURITY-HARDENING.md](SECURITY-HARDENING.md) for the
threat model, the full list of changes, residual risks, and the
deployment checklist. Highlights: fail-closed credentials (password
>= 16 chars), no CORS, security headers + sandbox CSP, conditional-PUT
412 with ETag, complete paginated listings with loud caps, upload/
storage/XML/lock limits, optional failed-auth rate limiting.

## Usage

Adjust `wrangler.toml` (bucket, custom domain, per-app envs), then set
secrets **before** exposing the Worker — it refuses to serve until
`USERNAME`/`PASSWORD` are set:

```bash
wrangler secret put USERNAME
wrangler secret put PASSWORD
wrangler deploy
```

## Development

```sh
npm ci --ignore-scripts
npm run typecheck
npm test        # mock-R2 hardening tests
npm run dev     # local Worker via wrangler
```

## Test

GitHub Actions runs typecheck, the unit tests, and the litmus
`basic`, `copymove`, `props`, and `locks` suites against
`wrangler dev --local`. The `http` suite is excluded because local
Workers runs still time out on the interim `Expect: 100-continue`
response check.
