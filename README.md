# Watchdog for Axum

[![crates.io version](https://img.shields.io/crates/v/watchdogio-axum)](https://crates.io/crates/watchdogio-axum)

[crates.io](https://crates.io/crates/watchdogio-axum) · [API reference](https://docs.rs/watchdogio-axum) · [Watchdog documentation](https://watchdog.io/docs)

```sh
cargo add watchdogio-axum
```

Mount the first-party endpoint in an Axum 0.8 application. Set `WATCHDOG_PROXY_KEY` in the server environment. Replace the public site ID and hostname in this example with the registered website.

```rust
use axum::Router;
use watchdogio_axum::Insights;

let app: Router = Router::new().route(
    "/api/insights",
    Insights::new("wd_yourid", "example.com").routes(),
);
```

Add the tracker once to the public layout after any required consent.

```html
<script defer src="/api/insights" data-endpoint="/api/insights" data-site="wd_yourid"></script>
```

The default visitor IP header is `CF-Connecting-IP`. Restrict access to the trusted proxy and ensure it overwrites this header. To select a different trusted header use `.trusted_ip_headers("x-real-ip", None)`. Configure a fallback only when both headers are controlled by the ingress. Use `.aliases(&["alias.example.com"])` for a verified alternate hostname of this same property. The proxy normalizes a matching alias origin and internal referrals to the registered HTTPS hostname.

GET serves the cached tracker. POST accepts batches of up to ten events and 32 KiB. Starting with 0.2, the tracker automatically checks the dashboard setting on eligible pageviews. Leave the attribute unset for this default. Set `data-recording="off"` to disable detection for a document. The proxy reports that override with `Watchdog-Recording-Detection: off` and suppresses the recording check. Keep the script off private pages.

## JavaScript error tracking

Starting with 0.3.1, the route forwards `Watchdog-Errors: on` when the collector returns it with HTTP 202 for an analytics POST. Error tracking follows the website setting independently of session recording. If you use 0.3.0, upgrade the dependency and redeploy your server. Manifest refreshes leave the server’s header rules unchanged. The standard route needs no configuration changes. If you wrap the route, preserve this response header.

## Same-origin delivery

The browser uses only the configured route. A GET with no query serves the tracker. After an eligible pageview, the browser requests `?wd=replay.js` and `?wd=worker.js` from that same route. Allow `'self'` for `script-src`, `worker-src` and `connect-src`. Preserve the query string in your CDN cache key. Never cache POST responses.

The server fetches a small manifest from `https://t.watchdog.io/v1/sdk/manifest.json`. It caches the tracker, recorder and worker in memory after verifying their SHA-256 hashes. A cold process loads a complete release. Warm requests use the cached release immediately. After ten minutes, or on a newer service revision, one background refresh downloads changed scripts and swaps them in together. A failed refresh keeps the verified release for up to one hour from its last successful validation. With no usable release the route returns 503. This integration trusts Watchdog to supply executable JavaScript.

If your route wraps the handlers, pass the original GET request and forward POSTs with `Watchdog-Replay-Site` before parsing analytics JSON. The SDK validates the permission or upload request separately. Replay uploads carry a short-lived `Watchdog-Replay` permission and at most 1 MiB of compressed data plus 1 KiB of metadata. Configure your ingress accordingly. Only the server contacts Watchdog. It pins the origin and rejects redirects.

## Development

Run `cargo test --locked` with a Rust 2024 toolchain. Tests use synthetic requests. The server fetches the browser scripts at runtime.

## Optional server errors

With `watchdogio-axum` 0.4.0 or later, add the layer to your application routes. Set `WATCHDOG_PROXY_KEY`, and optionally `WATCHDOG_ENVIRONMENT` and `WATCHDOG_RELEASE`.

```rust
use axum::{Router, routing::get};
use watchdogio_axum::Insights;

let insights = Insights::new("wd_yourid", "example.com");
let app: Router = Router::new()
    .route("/items/{id}", get(|| async { "item" }))
    .layer(insights.server_errors())
    .route("/insights", insights.routes());
```

The layer observes unwinding request panics and resumes the original panic. Install any existing panic-to-response layer outside this one. Abort-mode panics and detached tasks cannot be observed by request middleware. Rust does not generally supply the original backtrace after unwinding.

For a handled Rust error call `insights.capture_error(&error).await`. Use `insights.server_errors().capture(Report { ... }).await` to supply a route template, original stack or explicit replay context. Configure `.before_send(|report| ...)` on the reporter to edit or discard a scrubbed report.

Only install the error hook on your backend. Review redaction, opt-in notifications and [explicit replay links](https://watchdog.io/docs/server-errors) before enabling reports. Server collection can be disabled independently under **Settings → Errors**.
