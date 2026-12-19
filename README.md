# Watchdog for Axum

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

GET serves the embedded tracker. POST accepts batches of up to ten events and 32 KiB. Starting with 0.2, the tracker automatically checks the dashboard setting on eligible pageviews. Leave the attribute unset for this default. Set `data-recording="off"` to disable detection for a document. The proxy reports that override with `Watchdog-Recording-Detection: off` and suppresses the recording check. Replay uses the Watchdog collector directly. Keep the script off private pages.

## Development

Run `cargo test --locked` with a Rust 2024 toolchain. Tests use synthetic requests. The browser tracker is embedded from `tracker.js` when the crate compiles.
