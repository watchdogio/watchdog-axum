#![doc = include_str!("../README.md")]

use std::{net::IpAddr, sync::LazyLock, time::Duration};

use axum::{
    body::{Body, Bytes, to_bytes},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{MethodRouter, get},
};
use reqwest::Client;

const LIMIT: usize = 32_768;
const DETECTION: &str = "watchdog-recording-detection";
mod manifest;
mod errors;
pub use errors::{ServerErrors, Report};
static CLIENT: LazyLock<Result<Client, reqwest::Error>> = LazyLock::new(|| {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
});

/// One property behind a trusted ingress that overwrites the visitor IP header.
#[derive(Clone, Copy)]
pub struct Insights {
    site: &'static str,
    domain: &'static str,
    aliases: &'static [&'static str],
    ip_header: &'static str,
    fallback: Option<&'static str>,
}

impl Insights {
    /// Pin the public site ID and the exact HTTPS hostname.
    pub fn new(site: &'static str, domain: &'static str) -> Self {
        Self {
            site,
            domain,
            aliases: &[],
            ip_header: "cf-connecting-ip",
            fallback: None,
        }
    }

    /// Treat these verified HTTPS aliases as the same website for referrals.
    pub fn aliases(mut self, hosts: &'static [&'static str]) -> Self {
        self.aliases = hosts;
        self
    }

    /// Use only headers your reverse proxy overwrites. A fallback applies solely
    /// when the primary header is absent.
    pub fn trusted_ip_headers(
        mut self,
        primary: &'static str,
        fallback: Option<&'static str>,
    ) -> Self {
        self.ip_header = primary;
        self.fallback = fallback;
        self
    }

    /// Mount the cached tracker, replay assets, and event collector on one first-party path.
    pub fn routes<S: Clone + Send + Sync + 'static>(self) -> MethodRouter<S> {
        get(script).post(move |headers: HeaderMap, body: Body| async move {
            match self.forward(&headers, body).await {
                Ok(response) => response,
                Err(status) => receipt(status),
            }
        })
    }

    fn forwarding(&self, headers: &HeaderMap) -> Result<HeaderMap, StatusCode> {
        let host = headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .ok_or(StatusCode::FORBIDDEN)?;
        if (host != self.domain && !self.aliases.contains(&host))
            || headers
                .get("sec-fetch-site")
                .is_some_and(|value| value == "cross-site")
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let name = if headers.contains_key(self.ip_header) {
            self.ip_header
        } else {
            self.fallback.ok_or(StatusCode::BAD_REQUEST)?
        };
        let mut addresses = headers.get_all(name).iter();
        let ip: IpAddr = addresses
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .ok_or(StatusCode::BAD_REQUEST)?;
        if addresses.next().is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut out = HeaderMap::new();
        out.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain;charset=UTF-8"),
        );
        out.insert(
            "watchdog-client-ip",
            HeaderValue::from_str(&ip.to_string()).unwrap(),
        );
        if let Some(origin) = headers.get(header::ORIGIN) {
            if host != self.domain
                && origin
                    .to_str()
                    .ok()
                    .and_then(|v| v.strip_prefix("https://"))
                    == Some(host)
            {
                let canonical = HeaderValue::from_str(&format!("https://{}", self.domain))
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                out.insert(header::ORIGIN, canonical);
            } else {
                out.insert(header::ORIGIN, origin.clone());
            }
        }
        if let Some(ua) = headers.get(header::USER_AGENT) {
            out.insert(header::USER_AGENT, ua.clone());
        }
        if self.ip_header == "cf-connecting-ip"
            && let Some(cc) = headers.get("cf-ipcountry")
            && cc.len() == 2
            && cc.as_bytes().iter().all(u8::is_ascii_uppercase)
        {
            out.insert("watchdog-client-country", cc.clone());
        }
        Ok(out)
    }

    fn batch(&self, body: Bytes) -> Result<(Bytes, bool), StatusCode> {
        let mut batch: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
        if batch["site"] != self.site {
            return Err(StatusCode::BAD_REQUEST);
        }
        let disabled = batch["recording_disabled"] == true;
        let events = batch
            .get_mut("events")
            .and_then(|v| v.as_array_mut())
            .filter(|events| (1..=10).contains(&events.len()))
            .ok_or(StatusCode::BAD_REQUEST)?;
        let mut changed = false;
        for event in events {
            if !event.is_object() {
                return Err(StatusCode::BAD_REQUEST);
            }
            if let Some(host) = event["ref"]
                .as_str()
                .and_then(|s| s.strip_prefix("https://"))
                && self.aliases.contains(&host)
            {
                event["ref"] = format!("https://{}", self.domain).into();
                changed = true;
            }
        }
        if !changed {
            return Ok((body, disabled));
        }
        let bytes = serde_json::to_vec(&batch).map_err(|_| StatusCode::BAD_REQUEST)?;
        if bytes.len() > LIMIT {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Ok((bytes.into(), disabled))
    }

    async fn forward(&self, headers: &HeaderMap, body: Body) -> Result<Response, StatusCode> {
        let mut out = self.forwarding(headers)?;
        if headers.contains_key("watchdog-replay-site") {
            return self.replay(headers, out, body).await;
        }
        if headers.contains_key("watchdog-replay") {
            return Err(StatusCode::BAD_REQUEST);
        }
        let bytes = to_bytes(body, LIMIT)
            .await
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        let (bytes, disabled) = self.batch(bytes)?;
        let disabled = disabled || headers.get(DETECTION).is_some_and(|v| v == "off");
        if disabled {
            out.insert(DETECTION, HeaderValue::from_static("off"));
        }
        authorize(&mut out)?;
        let release = manifest::current().await?;
        if release.routes.events == 0 {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let client = CLIENT
            .as_ref()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let upstream = client
            .post(format!(
                "{}/v{}/events",
                manifest::ORIGIN,
                release.routes.events
            ))
            .headers(out)
            .body(bytes)
            .send()
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        manifest::observe(upstream.headers());
        Ok(event_receipt(
            upstream.status(),
            upstream.headers(),
            !disabled && release.recording(),
        ))
    }
    async fn replay(
        &self,
        h: &HeaderMap,
        mut out: HeaderMap,
        body: Body,
    ) -> Result<Response, StatusCode> {
        if h.get("watchdog-replay-site").and_then(|v| v.to_str().ok()) != Some(self.site)
            || !self.site.starts_with("wd_")
            || self.site.len() > 67
            || self.site.len() < 4
            || !self.site[3..]
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            || h.get(DETECTION).is_some_and(|v| v == "off")
            || h.get("sec-fetch-site").is_some_and(|v| v != "same-origin")
            || !out.contains_key(header::ORIGIN)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let proof = h.get("watchdog-replay");
        if let Some(p) = proof {
            if !p.to_str().is_ok_and(valid_proof) {
                return Err(StatusCode::BAD_REQUEST);
            }
            if h.get(header::CONTENT_TYPE)
                .is_none_or(|v| v != "application/octet-stream")
                || h.contains_key(header::CONTENT_ENCODING)
            {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            out.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            out.insert("watchdog-replay", p.clone());
        } else {
            out.remove(header::CONTENT_TYPE);
        }
        let bytes = to_bytes(body, if proof.is_some() { 1048576 + 1024 } else { 0 })
            .await
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        if proof.is_some() == bytes.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        authorize(&mut out)?;
        let release = manifest::current().await?;
        let version = if proof.is_some() {
            release.routes.upload
        } else {
            release.routes.permission
        };
        if version == 0 {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let url = format!("{}/v{version}/replay/{}", manifest::ORIGIN, self.site);
        let client = CLIENT
            .as_ref()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let request = if proof.is_some() {
            client
                .post(url)
                .timeout(Duration::from_secs(15))
                .body(bytes)
        } else {
            client.get(url)
        };
        let r = request
            .headers(out)
            .send()
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        manifest::observe(r.headers());
        if proof.is_none() && r.status() == StatusCode::OK {
            let bytes = manifest::bounded(r, 4096)
                .await
                .ok_or(StatusCode::BAD_GATEWAY)?;
            let permission: Option<String> =
                serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_GATEWAY)?;
            if permission.as_deref().is_some_and(|s| !valid_proof(s)) {
                return Err(StatusCode::BAD_GATEWAY);
            }
            return Ok((
                [
                    (header::CACHE_CONTROL, "no-store"),
                    (header::CONTENT_TYPE, "application/json"),
                ],
                bytes,
            )
                .into_response());
        }
        let mut result = receipt(r.status());
        if proof.is_some()
            && r.status() == StatusCode::ACCEPTED
            && r.headers()
                .get("watchdog-replay-interval")
                .is_some_and(|v| v == "3000")
        {
            result
                .headers_mut()
                .insert("watchdog-replay-interval", HeaderValue::from_static("3000"));
        }
        Ok(result)
    }
}

fn valid_proof(s: &str) -> bool {
    let mut parts = s.split('.');
    parts
        .next()
        .is_some_and(|v| v.len() == 10 && v.bytes().all(|c| c.is_ascii_digit()))
        && parts
            .next()
            .is_some_and(|v| v.len() == 64 && v.bytes().all(|c| c.is_ascii_hexdigit()))
        && parts.next().is_none_or(|v| {
            (1..=2300).contains(&v.len())
                && v.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        })
        && parts.next().is_none()
}

async fn script(uri: axum::http::Uri) -> Response {
    let name = match uri.query() {
        None | Some("") => "tracker.js",
        Some(q) => match q.strip_prefix("wd=") {
            Some(n) if manifest::valid_name(n) => n,
            _ => return receipt(StatusCode::NOT_FOUND),
        },
    };
    let release = match manifest::current().await {
        Ok(r) => r,
        Err(status) => return receipt(status),
    };
    let Some(bytes) = release.asset(name) else {
        return receipt(StatusCode::NOT_FOUND);
    };
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (
                header::CACHE_CONTROL,
                "public, max-age=300, stale-while-revalidate=60",
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (
                header::HeaderName::from_static("cross-origin-resource-policy"),
                "same-origin",
            ),
        ],
        bytes,
    )
        .into_response()
}

fn authorize(out: &mut HeaderMap) -> Result<(), StatusCode> {
    let mut key = std::env::var("WATCHDOG_PROXY_KEY")
        .ok()
        .filter(|key| !key.trim().is_empty())
        .and_then(|key| HeaderValue::from_str(key.trim()).ok())
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    key.set_sensitive(true);
    out.insert("watchdog-proxy-key", key);
    Ok(())
}

fn receipt(status: StatusCode) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")]).into_response()
}

fn event_receipt(status: StatusCode, upstream: &HeaderMap, recording: bool) -> Response {
    let mut response = receipt(status);
    if status != StatusCode::ACCEPTED {
        return response;
    }
    // Match a single explicit opt-in, including when recording is disabled.
    let mut errors = upstream.get_all("watchdog-errors").iter();
    if errors.next().is_some_and(|v| v == "on") && errors.next().is_none() {
        response
            .headers_mut()
            .insert("watchdog-errors", HeaderValue::from_static("on"));
    }
    if recording
        && upstream
            .get("watchdog-recording")
            .is_some_and(|v| v == "check")
    {
        response
            .headers_mut()
            .insert("watchdog-recording", HeaderValue::from_static("check"));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, http::Request};
    use tower::ServiceExt;

    fn site() -> Insights {
        Insights::new("wd_example", "example.com")
            .aliases(&["alias.example.com"])
            .trusted_ip_headers("cf-connecting-ip", Some("x-real-ip"))
    }

    #[test]
    fn trusted_edge_and_alias() {
        let mut input = HeaderMap::new();
        for (name, value) in [
            ("host", "alias.example.com"),
            ("origin", "https://alias.example.com"),
            ("cf-connecting-ip", "192.0.2.1"),
            ("x-real-ip", "192.0.2.2"),
            ("cf-ipcountry", "TH"),
            ("watchdog-client-ip", "192.0.2.3"),
            ("watchdog-proxy-key", "spoof"),
            ("cookie", "private"),
            ("authorization", "private"),
        ] {
            input.insert(name, HeaderValue::from_static(value));
        }
        let out = site().forwarding(&input).unwrap();
        assert_eq!(out["watchdog-client-ip"], "192.0.2.1");
        assert_eq!(out["origin"], "https://example.com");
        assert_eq!(out["watchdog-client-country"], "TH");
        assert_eq!(out.len(), 4);
        input.insert("origin", HeaderValue::from_static("https://other.example"));
        input.remove("cf-connecting-ip");
        let out = site().forwarding(&input).unwrap();
        assert_eq!(out["watchdog-client-ip"], "192.0.2.2");
        assert_eq!(out["origin"], "https://other.example");
        input.append("x-real-ip", HeaderValue::from_static("192.0.2.1"));
        assert_eq!(site().forwarding(&input), Err(StatusCode::BAD_REQUEST));
        input.insert("host", HeaderValue::from_static("other.example"));
        assert_eq!(site().forwarding(&input), Err(StatusCode::FORBIDDEN));
    }

    #[test]
    fn only_rewrites_verified_internal_referrals() {
        let original = Bytes::from_static(br#"{ "site":"wd_example", "events":[{"path":"/"}] }"#);
        assert_eq!(site().batch(original.clone()).unwrap(), (original, false));
        let disabled =
            Bytes::from_static(br#"{"site":"wd_example","recording_disabled":true,"events":[{}]}"#);
        assert_eq!(site().batch(disabled.clone()).unwrap(), (disabled, true));
        let alias = Bytes::from_static(br#"{"site":"wd_example","events":[{"ref":"https://alias.example.com"},{"ref":"https://other.example"}]}"#);
        let batch: serde_json::Value =
            serde_json::from_slice(&site().batch(alias).unwrap().0).unwrap();
        assert_eq!(batch["events"][0]["ref"], "https://example.com");
        assert_eq!(batch["events"][1]["ref"], "https://other.example");
        for (id, n) in [("wd_other", 1), ("wd_example", 0), ("wd_example", 11)] {
            let body = serde_json::json!({"site": id, "events": vec![serde_json::json!({});n]});
            assert_eq!(
                site().batch(body.to_string().into()),
                Err(StatusCode::BAD_REQUEST)
            );
        }
    }

    #[test]
    fn event_headers_require_an_accepted_response_and_exact_signals() {
        let mut upstream = HeaderMap::new();
        upstream.insert("watchdog-recording", HeaderValue::from_static("check"));
        upstream.insert(header::SET_COOKIE, HeaderValue::from_static("private"));
        for signal in [None, Some("off"), Some("ON"), Some("on, off")] {
            if let Some(value) = signal {
                upstream.insert("watchdog-errors", HeaderValue::from_static(value));
            }
            let result = event_receipt(StatusCode::ACCEPTED, &upstream, true);
            assert!(!result.headers().contains_key("watchdog-errors"));
            assert_eq!(result.headers()["watchdog-recording"], "check");
        }
        upstream.insert("watchdog-errors", HeaderValue::from_static("on"));
        for recording in [true, false] {
            let result = event_receipt(StatusCode::ACCEPTED, &upstream, recording);
            assert_eq!(result.headers()["watchdog-errors"], "on");
            assert_eq!(
                result.headers().contains_key("watchdog-recording"),
                recording
            );
            assert!(!result.headers().contains_key(header::SET_COOKIE));
        }
        for status in [
            StatusCode::OK,
            StatusCode::NO_CONTENT,
            StatusCode::BAD_REQUEST,
        ] {
            let result = event_receipt(status, &upstream, true);
            assert_eq!(result.status(), status);
            assert!(!result.headers().contains_key("watchdog-errors"));
            assert!(!result.headers().contains_key("watchdog-recording"));
        }
        upstream.append("watchdog-errors", HeaderValue::from_static("off"));
        let result = event_receipt(StatusCode::ACCEPTED, &upstream, true);
        assert!(!result.headers().contains_key("watchdog-errors"));
    }

    #[tokio::test]
    async fn reject_unknown_scripts_wrong_replay_site_and_oversize_posts() {
        let app = Router::new().route("/insights", site().routes());
        let get = Request::get("/insights?wd=../evil.js")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(get).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
        let post = Request::post("/insights")
            .header("host", "example.com")
            .header("cf-connecting-ip", "192.0.2.1")
            .header("origin", "https://example.com")
            .header("watchdog-replay-site", "wd_wrong")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(post).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        assert!(valid_proof(&format!("1800000000.{}.YWJj", "a".repeat(64))));
        assert!(!valid_proof("x.y"));
        let post = Request::post("/insights")
            .header("host", "example.com")
            .header("cf-connecting-ip", "192.0.2.1")
            .body(Body::from(vec![0; LIMIT + 1]))
            .unwrap();
        let response = app.oneshot(post).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
}
