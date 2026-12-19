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
const TRACKER: &str = include_str!("../tracker.js");
const COLLECTOR: &str = "https://t.watchdog.io/v1/events";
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

    /// Mount the bundled tracker and event collector on one first-party path.
    pub fn routes<S: Clone + Send + Sync + 'static>(self) -> MethodRouter<S> {
        get(script).post(move |headers: HeaderMap, body: Body| async move {
            match self.forward(&headers, body).await {
                Ok(response) => response,
                Err(status) => receipt(status, false),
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
        let bytes = to_bytes(body, LIMIT)
            .await
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        let (bytes, disabled) = self.batch(bytes)?;
        let disabled = disabled || headers.get(DETECTION).is_some_and(|v| v == "off");
        if disabled {
            out.insert(DETECTION, HeaderValue::from_static("off"));
        }
        let mut key = std::env::var("WATCHDOG_PROXY_KEY")
            .ok()
            .filter(|key| !key.trim().is_empty())
            .and_then(|key| HeaderValue::from_str(key.trim()).ok())
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        key.set_sensitive(true);
        out.insert("watchdog-proxy-key", key);
        let client = CLIENT
            .as_ref()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let upstream = client
            .post(COLLECTOR)
            .headers(out)
            .body(bytes)
            .send()
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        let check = upstream
            .headers()
            .get("watchdog-recording")
            .is_some_and(|v| v == "check");
        Ok(receipt(upstream.status(), !disabled && check))
    }
}

async fn script() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        TRACKER,
    )
}

fn receipt(status: StatusCode, check: bool) -> Response {
    let mut response = (status, [(header::CACHE_CONTROL, "no-store")]).into_response();
    if status == StatusCode::ACCEPTED && check {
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
        assert_eq!(
            receipt(StatusCode::ACCEPTED, true).headers()["watchdog-recording"],
            "check"
        );
        assert!(
            !receipt(StatusCode::BAD_REQUEST, true)
                .headers()
                .contains_key("watchdog-recording")
        );
    }

    #[tokio::test]
    async fn local_route_serves_script_and_rejects_oversize_posts() {
        let app = Router::new().route("/insights", site().routes());
        let get = Request::get("/insights").body(Body::empty()).unwrap();
        let response = app.clone().oneshot(get).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["cache-control"], "public, max-age=300");
        assert_eq!(
            to_bytes(response.into_body(), LIMIT).await.unwrap(),
            TRACKER
        );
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
