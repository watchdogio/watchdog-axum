use super::*;
use axum::{
    extract::{MatchedPath, Request},
    routing::Route,
};
use futures_util::FutureExt;
use regex::Regex;
use std::{
    convert::Infallible,
    panic::{AssertUnwindSafe, resume_unwind},
};
use tower::{Layer, ServiceExt, service_fn, util::BoxCloneSyncService};

/// An opt-in app layer. Installing Insights::routes alone never instruments requests.
#[derive(Clone, Copy)]
pub struct ServerErrors {
    site: &'static str,
    before_send: Option<fn(&mut Report) -> bool>,
}

/// Scrubbed fields available to a filter before transmission.
#[derive(serde::Serialize, Default)]
pub struct Report {
    pub name: String,
    pub message: String,
    pub stack: String,
    pub route: String,
    pub method: String,
    pub environment: String,
    pub release: String,
    pub replay: String,
}
impl Insights {
    pub fn server_errors(self) -> ServerErrors {
        ServerErrors {
            site: self.site,
            before_send: None,
        }
    }
    /// Manually report a handled error or a background job failure.
    pub async fn capture_error<E: std::error::Error>(&self, error: &E) -> bool {
        self.server_errors().capture_error(error).await
    }
}

fn clean(value: &str, limit: usize) -> String {
    static SENSITIVE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
        r#"(?im)(?:bearer\s+|(?:password|secret|token|api[_-]?key|authorization|cookie)["']?\s*[:=]).*$|[a-z][a-z0-9+.-]*://[^\s/@]+@|[\w.+-]+@[\w.-]+|\b[a-z0-9_-]{32,}\b|[?#][^\s)]*|(?:/(?:home|users)/|[a-z]:\\users\\)[^/\\\s]+"#
    ).unwrap()
    });
    let text = SENSITIVE.replace_all(&value[..value.floor_char_boundary(16384)], "[redacted]");
    text[..text.floor_char_boundary(limit)].to_owned()
}

impl ServerErrors {
    /// Return false from the filter to suppress the report.
    pub fn before_send(mut self, filter: fn(&mut Report) -> bool) -> Self {
        self.before_send = Some(filter);
        self
    }
    pub async fn capture_error<E: std::error::Error>(&self, error: &E) -> bool {
        self.capture(Report {
            name: std::any::type_name::<E>().to_owned(),
            message: error.to_string(),
            ..Default::default()
        })
        .await
    }
    /// Pass a route template or an original backtrace when available.
    pub async fn capture(&self, mut report: Report) -> bool {
        static LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
        let Ok(_slot) = LIMIT.try_acquire() else {
            return false;
        };
        report.name = clean(&report.name, 64);
        report.message = clean(&report.message, 512);
        report.stack = clean(&report.stack, 4096);
        report.route = clean(&report.route, 320);
        report.method = clean(&report.method, 16);
        for (field, var) in [
            (&mut report.environment, "WATCHDOG_ENVIRONMENT"),
            (&mut report.release, "WATCHDOG_RELEASE"),
        ] {
            if field.is_empty() {
                *field = std::env::var(var).unwrap_or_default();
            }
            if var == "WATCHDOG_RELEASE"
                && field.len() == 40
                && field.bytes().all(|b| b.is_ascii_hexdigit())
            {
                field.truncate(12);
            }
            *field = clean(field, 96);
        }
        static HINT: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^[a-f0-9]{32}\.[a-f0-9]{32}\.[0-9]{13}$").unwrap());
        if !HINT.is_match(&report.replay) {
            report.replay.clear();
        }
        if let Some(filter) = self.before_send
            && !std::panic::catch_unwind(AssertUnwindSafe(|| filter(&mut report))).unwrap_or(false)
        {
            return false;
        }
        let Ok(client) = CLIENT.as_ref() else {
            return false;
        };
        let mut headers = HeaderMap::new();
        if authorize(&mut headers).is_err() {
            return false;
        }
        let Ok(mut data) = serde_json::to_value(report) else {
            return false;
        };
        data["site"] = self.site.into();
        data["framework"] = "Axum".into();
        data["runtime"] = "Rust".into();
        data["time"] = serde_json::json!(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64
        );
        let body = data.to_string();
        if body.len() > super::LIMIT {
            return false;
        }
        client
            .post("https://t.watchdog.io/v1/server-errors")
            .headers(headers)
            .header(header::CONTENT_TYPE, "application/json")
            .timeout(Duration::from_millis(1500))
            .body(body)
            .send()
            .await
            .is_ok_and(|response| response.status() == StatusCode::ACCEPTED)
    }
}

impl Layer<Route> for ServerErrors {
    type Service = BoxCloneSyncService<Request, Response, Infallible>;
    fn layer(&self, inner: Route) -> Self::Service {
        let reporter = *self;
        BoxCloneSyncService::new(service_fn(move |req: Request| {
            let route = req.extensions().get::<MatchedPath>().cloned();
            let method = req.method().clone();
            let hint = req
                .headers()
                .get("watchdog-replay-context")
                .filter(|v| v.len() == 79)
                .cloned();
            let future = inner.clone().oneshot(req);
            async move {
                match AssertUnwindSafe(future).catch_unwind().await {
                    Ok(result) => result,
                    Err(panic) => {
                        let message = panic
                            .downcast_ref::<String>()
                            .map(String::as_str)
                            .or_else(|| panic.downcast_ref::<&str>().copied())
                            .unwrap_or("Non-string panic");
                        let report = Report {
                            name: "Panic".into(),
                            message: message.into(),
                            route: route.map(|p| p.as_str().to_owned()).unwrap_or_default(),
                            method: method.to_string(),
                            replay: hint
                                .and_then(|h| h.to_str().ok().map(str::to_owned))
                                .unwrap_or_default(),
                            ..Default::default()
                        };
                        let _ = AssertUnwindSafe(reporter.capture(report))
                            .catch_unwind()
                            .await;
                        resume_unwind(panic)
                    }
                }
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[tokio::test]
    async fn panic_only_and_manual() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let layer = Insights::new("wd_test", "example.org")
            .server_errors()
            .before_send(|r| {
                assert!(!r.message.contains("private"));
                if r.name == "Panic" {
                    assert_eq!(r.route, "/item/{id}");
                    assert_eq!(r.method, "GET");
                }
                CALLS.fetch_add(1, Ordering::Relaxed);
                false
            });
        async fn fail() -> StatusCode {
            panic!("failed token = private");
        }
        let app = Router::new()
            .route("/item/{id}", get(fail))
            .route(
                "/status",
                get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
            )
            .layer(layer);
        let request = |path: &str| Request::builder().uri(path).body(Body::empty()).unwrap();
        assert_eq!(
            app.clone()
                .oneshot(request("/status"))
                .await
                .unwrap()
                .status(),
            500
        );
        let err = AssertUnwindSafe(app.oneshot(request("/item/123")))
            .catch_unwind()
            .await
            .unwrap_err();
        assert_eq!(err.downcast_ref::<&str>(), Some(&"failed token = private"));
        assert!(
            !layer
                .capture_error(&std::io::Error::other("user@private.com"))
                .await
        );
        assert_eq!(CALLS.load(Ordering::Relaxed), 2);
    }
}
