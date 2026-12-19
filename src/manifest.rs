use super::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Instant,
};

pub const ORIGIN: &str = "https://t.watchdog.io";
type Assets = HashMap<String, (String, Bytes)>;

#[derive(Deserialize)]
pub struct Routes {
    pub events: u8,
    pub permission: u8,
    pub upload: u8,
}

#[derive(Deserialize)]
struct Manifest {
    version: u8,
    revision: String,
    scripts: HashMap<String, String>,
    routes: Routes,
}

pub struct Release {
    revision: u64,
    pub routes: Routes,
    assets: Assets,
    loaded: Instant,
}
impl Release {
    pub fn asset(&self, name: &str) -> Option<Bytes> {
        self.assets.get(name).map(|(_, b)| b.clone())
    }
    pub fn recording(&self) -> bool {
        self.routes.permission > 0
            && self.routes.upload > 0
            && self.assets.contains_key("replay.js")
            && self.assets.contains_key("worker.js")
    }
}
fn revision(s: &str) -> Option<u64> {
    if s.starts_with('0') || s.len() > 15 || !s.bytes().all(|x| x.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}
pub fn valid_name(s: &str) -> bool {
    s.strip_suffix(".js").is_some_and(|n| {
        n.len() <= 31
            && n.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && n.bytes()
                .all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == b'-')
    })
}
impl Manifest {
    fn parse(data: &[u8]) -> Option<(Self, u64)> {
        let m: Self = serde_json::from_slice(data).ok()?;
        let r = revision(&m.revision)?;
        if m.version != 1
            || m.scripts.len() > 8
            || !m.scripts.contains_key("tracker.js")
            || [m.routes.events, m.routes.permission, m.routes.upload]
                .into_iter()
                .any(|v| v > 99)
            || m.scripts.iter().any(|(n, h)| {
                !valid_name(n)
                    || h.len() != 64
                    || !h
                        .bytes()
                        .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
            })
        {
            return None;
        }
        Some((m, r))
    }
}
async fn download(path: &str, mime: &str, limit: usize) -> Option<Bytes> {
    let r = CLIENT
        .as_ref()
        .ok()?
        .get(format!("{ORIGIN}/v1/sdk/{path}"))
        .send()
        .await
        .ok()?;
    if r.status() != StatusCode::OK
        || r.headers()
            .get(header::CONTENT_TYPE)?
            .to_str()
            .ok()?
            .split(';')
            .next()?
            != mime
    {
        return None;
    }
    bounded(r, limit).await
}
pub async fn bounded(mut r: reqwest::Response, limit: usize) -> Option<Bytes> {
    let mut bytes = Vec::new();
    while let Some(chunk) = r.chunk().await.ok()? {
        if bytes.len() + chunk.len() > limit {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    Some(bytes.into())
}
async fn refresh(old: Option<Arc<Release>>) -> Option<Arc<Release>> {
    let data = download("manifest.json", "application/json", 8192).await?;
    let (m, revision) = Manifest::parse(&data)?;
    if old.as_ref().is_some_and(|r| r.revision > revision) {
        return None;
    }
    let mut assets = Assets::new();
    let mut pending = tokio::task::JoinSet::new();
    for (name, hash) in m.scripts {
        if let Some(pair) = old
            .as_ref()
            .and_then(|r| r.assets.get(&name))
            .filter(|p| p.0 == hash)
        {
            assets.insert(name, pair.clone());
            continue;
        }
        pending.spawn(async move {
            let data = download(&format!("scripts/{hash}"), "text/javascript", 524288).await?;
            if format!("{:x}", Sha256::digest(&data)) != hash {
                return None;
            }
            Some((name, (hash, data)))
        });
    }
    while let Some(result) = pending.join_next().await {
        let (name, pair) = result.ok()??;
        assets.insert(name, pair);
    }
    Some(Arc::new(Release {
        revision,
        assets,
        routes: m.routes,
        loaded: Instant::now(),
    }))
}

#[derive(Default)]
struct Cache {
    active: Option<Arc<Release>>,
    retry: Option<Instant>,
    pending: Option<tokio::sync::watch::Receiver<bool>>,
}
static CACHE: Mutex<Cache> = Mutex::new(Cache {
    active: None,
    retry: None,
    pending: None,
});
impl Cache {
    fn usable(&self) -> Option<Arc<Release>> {
        self.active
            .clone()
            .filter(|r| r.loaded.elapsed() < Duration::from_secs(3600))
    }
    fn start(&mut self, hint: u64) {
        if self.pending.is_some()
            || self.retry.is_some_and(|at| Instant::now() < at)
            || self.active.as_ref().is_some_and(|r| {
                hint <= r.revision && r.loaded.elapsed() < Duration::from_secs(600)
            })
        {
            return;
        }
        let (tx, rx) = tokio::sync::watch::channel(false);
        self.pending = Some(rx);
        let old = self.active.clone();
        tokio::spawn(async move {
            let fresh = tokio::time::timeout(Duration::from_secs(6), refresh(old))
                .await
                .ok()
                .flatten();
            let mut c = CACHE.lock().unwrap();
            c.pending = None;
            if let Some(value) = fresh {
                c.active = Some(value);
                c.retry = None;
            } else {
                c.retry = Some(Instant::now() + Duration::from_secs(30));
            }
            let _ = tx.send(true);
        });
    }
}
pub fn observe(h: &HeaderMap) {
    if let Some(n) = h
        .get("watchdog-service-version")
        .and_then(|v| v.to_str().ok())
        .and_then(revision)
    {
        CACHE.lock().unwrap().start(n);
    }
}
pub async fn current() -> Result<Arc<Release>, StatusCode> {
    let mut wait = {
        let mut c = CACHE.lock().unwrap();
        c.start(0);
        if let Some(r) = c.usable() {
            return Ok(r);
        }
        c.pending.clone().ok_or(StatusCode::SERVICE_UNAVAILABLE)?
    };
    let _ = wait.changed().await;
    CACHE
        .lock()
        .unwrap()
        .usable()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn constrained_manifest() {
        for name in [
            "../foo.js",
            "a/b.js",
            "https://example.org",
            "x.js?a",
            "A.js",
            "foo.js.js",
        ] {
            assert!(!valid_name(name))
        }
        let mut m = serde_json::json!({"version":1,"revision":"12","scripts":{"tracker.js":"a".repeat(64)},"routes":{"events":1,"permission":0,"upload":2}});
        assert!(Manifest::parse(m.to_string().as_bytes()).is_some());
        m["scripts"]["tracker.js"] = serde_json::json!("https://example.org");
        assert!(Manifest::parse(m.to_string().as_bytes()).is_none());
        assert!(revision("+12").is_none());
    }
}
