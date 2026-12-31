use crate::settings::{Config, Endpoint};
use reqwest::blocking::{Client, RequestBuilder};
use serde_json::{json, Value};
use std::time::Duration;

pub type Res<T> = Result<T, String>;

pub struct Wazuh<'a> {
    http: Client,
    cfg: &'a Config,
    token: String,
}

fn url(e: &Endpoint, path: &str) -> String {
    format!("{}{}", e.url.trim_end_matches('/'), path)
}

fn send(r: RequestBuilder) -> Res<String> {
    let resp = r.send().map_err(|e| format!("{e}"))?;
    let status = resp.status();
    let body = resp.text().map_err(|e| format!("{e}"))?;
    if status.is_success() {
        Ok(body)
    } else {
        Err(format!("HTTP {status}: {}", body.chars().take(300).collect::<String>()))
    }
}

fn parse(s: String) -> Res<Value> {
    serde_json::from_str(&s).map_err(|e| format!("bad JSON: {e}"))
}

pub struct Docs {
    pub total: u64,
    pub items: Vec<Value>,
    pub missing: bool,
    pub error: Option<String>,
}

impl<'a> Wazuh<'a> {
    pub fn new(cfg: &'a Config) -> Res<Self> {
        // Passwords are only ever sent over an encrypted connection.
        if [&cfg.api, &cfg.indexer].iter().any(|e| !e.url.starts_with("https://")) {
            return Err("Wazuh addresses must start with https://".into());
        }
        let http = Client::builder()
            .danger_accept_invalid_certs(!cfg.verify_tls)
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { http, cfg, token: String::new() })
    }

    pub fn max_docs(&self) -> usize {
        self.cfg.max_docs
    }

    pub fn login(&mut self) -> Res<()> {
        let a = &self.cfg.api;
        let r = self.http.post(url(a, "/security/user/authenticate?raw=true"))
            .basic_auth(&a.username, Some(&a.password));
        self.token = send(r)?.trim().to_string();
        Ok(())
    }

    pub fn api(&self, path: &str) -> Res<Value> {
        let r = self.http.get(url(&self.cfg.api, path)).bearer_auth(&self.token);
        send(r).and_then(parse)
    }

    fn idx(&self, path: &str, body: Value) -> Res<Value> {
        let i = &self.cfg.indexer;
        let r = self.http.post(url(i, path)).basic_auth(&i.username, Some(&i.password)).json(&body);
        send(r).and_then(parse)
    }

    pub fn ping_indexer(&self) -> Res<()> {
        let i = &self.cfg.indexer;
        send(self.http.get(url(i, "/")).basic_auth(&i.username, Some(&i.password))).map(|_| ())
    }

    /// Reads up to `max` records, newest first, using the scroll API.
    pub fn search(&self, pattern: &str, max: usize) -> Docs {
        let mut d = Docs { total: 0, items: vec![], missing: false, error: None };
        let body = json!({
            "size": max.min(1000), "track_total_hits": true,
            "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}]
        });
        let path = format!("/{pattern}/_search?scroll=1m&ignore_unavailable=true&allow_no_indices=true");
        let mut page = self.idx(&path, body);
        let mut scroll = None;
        loop {
            let v = match page {
                Ok(v) => v,
                Err(e) => { d.error = Some(e); break; }
            };
            if d.items.is_empty() {
                d.total = v["hits"]["total"]["value"].as_u64().unwrap_or(0);
                d.missing = v["_shards"]["total"].as_u64() == Some(0);
            }
            scroll = v["_scroll_id"].as_str().map(String::from).or(scroll);
            let hits = v["hits"]["hits"].as_array().cloned().unwrap_or_default();
            if hits.is_empty() { break; }
            d.items.extend(hits.into_iter().map(|mut h| h["_source"].take()));
            if d.items.len() >= max { d.items.truncate(max); break; }
            let id = v["_scroll_id"].clone();
            page = self.idx("/_search/scroll", json!({"scroll": "1m", "scroll_id": id}));
        }
        // Free the search on the server; it would expire anyway, so errors are ignored.
        if let Some(id) = scroll {
            let i = &self.cfg.indexer;
            let _ = self.http.delete(url(i, "/_search/scroll"))
                .basic_auth(&i.username, Some(&i.password))
                .json(&json!({"scroll_id": id}))
                .send();
        }
        d
    }
}
