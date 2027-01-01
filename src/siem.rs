//! Reads alerts from Elastic Security and Splunk. Both calls only search.
use crate::settings::{Config, Endpoint, Siem};
use crate::wazuh::client::{Docs, Res};
use reqwest::blocking::{Client, RequestBuilder};
use serde_json::{json, Value};
use std::time::Duration;

fn send(cfg: &Config, endpoint: &Endpoint, request: impl FnOnce(&Client, String) -> RequestBuilder) -> Res<Value> {
    if !endpoint.url.starts_with("https://") {
        return Err("The address must start with https://".into());
    }
    let http = Client::builder()
        .danger_accept_invalid_certs(!cfg.verify_tls)
        .timeout(Duration::from_secs(90))
        .build()
        .map_err(|e| e.to_string())?;
    request(&http, endpoint.url.trim_end_matches('/').to_string())
        .basic_auth(&endpoint.username, Some(&endpoint.password))
        .send()
        .and_then(|r| r.error_for_status())
        .and_then(|r| r.json())
        .map_err(|e| e.to_string())
}

/// A pipe can start a command that changes data, so the search may not contain one.
fn splunk_query(search: &str, max: usize) -> Res<String> {
    if search.contains('|') {
        return Err("The Splunk search cannot contain '|'.".into());
    }
    Ok(format!("search {search} | head {max}"))
}

/// The newest alerts, up to `max`.
pub fn alerts(cfg: &Config, max: usize) -> Res<Docs> {
    match cfg.siem {
        Siem::Wazuh => Err("Wazuh is read by its own collector.".into()),
        Siem::Elastic => {
            let body = json!({"size": max.min(10_000), "track_total_hits": true,
                "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}]});
            let v = send(cfg, &cfg.elastic, |http, url| {
                http.post(format!("{url}/.alerts-security.alerts-*/_search?ignore_unavailable=true&allow_no_indices=true")).json(&body)
            })?;
            let hits = v["hits"]["hits"].as_array().ok_or("unexpected answer from Elasticsearch")?;
            Ok(Docs {
                total: v["hits"]["total"]["value"].as_u64().unwrap_or(0),
                items: hits.iter().map(|h| h["_source"].clone()).collect(),
                missing: v["_shards"]["total"].as_u64() == Some(0),
                error: None,
            })
        }
        Siem::Splunk => {
            let query = splunk_query(&cfg.splunk_search, max)?;
            let form = [("exec_mode", "oneshot"), ("output_mode", "json"), ("count", "0"),
                ("earliest_time", "-7d"), ("search", query.as_str())];
            let v = send(cfg, &cfg.splunk, |http, url| http.post(format!("{url}/services/search/jobs")).form(&form))?;
            let items = v["results"].as_array().ok_or("unexpected answer from Splunk")?.clone();
            Ok(Docs { total: items.len() as u64, items, missing: false, error: None })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::splunk_query;

    #[test]
    fn splunk_search_cannot_run_commands() {
        assert!(splunk_query("index=main | delete", 5).is_err());
        assert_eq!(splunk_query("index=main", 5).unwrap(), "search index=main | head 5");
    }
}
