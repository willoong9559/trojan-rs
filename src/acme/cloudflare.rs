use std::{env, time::Duration};

use anyhow::{bail, ensure, Context, Result};
use reqwest::{header, Client, RequestBuilder};
use serde::Deserialize;
use serde_json::json;
use tokio::time::{sleep, Instant};

use crate::config::CloudflareSettings;

pub(super) struct Cloudflare {
    client: Client,
    token: String,
    records_url: String,
    resolver_url: String,
}

impl Cloudflare {
    pub(super) fn new(settings: &CloudflareSettings) -> Result<Self> {
        let token = match &settings.api_token {
            Some(token) => token.clone(),
            None => {
                let name = &settings.api_token_env;
                let token = env::var(name).with_context(|| {
                    format!("configure Cloudflare api_token or set {name} for DNS-01")
                })?;
                ensure!(!token.trim().is_empty(), "{name} is empty");
                token
            }
        };
        Ok(Self {
            client: Client::builder()
                .timeout(Duration::from_secs(20))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            token,
            records_url: format!(
                "https://api.cloudflare.com/client/v4/zones/{}/dns_records",
                settings.zone_id
            ),
            resolver_url: "https://cloudflare-dns.com/dns-query".into(),
        })
    }

    pub(super) async fn publish(&self, name: &str, value: &str) -> Result<String> {
        let request = self.client.post(&self.records_url).json(&json!({
            "type": "TXT", "name": name, "content": format!("\"{value}\""), "ttl": 60
        }));
        let response = self.api(request).await?;
        ensure!(
            response.success,
            "Cloudflare TXT creation failed (codes {:?})",
            response.codes()
        );
        let id = response
            .result
            .context("Cloudflare omitted the record ID")?
            .id;
        validate_id(&id)?;
        Ok(id)
    }

    pub(super) async fn delete(&self, id: &str) -> Result<()> {
        validate_id(id)?;
        let response = self
            .api(self.client.delete(format!("{}/{id}", self.records_url)))
            .await?;
        // A previous delete may have succeeded just before the process stopped.
        ensure!(
            response.success || response.errors.iter().any(|e| e.code == 81044),
            "Cloudflare TXT deletion failed (codes {:?})",
            response.codes()
        );
        Ok(())
    }

    async fn api(&self, request: RequestBuilder) -> Result<ApiResponse> {
        let response = request.bearer_auth(&self.token).send().await?;
        let status = response.status();
        let body: ApiResponse = response
            .json()
            .await
            .with_context(|| format!("invalid Cloudflare API response (HTTP {status})"))?;
        ensure!(
            !body.success || status.is_success(),
            "Cloudflare API returned HTTP {status}"
        );
        Ok(body)
    }

    pub(super) async fn wait_visible(&self, name: &str, value: &str) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(600);
        loop {
            let result = self.visible(name, value).await;
            match result {
                Ok(true) => return Ok(()),
                Err(error) if Instant::now() >= deadline => {
                    return Err(error.context("DNS propagation check failed"))
                }
                Ok(false) if Instant::now() >= deadline => {
                    bail!("timed out waiting for TXT at {name}")
                }
                _ => sleep(Duration::from_secs(5)).await,
            }
        }
    }

    async fn visible(&self, name: &str, value: &str) -> Result<bool> {
        let answer: DnsResponse = self
            .client
            .get(&self.resolver_url)
            .query(&[("name", name), ("type", "TXT")])
            .header(header::ACCEPT, "application/dns-json")
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(answer.contains_txt(name, value))
    }
}

fn validate_id(id: &str) -> Result<()> {
    ensure!(
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid Cloudflare record ID"
    );
    Ok(())
}

#[derive(Deserialize)]
struct ApiResponse {
    success: bool,
    result: Option<Record>,
    #[serde(default)]
    errors: Vec<ApiError>,
}

impl ApiResponse {
    fn codes(&self) -> Vec<u32> {
        self.errors.iter().map(|e| e.code).collect()
    }
}

#[derive(Deserialize)]
struct Record {
    id: String,
}

#[derive(Deserialize)]
struct ApiError {
    code: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DnsResponse {
    status: u16,
    #[serde(default)]
    answer: Vec<DnsRecord>,
}

impl DnsResponse {
    fn contains_txt(&self, name: &str, value: &str) -> bool {
        self.status == 0
            && self.answer.iter().any(|rr| {
                rr.kind == 16
                    && rr.name.trim_end_matches('.').eq_ignore_ascii_case(name)
                    && (rr.data == value
                        || rr.data.strip_prefix('"').and_then(|v| v.strip_suffix('"'))
                            == Some(value))
            })
    }
}

#[derive(Deserialize)]
struct DnsRecord {
    name: String,
    #[serde(rename = "type")]
    kind: u16,
    data: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn client_uses_inline_token_without_reading_environment_variable() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let settings: CloudflareSettings = toml::from_str(
            r#"
            zone_id = "0123456789abcdef0123456789abcdef"
            api_token = "inline-test-token"
            api_token_env = "TROJAN_RS_TEST_UNUSED_CF_TOKEN"
        "#,
        )
        .unwrap();
        assert!(!format!("{settings:?}").contains("inline-test-token"));
        assert_eq!(
            Cloudflare::new(&settings).unwrap().token,
            "inline-test-token"
        );
    }

    #[test]
    fn propagation_requires_the_expected_txt_on_the_requested_name() {
        let name = "_acme-challenge.example.com";
        let mut result: DnsResponse = serde_json::from_value(json!({"Status":0, "Answer":[
            {"name":"_ACME-CHALLENGE.example.com.", "type":16, "data":"\"old-token\""},
            {"name":"other.example.com.", "type":16, "data":"expected"},
            {"name":name, "type":5, "data":"expected"}
        ]}))
        .unwrap();
        assert!(!result.contains_txt(name, "expected"));
        result.answer[0].data = "\"expected\"".into();
        assert!(result.contains_txt(name, "expected"));
        result.status = 3;
        assert!(!result.contains_txt(name, "expected"));
    }
}
