use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, CONTENT_TYPE};
use serde::Serialize;
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VvakoError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("API error ({code}): {message}")]
    Api {
        status: u16,
        code: String,
        message: String,
        raw: Value,
    },
    #[error("Timed out waiting for task completion")]
    Timeout,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityRequest {
    pub app_name: String,
    pub nonce: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_hash: Option<String>,
    pub app_version_code: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_device: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub android_sdk: Option<u32>,
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_hook: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderIntegrityRequest {
    pub registrar_session_id: String,
    pub app_name: String,
    pub app_version_code: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_hash: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_hook: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationRequest {
    pub authkey: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apk_version_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apk_signature_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_boot_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_boot_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enc: Option<String>,
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_hook: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnstileRequest {
    pub url: String,
    pub site_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c_data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_hook: Option<String>,
}

#[derive(Clone)]
pub struct VvakoClient {
    api_key: String,
    base_url: String,
    http: reqwest::Client,
}

impl VvakoClient {
    pub fn new(api_key: impl Into<String>) -> Self {
        Self::with_base_url(api_key, "https://vvako.com")
    }

    pub fn with_base_url(api_key: impl Into<String>, base_url: impl Into<String>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("reqwest client");
        Self {
            api_key: api_key.into().trim().to_string(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http,
        }
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        query: Option<&[(&str, &str)]>,
        body: Option<&Value>,
        idempotency_key: Option<&str>,
        skip_key_header: bool,
    ) -> Result<Value, VvakoError> {
        let url = format!("{}{}", self.base_url, path);
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        if !skip_key_header {
            if let Ok(v) = HeaderValue::from_str(&self.api_key) {
                headers.insert("X-API-Key", v);
            }
        }
        if let Some(idem) = idempotency_key {
            if !idem.is_empty() {
                if let Ok(v) = HeaderValue::from_str(idem) {
                    headers.insert("Idempotency-Key", v);
                }
            }
        }

        let mut req = self.http.request(method, &url).headers(headers);
        if let Some(q) = query {
            req = req.query(q);
        }
        if let Some(b) = body {
            req = req.header(CONTENT_TYPE, "application/json").json(b);
        }

        let resp = req.send().await?;
        let status = resp.status().as_u16();
        let data: Value = resp.json().await.unwrap_or_else(|_| json!({}));

        let is_err_status = status >= 400;
        let is_err_body = data.get("status").and_then(|v| v.as_str()) == Some("error")
            || data.get("errorId").and_then(|v| v.as_i64()).unwrap_or(0) > 0;

        if is_err_status || is_err_body {
            let code = data
                .get("id")
                .or_else(|| data.get("errorCode"))
                .and_then(|v| v.as_str())
                .unwrap_or("API_ERROR")
                .to_string();
            let message = data
                .get("message")
                .or_else(|| data.get("errorDescription"))
                .and_then(|v| v.as_str())
                .unwrap_or("Request failed")
                .to_string();
            return Err(VvakoError::Api {
                status,
                code,
                message,
                raw: data,
            });
        }
        Ok(data)
    }

    async fn wait_for_task<F, Fut>(
        &self,
        mut poll_fn: F,
        poll_interval: Duration,
        timeout: Duration,
    ) -> Result<Value, VvakoError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<Value, VvakoError>>,
    {
        let start = Instant::now();
        loop {
            let res = poll_fn().await?;
            let st = res
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_lowercase();
            if st == "done" || st == "ready" || st == "success" {
                return Ok(res);
            }
            if st == "error" || st == "failed" {
                return Err(VvakoError::Api {
                    status: 200,
                    code: res
                        .get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("TASK_FAILED")
                        .to_string(),
                    message: res
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Task failed")
                        .to_string(),
                    raw: res,
                });
            }
            if start.elapsed() >= timeout {
                return Err(VvakoError::Timeout);
            }
            tokio::time::sleep(poll_interval).await;
        }
    }

    pub async fn get_balance(&self) -> Result<Value, VvakoError> {
        self.request(reqwest::Method::GET, "/balance", None, None, None, false)
            .await
    }

    pub async fn create_integrity_task(
        &self,
        req: &IntegrityRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Value, VvakoError> {
        let body = serde_json::to_value(req).unwrap_or_default();
        self.request(
            reqwest::Method::POST,
            "/integrity/getToken",
            None,
            Some(&body),
            idempotency_key,
            false,
        )
        .await
    }

    pub async fn get_integrity_status(&self, id: &str) -> Result<Value, VvakoError> {
        self.request(
            reqwest::Method::GET,
            "/integrity/getStatus",
            Some(&[("id", id)]),
            None,
            None,
            false,
        )
        .await
    }

    pub async fn solve_integrity(
        &self,
        req: &IntegrityRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Value, VvakoError> {
        let created = self.create_integrity_task(req, idempotency_key).await?;
        let task_id = created
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        self.wait_for_task(
            || {
                let tid = task_id.clone();
                async move { self.get_integrity_status(&tid).await }
            },
            Duration::from_secs(2),
            Duration::from_secs(120),
        )
        .await
    }

    pub async fn create_provider_integrity_task(
        &self,
        provider: &str,
        req: &ProviderIntegrityRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Value, VvakoError> {
        let path = format!("/{}/integrity/getToken", provider);
        let body = serde_json::to_value(req).unwrap_or_default();
        self.request(
            reqwest::Method::POST,
            &path,
            None,
            Some(&body),
            idempotency_key,
            false,
        )
        .await
    }

    pub async fn get_provider_integrity_status(
        &self,
        provider: &str,
        id: &str,
        session_id: &str,
    ) -> Result<Value, VvakoError> {
        let path = format!("/{}/integrity/getStatus", provider);
        self.request(
            reqwest::Method::GET,
            &path,
            Some(&[("id", id), ("registrarSessionId", session_id)]),
            None,
            None,
            false,
        )
        .await
    }

    pub async fn solve_provider_integrity(
        &self,
        provider: &str,
        req: &ProviderIntegrityRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Value, VvakoError> {
        let created = self
            .create_provider_integrity_task(provider, req, idempotency_key)
            .await?;
        let task_id = created
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let prov = provider.to_string();
        let sess = req.registrar_session_id.clone();
        self.wait_for_task(
            || {
                let p = prov.clone();
                let tid = task_id.clone();
                let s = sess.clone();
                async move { self.get_provider_integrity_status(&p, &tid, &s).await }
            },
            Duration::from_secs(2),
            Duration::from_secs(120),
        )
        .await
    }

    pub async fn create_attestation_task(
        &self,
        req: &AttestationRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Value, VvakoError> {
        let body = serde_json::to_value(req).unwrap_or_default();
        self.request(
            reqwest::Method::POST,
            "/attestation/getToken",
            None,
            Some(&body),
            idempotency_key,
            false,
        )
        .await
    }

    pub async fn get_attestation_status(&self, id: &str) -> Result<Value, VvakoError> {
        self.request(
            reqwest::Method::GET,
            "/attestation/getStatus",
            Some(&[("id", id)]),
            None,
            None,
            false,
        )
        .await
    }

    pub async fn create_turnstile_task(
        &self,
        req: &TurnstileRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Value, VvakoError> {
        let body = serde_json::to_value(req).unwrap_or_default();
        self.request(
            reqwest::Method::POST,
            "/turnstile/getToken",
            None,
            Some(&body),
            idempotency_key,
            false,
        )
        .await
    }

    pub async fn get_turnstile_status(&self, id: &str) -> Result<Value, VvakoError> {
        self.request(
            reqwest::Method::GET,
            "/turnstile/getStatus",
            Some(&[("id", id)]),
            None,
            None,
            false,
        )
        .await
    }

    pub async fn create_task(
        &self,
        task: Value,
        idempotency_key: Option<&str>,
    ) -> Result<Value, VvakoError> {
        let body = json!({ "clientKey": self.api_key, "task": task });
        self.request(
            reqwest::Method::POST,
            "/createTask",
            None,
            Some(&body),
            idempotency_key,
            true,
        )
        .await
    }

    pub async fn get_task_result(&self, task_id: &str) -> Result<Value, VvakoError> {
        let body = json!({ "clientKey": self.api_key, "taskId": task_id });
        self.request(
            reqwest::Method::POST,
            "/getTaskResult",
            None,
            Some(&body),
            None,
            true,
        )
        .await
    }

    pub async fn get_balance_v2(&self) -> Result<Value, VvakoError> {
        let body = json!({ "clientKey": self.api_key });
        self.request(
            reqwest::Method::POST,
            "/getBalance",
            None,
            Some(&body),
            None,
            true,
        )
        .await
    }

    pub async fn get_push_pushes(&self, id: &str) -> Result<Value, VvakoError> {
        self.request(
            reqwest::Method::GET,
            "/push/getPushes",
            Some(&[("id", id)]),
            None,
            None,
            false,
        )
        .await
    }

    pub async fn get_email_stock(&self, app_name: &str, email_type: &str) -> Result<Value, VvakoError> {
        self.request(
            reqwest::Method::GET,
            "/email/getStock",
            Some(&[("appName", app_name), ("type", email_type)]),
            None,
            None,
            false,
        )
        .await
    }

    pub async fn get_email_price(&self, app_name: &str, email_type: &str) -> Result<Value, VvakoError> {
        self.request(
            reqwest::Method::GET,
            "/email/getPrice",
            Some(&[("appName", app_name), ("type", email_type)]),
            None,
            None,
            false,
        )
        .await
    }

    pub async fn registrar_start(
        &self,
        provider: &str,
        session_id: &str,
        app_name: &str,
        app_version_code: &str,
    ) -> Result<Value, VvakoError> {
        let path = format!("/{}/registrar/start", provider);
        self.request(
            reqwest::Method::GET,
            &path,
            Some(&[
                ("registrarSessionId", session_id),
                ("appName", app_name),
                ("appVersionCode", app_version_code),
            ]),
            None,
            None,
            false,
        )
        .await
    }

    pub async fn registrar_get_binding(
        &self,
        provider: &str,
        session_id: &str,
    ) -> Result<Value, VvakoError> {
        let path = format!("/{}/registrar/getBinding", provider);
        self.request(
            reqwest::Method::GET,
            &path,
            Some(&[("registrarSessionId", session_id)]),
            None,
            None,
            false,
        )
        .await
    }

    pub async fn get_app_params(&self, provider: &str, app: &str) -> Result<Value, VvakoError> {
        let path = format!("/{}/appParams", provider);
        self.request(
            reqwest::Method::GET,
            &path,
            Some(&[("app", app)]),
            None,
            None,
            false,
        )
        .await
    }

    pub async fn get_supported_apps(&self) -> Result<Value, VvakoError> {
        self.request(
            reqwest::Method::GET,
            "/api/catalog/apps",
            None,
            None,
            None,
            true,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_integrity_request_camel_case() {
        let req = IntegrityRequest {
            app_name: "org.telegram.messenger".into(),
            nonce: "abc".into(),
            request_hash: None,
            app_version_code: 50000,
            app_device: None,
            token_type: Some("std".into()),
            android_sdk: Some(35),
            reference: None,
            web_hook: None,
        };
        let v = serde_json::to_value(&req).unwrap();
        assert_eq!(v["appName"], "org.telegram.messenger");
        assert_eq!(v["appVersionCode"], 50000);
        assert_eq!(v["type"], "std");
        assert_eq!(v["androidSdk"], 35);
        assert!(v.get("appDevice").is_none());
        assert!(v.get("requestHash").is_none());
    }

    #[test]
    fn serializes_provider_integrity_request_camel_case() {
        let req = ProviderIntegrityRequest {
            registrar_session_id: "sess_1".into(),
            app_name: "snapchat".into(),
            app_version_code: 335872,
            nonce: Some("abc".into()),
            token_type: Some("classic".into()),
            ..Default::default()
        };
        let v = serde_json::to_value(&req).unwrap();
        assert_eq!(v["registrarSessionId"], "sess_1");
        assert_eq!(v["appName"], "snapchat");
        assert_eq!(v["appVersionCode"], 335872);
        assert_eq!(v["nonce"], "abc");
        assert_eq!(v["type"], "classic");
        assert!(v.get("requestHash").is_none());
    }
}
