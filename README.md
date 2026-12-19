# Vvako Rust SDK

[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Official async Rust SDK for **[vvako.com](https://vvako.com)** — one `vvako_` API key and one USD wallet balance for:

- **Google Play Integrity** (Classic & Standard Express)
- **Android Key Attestation** (RKP KeyMint & Legacy Keymaster)
- **Cloudflare Turnstile & WAF Clearance**
- **Mobile reCAPTCHA** & **FCM/APNs Push Tokens**
- **1-Line JSON v2 Drop-In** (`/createTask`, `/getTaskResult`, `/getBalance`)

---

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
vvako = { git = "https://github.com/etrnkz/vvako-rs" }
tokio = { version = "1", features = ["full"] }
```

---

## Quickstart

```rust
use vvako::{AttestationRequest, IntegrityRequest, TurnstileRequest, VvakoClient};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = VvakoClient::new("vvako_your_key");

    // 1. Check account balance
    let balance = client.get_balance().await?;
    println!("Balance: {}", balance);

    // 2. Google Play Integrity (Classic or Standard Express)
    let integrity = client
        .solve_integrity(
            &IntegrityRequest {
                app_name: "org.telegram.messenger".into(),
                nonce: "dGVzdF9ub25jZV8xMjM0NTY=".into(),
                app_version_code: 50000,
                app_device: Some("Android".into()),
                token_type: Some("std".into()),
                android_sdk: Some(35),
                ..Default::default()
            },
            Some("idem-uuid-123"),
        )
        .await?;
    println!("Integrity token: {}", integrity["token"]);

    // 3. Android Key Attestation (RKP & Legacy)
    let att = client
        .create_attestation_task(
            &AttestationRequest {
                authkey: "your_authkey".into(),
                package_name: Some("com.example.app".into()),
                apk_version_code: Some("12345".into()),
                apk_signature_sha256: None,
                verified_boot_key: None,
                verified_boot_hash: None,
                enc: None,
                reference: None,
                web_hook: None,
            },
            None,
        )
        .await?;
    println!("Attestation task: {}", att);

    // 4. Cloudflare Turnstile
    let ts = client
        .create_turnstile_task(
            &TurnstileRequest {
                url: "https://example.com".into(),
                site_key: "0x4AAAAAAATest".into(),
                action: None,
                c_data: None,
                web_hook: None,
            },
            None,
        )
        .await?;
    println!("Turnstile task: {}", ts);

    Ok(())
}
```

---

## 1-Line JSON v2 Drop-In (2Captcha / CapMonster)

```rust
use serde_json::json;

let task = client.create_task(
    json!({
        "type": "TurnstileTaskProxyless",
        "websiteURL": "https://example.com",
        "websiteKey": "0x4AAAAAAATest"
    }),
    None,
).await?;
let result = client.get_task_result(task["taskId"].as_str().unwrap_or("")).await?;
```

---

## API Reference & Support

- **API Docs:** [https://vvako.com/docs](https://vvako.com/docs)
- **Guides:** [https://vvako.com/guides](https://vvako.com/guides)
- **Support & Custom Packages:** [https://vvako.com/support](https://vvako.com/support) (`support@vvako.com`)
