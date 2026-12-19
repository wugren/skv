use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use http::{Method, StatusCode};
use serde_json::{Value, json};
use sfo_http::{
    http_server::HttpServer,
    hyper_server::{HyperHttpServer, HyperRequest},
};
use skv_server::account::AdminAuthenticator;

use crate::{
    alarm::AlarmState,
    audit::AuditAction,
    client_credentials::CredentialStatus,
    key_management::{KeyAlgorithm, KeyInfo, VaultAccessError, VaultSession, VaultState},
    logging::{BUCKET_MS, DAY_MS, LogError, LogStore, OutcomeCounts, bucket_window, utc_day_window},
    storage::ServiceStorage,
};

use super::RuntimeInfo;

const EXPIRING_SECONDS: i64 = 30 * 86_400;
const ROUTE: &str = "/api/admin/v1/overview";

struct DayStats {
    counts: OutcomeCounts,
    mean_duration_ms: Option<f64>,
    p99_duration_ms: Option<i64>,
}

fn clock_ms() -> Result<i64, StatusCode> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    i64::try_from(elapsed.as_millis()).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

fn day_json(stats: &DayStats) -> Value {
    json!({
        "requests": stats.counts.total(),
        "success": stats.counts.success,
        "denied": stats.counts.denied,
        "error": stats.counts.error,
        "mean_duration_ms": stats.mean_duration_ms,
        "p99_duration_ms": stats.p99_duration_ms,
    })
}

async fn day_stats(store: &LogStore, from_ms: i64, to_ms: i64) -> Result<DayStats, LogError> {
    if to_ms <= from_ms {
        return Ok(DayStats {
            counts: OutcomeCounts::default(),
            mean_duration_ms: None,
            p99_duration_ms: None,
        });
    }
    Ok(DayStats {
        counts: store.outcome_counts(from_ms, to_ms).await?,
        mean_duration_ms: store.summarize(from_ms, to_ms).await?.mean_duration_ms,
        p99_duration_ms: store.p99_duration_ms(from_ms, to_ms).await?,
    })
}

async fn signing_section(
    storage: &ServiceStorage,
    now_ms: i64,
    connected: bool,
) -> Result<(Value, OutcomeCounts, Option<&'static str>), StatusCode> {
    let unavailable = |reason: &'static str| {
        Ok((
            json!({"available": false, "reason": reason}),
            OutcomeCounts::default(),
            Some(reason),
        ))
    };
    let Some(store) = storage.logs.get() else {
        return unavailable("diagnostic_log_unavailable");
    };
    if !connected {
        return unavailable("signing_events_unavailable");
    }

    let (today_start, tomorrow_start) = utc_day_window(now_ms);
    let today_to = now_ms.min(tomorrow_start);
    let yesterday_start = today_start - DAY_MS;
    let last_24h_start = now_ms - DAY_MS;

    let today = day_stats(store, today_start, today_to)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let yesterday = day_stats(store, yesterday_start, today_start)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let last_24h = store
        .outcome_counts(last_24h_start, now_ms)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;

    let (bucket_start, bucket_end) = bucket_window(now_ms);
    let buckets = store
        .bucket_outcome_counts(bucket_start, bucket_end, BUCKET_MS)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let buckets: Vec<Value> = buckets
        .iter()
        .enumerate()
        .map(|(index, counts)| {
            let start_ms = bucket_start + index as i64 * BUCKET_MS;
            json!({
                "start_ms": start_ms,
                "end_ms": start_ms + BUCKET_MS,
                "success": counts.success,
                "denied": counts.denied,
                "error": counts.error,
            })
        })
        .collect();

    let success_change_percent = (yesterday.counts.success > 0).then(|| {
        (today.counts.success - yesterday.counts.success) as f64 * 100.0
            / yesterday.counts.success as f64
    });
    let section = json!({
        "available": true,
        "today": day_json(&today),
        "yesterday": day_json(&yesterday),
        "change": {
            "success_delta": today.counts.success - yesterday.counts.success,
            "success_change_percent": success_change_percent,
        },
        "last_24h": {
            "denied": last_24h.denied,
            "error": last_24h.error,
            "failed": last_24h.denied.saturating_add(last_24h.error),
        },
        "buckets_5m": buckets,
    });
    Ok((section, last_24h, None))
}

fn key_counts(all: &[KeyInfo], now_seconds: u64) -> (Value, i64) {
    let horizon = now_seconds.saturating_add(EXPIRING_SECONDS as u64);
    let expiring = all
        .iter()
        .filter(|key| {
            key.expires
                .is_some_and(|deadline| deadline > now_seconds && deadline <= horizon)
        })
        .count();
    let count = |algorithm: KeyAlgorithm| {
        all.iter()
            .filter(|key| key.algorithm == algorithm)
            .count()
    };
    let section = json!({
        "available": true,
        "total": all.len(),
        "by_algorithm": {
            "ssh-ed25519": count(KeyAlgorithm::Ed25519),
            "ecdsa-sha2-nistp256": count(KeyAlgorithm::EcdsaP256),
            "ssh-rsa": count(KeyAlgorithm::Rsa),
        },
        "expired": all.iter().filter(|key| key.expires.is_some_and(|deadline| now_seconds >= deadline)).count(),
        "without_expiry": all.iter().filter(|key| key.expires.is_none()).count(),
        "expiring_within_30_days": expiring,
        "locked": {
            "available": false,
            "reason": "not_supported",
        },
    });
    (section, expiring as i64)
}

async fn key_section(
    vault: &Arc<VaultSession>,
    now_seconds: u64,
) -> Result<(Value, i64, bool), StatusCode> {
    if vault.state() != VaultState::Unlocked {
        return Ok((json!({"available": false, "reason": "vault_unavailable"}), 0, false));
    }
    let session = vault.clone();
    let listed = tokio::task::spawn_blocking(move || {
        session.with_store(|store| store.list_keys())
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let all = match listed {
        Ok(keys) => keys,
        Err(VaultAccessError::Locked(_)) => {
            return Ok((json!({"available": false, "reason": "vault_unavailable"}), 0, false));
        }
        Err(VaultAccessError::Key(_)) => return Err(StatusCode::SERVICE_UNAVAILABLE),
    };
    let (section, expiring) = key_counts(&all, now_seconds);
    Ok((section, expiring, true))
}

async fn credential_section(
    storage: &ServiceStorage,
    now: i64,
) -> Result<(Value, i64, bool), StatusCode> {
    let manager = match storage.credentials().await {
        Ok(manager) => manager,
        Err(_) => {
            return Ok((
                json!({"available": false, "reason": "credential_store_unavailable"}),
                0,
                false,
            ))
        }
    };
    let all = manager
        .list(None)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let horizon = now.saturating_add(EXPIRING_SECONDS);
    let expiring = all
        .iter()
        .filter(|info| {
            let status = info.status(now);
            status != CredentialStatus::Revoked
                && status != CredentialStatus::Expired
                && info.expires_at.is_some_and(|deadline| deadline <= horizon)
        })
        .count();
    let section = json!({
        "available": true,
        "summary": super::client_credentials::summary(&all, now),
    });
    Ok((section, expiring as i64, true))
}

async fn alarm_section(storage: &ServiceStorage) -> (Value, i64, bool) {
    let Some(manager) = storage.alarms.get() else {
        return (
            json!({"available": false, "reason": "alarm_store_unavailable"}),
            0,
            false,
        );
    };
    let all = manager.list().await;
    let total = all.len();
    let enabled = all
        .iter()
        .filter(|channel| channel.state == AlarmState::Enabled)
        .count();
    let paused = total - enabled;
    (
        json!({
            "available": true,
            "total": total,
            "enabled": enabled,
            "paused": paused,
        }),
        paused as i64,
        true,
    )
}

async fn login_failure_count(storage: &ServiceStorage, now_ms: i64) -> (Option<i64>, bool) {
    let Some(log) = storage.audit.get() else {
        return (None, false);
    };
    match log
        .count_since(AuditAction::AdminLoginFailed, now_ms - DAY_MS, now_ms)
        .await
    {
        Ok(count) => (Some(count), true),
        Err(_) => (None, false),
    }
}

#[allow(clippy::too_many_arguments)]
fn pending_section(
    now_ms: i64,
    signing_unavailable: Option<&'static str>,
    last_24h: OutcomeCounts,
    login_failures: Option<i64>,
    audit_available: bool,
    keys_available: bool,
    keys_expiring: i64,
    credentials_available: bool,
    credentials_expiring: i64,
    alarms_available: bool,
    alarms_paused: i64,
) -> Value {
    let mut items = Vec::new();
    if signing_unavailable.is_none() && last_24h.error > 0 {
        items.push(json!({
            "level": "P1",
            "kind": "sign_error",
            "title": format!("24 小时内有 {} 次签名失败", last_24h.error),
            "detail": "诊断日志中 error 结果的签名请求",
            "link": {
                "page": "sign-logs",
                "query": {
                    "from_ms": now_ms - DAY_MS,
                    "to_ms": now_ms,
                    "outcome": "error",
                },
            },
        }));
    }
    if signing_unavailable.is_none() && last_24h.denied > 0 {
        items.push(json!({
            "level": "P2",
            "kind": "sign_denied",
            "title": format!("24 小时内有 {} 次签名被拒绝", last_24h.denied),
            "detail": "诊断日志中 denied 结果的签名请求",
            "link": {
                "page": "sign-logs",
                "query": {
                    "from_ms": now_ms - DAY_MS,
                    "to_ms": now_ms,
                    "outcome": "denied",
                },
            },
        }));
    }
    if let Some(count) = login_failures.filter(|count| *count > 0) {
        items.push(json!({
            "level": "P2",
            "kind": "admin_login_failed",
            "title": format!("24 小时内有 {count} 次管理登录失败"),
            "detail": "审计记录中的失败管理员登录",
            "link": {
                "page": "audit-events",
                "query": {
                    "action": "admin_login_failed",
                    "limit": 50,
                },
            },
        }));
    }
    if keys_available && keys_expiring > 0 {
        items.push(json!({
            "level": "P3",
            "kind": "keys_expiring",
            "title": format!("有 {keys_expiring} 把托管密钥将在 30 天内到期"),
            "detail": "建议提前生成新密钥并切换客户端",
            "link": {"page": "keys", "query": {}},
        }));
    }
    if credentials_available && credentials_expiring > 0 {
        items.push(json!({
            "level": "P3",
            "kind": "credentials_expiring",
            "title": format!("有 {credentials_expiring} 个客户端凭据将在 30 天内到期"),
            "detail": "建议提前轮换或延长有效期",
            "link": {"page": "client-credentials", "query": {}},
        }));
    }
    if alarms_available && alarms_paused > 0 {
        items.push(json!({
            "level": "P3",
            "kind": "alarm_channels_paused",
            "title": format!("有 {alarms_paused} 个告警通道处于暂停状态"),
            "detail": "暂停期间不会发送告警",
            "link": {"page": "alarms/channels", "query": {"state": "paused"}},
        }));
    }

    let mut unavailable = vec![
        json!({"kind": "alarm_rules", "reason": "not_exposed"}),
        json!({"kind": "alarm_delivery_settings", "reason": "not_implemented"}),
        json!({"kind": "alarm_known_issues", "reason": "not_implemented"}),
    ];
    if let Some(reason) = signing_unavailable {
        unavailable.push(json!({"kind": "sign_logs", "reason": reason}));
    }
    if !audit_available {
        unavailable.push(json!({"kind": "audit_log", "reason": "audit_unavailable"}));
    }
    if !keys_available {
        unavailable.push(json!({"kind": "keys", "reason": "vault_unavailable"}));
    }
    if !credentials_available {
        unavailable.push(json!({"kind": "credentials", "reason": "credential_store_unavailable"}));
    }
    if !alarms_available {
        unavailable.push(json!({"kind": "alarms", "reason": "alarm_store_unavailable"}));
    }
    json!({"items": items, "unavailable": unavailable})
}

async fn query(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &ServiceStorage,
    vault: &Arc<VaultSession>,
    runtime: &RuntimeInfo,
) -> Result<Value, StatusCode> {
    super::authenticate(&request, auth).await?;
    let now_ms = clock_ms()?;
    let now_seconds = u64::try_from(now_ms / 1_000).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;

    let (keys_section, keys_expiring, keys_available) = key_section(vault, now_seconds).await?;
    let (credentials_section, credentials_expiring, credentials_available) =
        credential_section(storage, now_ms / 1_000).await?;
    let (alarms_section, alarms_paused, alarms_available) = alarm_section(storage).await;
    let (signing_section, last_24h, signing_unavailable) =
        signing_section(storage, now_ms, runtime.signing_events_connected).await?;
    let (login_failures, audit_available) = login_failure_count(storage, now_ms).await;

    Ok(json!({
        "generated_at_ms": now_ms,
        "runtime": {
            "version": runtime.version,
            "environment": runtime.environment.clone(),
            "region": runtime.region.clone(),
            "process": {
                "pid": runtime.pid,
                "started_at_ms": runtime.started_at_ms,
            },
            "listeners": [
                {
                    "kind": "http_local",
                    "address": runtime.listener_address.clone(),
                    "available": true,
                },
                {
                    "kind": "external_tls",
                    "available": false,
                    "reason": "not_observable",
                },
                {
                    "kind": "unix_socket",
                    "available": false,
                    "reason": "not_configured",
                },
            ],
        },
        "keys": keys_section,
        "credentials": credentials_section,
        "signing": signing_section,
        "alarms": alarms_section,
        "pending": pending_section(
            now_ms,
            signing_unavailable,
            last_24h,
            login_failures,
            audit_available,
            keys_available,
            keys_expiring,
            credentials_available,
            credentials_expiring,
            alarms_available,
            alarms_paused,
        ),
    }))
}

pub(super) fn register(
    server: &mut HyperHttpServer,
    auth: Arc<AdminAuthenticator>,
    storage: Arc<ServiceStorage>,
    vault: Arc<VaultSession>,
    runtime: RuntimeInfo,
) {
    let runtime = Arc::new(runtime);
    server.serve(ROUTE, Method::GET, move |request| {
        let auth = auth.clone();
        let storage = storage.clone();
        let vault = vault.clone();
        let runtime = runtime.clone();
        async move {
            super::response(query(request, &auth, &storage, &vault, &runtime).await)
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_management::KeyId;

    fn key(id: u8, expires: Option<u64>) -> KeyInfo {
        KeyInfo {
            id: KeyId([id; 16]),
            algorithm: KeyAlgorithm::Ed25519,
            public_key: Vec::new(),
            fingerprint: String::new(),
            alias: String::new(),
            comment: None,
            purpose: None,
            created: 0,
            expires,
        }
    }

    #[test]
    fn t002_overview_key_counts() {
        let now = 1_000_000u64;
        let keys = [
            key(1, None),
            key(2, Some(now - 1)),
            key(3, Some(now + 10)),
            key(4, Some(now + 40 * 86_400)),
        ];
        let (section, expiring) = key_counts(&keys, now);
        assert_eq!(expiring, 1);
        assert_eq!(section["total"], 4);
        assert_eq!(section["by_algorithm"]["ssh-ed25519"], 4);
        assert_eq!(section["expired"], 1);
        assert_eq!(section["without_expiry"], 1);
        assert_eq!(section["expiring_within_30_days"], 1);
        assert_eq!(section["locked"]["available"], false);
    }
}
