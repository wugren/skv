use super::*;

#[tokio::test]
async fn t001_filters_and_sequence_pages_after_reopen() {
    use AuditAction::{AdminLogin, AdminLoginFailed, AdminLogout};

    let (dir, pool, audit) = fixture().await;
    let admin = AuditActor::Administrator("demo".into());
    let other = AuditActor::Administrator("demo-two".into());
    let rows = [
        (admin.clone(), AdminLogin),
        (other, AdminLogin),
        (admin.clone(), AdminLogout),
        (AuditActor::Unknown, AdminLoginFailed),
        (admin.clone(), AdminLogin),
    ];
    for (index, (actor, action)) in rows.iter().enumerate() {
        audit
            .record(AuditEvent {
                actor: actor.clone(),
                action: *action,
                object: Some(AuditObject::ManagementAccount),
                source_ip: Some(format!("2001:db8:{}::7", index + 1).parse().unwrap()),
            })
            .await
            .unwrap();
    }
    // Force a timestamp tie independently of clock resolution and SQLite latency.
    sqlx::query("UPDATE skv_audit_events SET recorded_at_ms = 1000")
        .execute(&pool)
        .await
        .unwrap();
    drop(audit);
    pool.close().await;

    let pool = connect(&dir.path().join("audit.sqlite")).await;
    let audit = AuditLog::open(pool.clone()).await.unwrap();
    for (actor, action, expected) in [
        (None, None, vec![5, 4, 3, 2, 1]),
        (Some(admin.clone()), None, vec![5, 3, 1]),
        (None, Some(AdminLogin), vec![5, 2, 1]),
        (Some(admin), Some(AdminLogin), vec![5, 1]),
    ] {
        let mut before_seq = None;
        for (index, &seq) in expected.iter().enumerate() {
            let result = audit
                .query(AuditQuery {
                    actor: actor.clone(),
                    action,
                    before_seq,
                    limit: 1,
                })
                .await
                .unwrap();
            let (actor, action) = &rows[seq as usize - 1];
            assert_eq!(
                result.entries,
                [AuditEntry {
                    recorded_at_ms: 1000,
                    actor: actor.clone(),
                    action: *action,
                    object: Some(AuditObject::ManagementAccount),
                    source: Some(format!("2001:db8:{seq}::/64").parse().unwrap()),
                }]
            );
            assert_eq!(
                result.next_before_seq,
                (index + 1 < expected.len()).then_some(seq)
            );
            before_seq = result.next_before_seq;
        }
    }
    let full = audit.query(page(200)).await.unwrap();
    assert_eq!(full.entries.len(), rows.len());
    assert_eq!(full.next_before_seq, None);
    for limit in [0, 201] {
        assert_eq!(
            audit.query(page(limit)).await,
            Err(AuditError::InvalidQuery)
        );
    }
    for cursor in [-1, 0] {
        let query = AuditQuery {
            before_seq: Some(cursor),
            ..page(1)
        };
        assert_eq!(audit.query(query).await, Err(AuditError::InvalidQuery));
    }
    pool.close().await;
}

#[tokio::test]
async fn t003_query_storage_failure_and_recovery() {
    let (dir, pool, audit) = fixture().await;
    audit
        .record(AuditEvent {
            actor: AuditActor::Unknown,
            action: AuditAction::AdminLoginFailed,
            object: Some(AuditObject::ManagementAccount),
            source_ip: None,
        })
        .await
        .unwrap();
    let saved = audit.query(page(1)).await.unwrap();
    assert_eq!(saved.entries.len(), 1);
    pool.close().await;
    assert_eq!(audit.query(page(1)).await, Err(AuditError::Storage));

    let pool = connect(&dir.path().join("audit.sqlite")).await;
    let recovered = AuditLog::open(pool.clone()).await.unwrap();
    assert_eq!(recovered.query(page(1)).await.unwrap(), saved);
    pool.close().await;
}
