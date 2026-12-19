use super::*;

mod integration;

#[test]
fn t010_login_event_mapping() {
    for source_ip in [None, Some("192.0.2.63".parse().unwrap())] {
        for (outcome, actor, action) in [
            (
                LoginOutcome::Succeeded {
                    subject: "demo-admin",
                },
                AuditActor::Administrator("demo-admin".into()),
                AuditAction::AdminLogin,
            ),
            (
                LoginOutcome::Failed,
                AuditActor::Unknown,
                AuditAction::AdminLoginFailed,
            ),
        ] {
            assert_eq!(
                to_audit(LoginEvent { outcome, source_ip }),
                AuditEvent {
                    actor,
                    action,
                    object: Some(AuditObject::ManagementAccount),
                    source_ip,
                }
            );
        }
    }
}
