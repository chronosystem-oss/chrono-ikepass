//! RFC 5176 Disconnect-Request (design §2.8). Implemented in M3.

use uuid::Uuid;

/// Called after a device or its approval was revoked and the change committed.
///
/// TODO(M3): look up open sessions of `device_id` and send Disconnect-Request to their NAS
/// with retries (1s / 2s / 4s), recording `dae.send` in the audit log.
pub fn on_device_revoked(device_id: Uuid) {
    tracing::debug!(%device_id, "device revoked; DAE disconnect arrives in M3");
}
