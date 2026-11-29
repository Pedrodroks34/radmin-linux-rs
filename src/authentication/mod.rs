use crate::Result;

#[derive(Debug, Clone)]
pub struct Credentials {
    pub username: Option<String>,
    pub password_hash: Option<Vec<u8>>,
    pub device_token: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuthenticationResult {
    pub session_id: crate::protocol::AuthSessionId,
    pub token: Option<String>,
    pub expires_at: Option<std::time::SystemTime>,
}

pub struct Authenticator;

impl Authenticator {
    pub fn new() -> Self {
        Self
    }

    pub async fn register(&self, _creds: &Credentials) -> Result<AuthenticationResult> {
        Err(anyhow::anyhow!(
            "Authentication flow not implemented: \
             ROL handshake not extracted from binaries (requires dynamic RE)"
        ))
    }

    pub async fn authenticate(&self, _creds: &Credentials) -> Result<AuthenticationResult> {
        Err(anyhow::anyhow!(
            "Authentication not implemented (awaiting protocol evidence)"
        ))
    }
}

impl Default for Authenticator {
    fn default() -> Self {
        Self::new()
    }
}
