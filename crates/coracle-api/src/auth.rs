//! Bearer-token authentication shared by both adapters (`AuthnPort`).
//!
//! Tokens are configured explicitly (Kubernetes static token file format:
//! `token,user,uid,"group1,group2"`). There are **no built-in credentials**: the
//! previous fixed `admin` / `node:<any>` strings are gone, and an unknown, empty or
//! tampered token is rejected with `401 Unauthorized` before the core is reached.
//! Presented tokens are compared against every configured token in constant time.
//!
//! Identity mapping (mirrors kube-apiserver conventions):
//! - group `system:masters` -> `ClusterAdmin`
//! - user `system:node:<name>` -> `Node(<name>)` (NodeRestriction applies)
//! - user `system:serviceaccount:<ns>:<name>` -> `ServiceAccount`
//! - anything else -> `User { username, groups }` (RBAC applies)

use coracle_ports::{AuthnPort, CallerIdentity};
use core::fmt;

/// Minimum accepted token length (bytes) — rejects guessable short secrets.
pub const MIN_TOKEN_LEN: usize = 16;
/// Maximum accepted presented token length (bytes).
pub const MAX_TOKEN_LEN: usize = 4096;

/// One configured static bearer token.
#[derive(Clone)]
pub struct StaticToken {
    token: Vec<u8>,
    identity: CallerIdentity,
}

impl fmt::Debug for StaticToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print the secret token value.
        f.debug_struct("StaticToken")
            .field("token", &"<redacted>")
            .field("identity", &self.identity)
            .finish()
    }
}

/// Error raised while loading token configuration (never contains token values).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthConfigError(pub String);

impl fmt::Display for AuthConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AuthConfigError {}

/// Constant-time bearer-token authenticator.
#[derive(Debug, Clone, Default)]
pub struct StaticTokenAuthenticator {
    tokens: Vec<StaticToken>,
}

/// Maps a Kubernetes user name and groups to a Coracle caller identity.
#[must_use]
pub fn identity_for(user: &str, groups: &[String]) -> CallerIdentity {
    if groups.iter().any(|g| g == "system:masters") {
        return CallerIdentity::ClusterAdmin;
    }
    if let Some(node) = user.strip_prefix("system:node:") {
        if !node.is_empty() {
            return CallerIdentity::Node(node.to_owned());
        }
    }
    if let Some(rest) = user.strip_prefix("system:serviceaccount:") {
        if let Some((ns, name)) = rest.split_once(':') {
            if !ns.is_empty() && !name.is_empty() {
                return CallerIdentity::ServiceAccount {
                    namespace: ns.to_owned(),
                    name: name.to_owned(),
                };
            }
        }
    }
    CallerIdentity::User {
        username: user.to_owned(),
        groups: groups.to_vec(),
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let len = a.len().max(b.len());
    let mut diff = u64::from(a.len() != b.len());
    for i in 0..len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= u64::from(x ^ y);
    }
    diff == 0
}

fn parse_csv_line(line: &str) -> Result<Vec<String>, &'static str> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => fields.push(core::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    if quoted {
        return Err("unterminated quoted field");
    }
    fields.push(cur);
    Ok(fields)
}

impl StaticTokenAuthenticator {
    /// Builds an authenticator from explicit `(token, identity)` pairs.
    pub fn new(entries: Vec<(String, CallerIdentity)>) -> Result<Self, AuthConfigError> {
        let mut tokens = Vec::with_capacity(entries.len());
        for (i, (token, identity)) in entries.into_iter().enumerate() {
            if token.len() < MIN_TOKEN_LEN || token.len() > MAX_TOKEN_LEN {
                return Err(AuthConfigError(format!(
                    "token #{i} must be {MIN_TOKEN_LEN}..={MAX_TOKEN_LEN} bytes"
                )));
            }
            // Exactly the bytes an HTTP `Authorization` header can carry and the server
            // can read back (`HeaderValue::to_str`): visible ASCII. Anything else would
            // load fine and then be rejected with 401 on every request.
            if !token.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(AuthConfigError(format!(
                    "token #{i} must consist of visible ASCII characters only"
                )));
            }
            if matches!(identity, CallerIdentity::Anonymous) {
                return Err(AuthConfigError(format!(
                    "token #{i} cannot map to the anonymous identity"
                )));
            }
            if tokens
                .iter()
                .any(|t: &StaticToken| ct_eq(&t.token, token.as_bytes()))
            {
                return Err(AuthConfigError(format!("token #{i} is duplicated")));
            }
            tokens.push(StaticToken {
                token: token.into_bytes(),
                identity,
            });
        }
        Ok(Self { tokens })
    }

    /// Parses a Kubernetes static token file (`token,user,uid[,"groups"]` per line).
    pub fn from_csv(text: &str) -> Result<Self, AuthConfigError> {
        let mut entries = Vec::new();
        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let n = lineno.saturating_add(1);
            // Errors name the line, never its content (the token).
            let fields = parse_csv_line(line)
                .map_err(|e| AuthConfigError(format!("token file line {n}: {e}")))?;
            if !(2..=4).contains(&fields.len()) {
                return Err(AuthConfigError(format!(
                    "token file line {n} must have token,user[,uid[,\"group1,group2\"]] \
                     ({} columns found; quote a multi-group field)",
                    fields.len()
                )));
            }
            let (Some(token), Some(user)) = (fields.first(), fields.get(1)) else {
                return Err(AuthConfigError(format!(
                    "token file line {n} needs at least token,user"
                )));
            };
            let groups: Vec<String> = fields
                .get(3)
                .map(|g| {
                    g.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            entries.push((token.trim().to_owned(), identity_for(user.trim(), &groups)));
        }
        Self::new(entries)
    }

    /// Number of configured tokens.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Verifies a presented bearer token in constant time across all configured tokens.
    #[must_use]
    pub fn verify(&self, presented: &str) -> Option<CallerIdentity> {
        if presented.is_empty() || presented.len() > MAX_TOKEN_LEN {
            return None;
        }
        let mut found: Option<&CallerIdentity> = None;
        for t in &self.tokens {
            // Compare against every token (no early exit) to avoid timing oracles.
            if ct_eq(&t.token, presented.as_bytes()) && found.is_none() {
                found = Some(&t.identity);
            }
        }
        found.cloned()
    }
}

impl AuthnPort for StaticTokenAuthenticator {
    fn authenticate(&self, raw_credential: &str) -> CallerIdentity {
        self.verify(raw_credential)
            .unwrap_or(CallerIdentity::Anonymous)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn csv_maps_identities_and_rejects_weak_tokens() {
        let a = StaticTokenAuthenticator::from_csv(
            "# comment\n\
             admin-token-0123456789,admin,1,\"system:masters\"\n\
             node-token-0123456789a,system:node:n1,2\n\
             sa-token-0123456789abc,system:serviceaccount:ns:sa,3\n\
             user-token-0123456789a,alice,4,\"dev,ops\"\n",
        )
        .unwrap();
        assert_eq!(a.len(), 4);
        assert_eq!(
            a.verify("admin-token-0123456789"),
            Some(CallerIdentity::ClusterAdmin)
        );
        assert_eq!(
            a.verify("node-token-0123456789a"),
            Some(CallerIdentity::Node("n1".to_owned()))
        );
        assert!(matches!(
            a.verify("sa-token-0123456789abc"),
            Some(CallerIdentity::ServiceAccount { .. })
        ));
        assert!(matches!(
            a.verify("user-token-0123456789a"),
            Some(CallerIdentity::User { groups, .. }) if groups == vec!["dev", "ops"]
        ));
        for bad in [
            "",
            "admin",
            "node:n1",
            "admin-token-012345678",
            "admin-token-0123456789X",
        ] {
            assert_eq!(a.verify(bad), None, "{bad}");
        }
        assert!(StaticTokenAuthenticator::from_csv("short,admin,1").is_err());
        assert!(StaticTokenAuthenticator::from_csv(
            "dup-token-0123456789ab,a,1\ndup-token-0123456789ab,b,2"
        )
        .is_err());
        let dbg = format!("{a:?}");
        assert!(!dbg.contains("admin-token-0123456789"));
    }

    #[test]
    fn malformed_rows_and_header_incompatible_tokens_are_rejected() {
        // Unquoted multi-group field: would silently drop "ops".
        let e = StaticTokenAuthenticator::from_csv("user-token-0123456789a,alice,4,dev,ops")
            .unwrap_err();
        assert!(e.0.contains("line 1") && !e.0.contains("user-token"));
        // Unterminated quote.
        let e = StaticTokenAuthenticator::from_csv(
            "ok-token-0123456789abc,a,1\nuser-token-0123456789a,alice,4,\"dev,ops",
        )
        .unwrap_err();
        assert!(e.0.contains("line 2") && !e.0.contains("user-token"));
        // Non-ASCII token: the HTTP layer could never accept it.
        let e = StaticTokenAuthenticator::from_csv("tokén-0123456789abcdef,alice,4").unwrap_err();
        assert!(!e.0.contains("tokén") && e.0.contains("visible ASCII"));
        // Correctly quoted group lists stay valid.
        let a = StaticTokenAuthenticator::from_csv("user-token-0123456789a,alice,4,\"dev,ops\"")
            .unwrap();
        assert!(matches!(
            a.verify("user-token-0123456789a"),
            Some(CallerIdentity::User { groups, .. }) if groups == vec!["dev", "ops"]
        ));
    }
}
