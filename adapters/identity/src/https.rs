//! The network side: Identity and GoreeShield over verified HTTPS.
use crate::client_key::ClientKey;
use crate::token::check_issuer;
use crate::{
    ConfigError, ConsentProvider, IdentityProvider, Outage, ProgramSignIn, WithdrawalProvider,
};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use ureq::http::Response;
use ureq::tls::{parse_pem, PemItem, RootCerts, TlsConfig, TlsProvider};
use ureq::{Agent, Body};

/// One request may need six answers: twice a new key, and four questions.
const TIMEOUT: Duration = Duration::from_secs(3);
const MAX_BODY_BYTES: u64 = 64 * 1024;
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
/// GoreeShield's addresses for programs, below its public address.
const CONSENT_PATH: &str = "/service/v1/consent";
const WITHDRAWAL_PATH: &str = "/service/v1/withdrawal";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectError {
    Configuration(ConfigError),
    Unavailable,
}
impl From<ConfigError> for ConnectError {
    fn from(e: ConfigError) -> Self {
        Self::Configuration(e)
    }
}

/// One issuer over HTTPS. Redirects, proxies from the environment and plain
/// HTTP are never used, and only the given certificate roots are trusted.
pub struct HttpsIdentity {
    agent: Agent,
    issuer: String,
    client_id: String,
    key: ClientKey,
    keys_url: String,
    introspection_url: String,
    token_url: String,
}
impl HttpsIdentity {
    /// `client_id` is this service's own client, which has the same name as its
    /// audience. `key_file` is the private key it signs in with, and
    /// `roots_file` holds the certificates to trust. There are no defaults.
    pub fn connect(
        issuer: &str,
        client_id: &str,
        key_file: &Path,
        roots_file: &Path,
    ) -> Result<Self, ConnectError> {
        check_issuer(issuer)?;
        let key = ClientKey::load(key_file)?;
        let agent = agent(roots_file)?;
        let found = discover(&agent, issuer)?;
        Ok(Self {
            keys_url: endpoint(&found, issuer, "jwks_uri")?,
            introspection_url: endpoint(&found, issuer, "introspection_endpoint")?,
            token_url: endpoint(&found, issuer, "token_endpoint")?,
            issuer: issuer.into(),
            client_id: client_id.into(),
            key,
            agent,
        })
    }
    /// Sends a form with a new proof of who this service is.
    fn post<const N: usize>(&self, url: &str, form: [(&str, &str); N]) -> Result<Vec<u8>, Outage> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Outage)?;
        let proof = self
            .key
            .assertion(&self.client_id, &self.issuer, now.as_secs())
            .ok_or(Outage)?;
        let own = [
            ("client_id", self.client_id.as_str()),
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_assertion", &proof),
        ];
        self.agent
            .post(url)
            .header("Accept", "application/json")
            .send_form(own.into_iter().chain(form))
            .map_err(|_| Outage)
            .and_then(body)
    }
}
impl IdentityProvider for HttpsIdentity {
    fn fetch_keys(&mut self) -> Result<Vec<u8>, Outage> {
        let response = self.agent.get(&self.keys_url).call();
        response.map_err(|_| Outage).and_then(body)
    }
    fn introspect(&mut self, token: &str) -> Result<Vec<u8>, Outage> {
        self.post(
            &self.introspection_url,
            [("token", token), ("token_type_hint", "access_token")],
        )
    }
    fn exchange(&mut self, token: &str, audience: &str, scope: &str) -> Result<Vec<u8>, Outage> {
        self.post(
            &self.token_url,
            [
                ("grant_type", EXCHANGE),
                ("subject_token", token),
                ("subject_token_type", ACCESS_TOKEN),
                ("requested_token_type", ACCESS_TOKEN),
                ("audience", audience),
                ("scope", scope),
            ],
        )
    }
}

impl ProgramSignIn for HttpsIdentity {
    fn own_token(&mut self, scope: &str) -> Result<Vec<u8>, Outage> {
        let form = [("grant_type", "client_credentials"), ("scope", scope)];
        self.post(&self.token_url, form)
    }
}

/// GoreeShield over HTTPS, with the same strict rules as Identity.
#[derive(Clone)]
pub struct HttpsConsent {
    agent: Agent,
    address: String,
}
impl HttpsConsent {
    /// `address` is GoreeShield's public address. Nothing is sent to it yet, so
    /// an outage there refuses requests but never keeps the gateway from starting.
    pub fn new(address: &str, roots_file: &Path) -> Result<Self, ConfigError> {
        check_issuer(address).map_err(|_| ConfigError("consent needs a plain https address"))?;
        Ok(Self {
            agent: agent(roots_file)?,
            address: address.into(),
        })
    }
    fn post(&self, path: &str, token: &str, question: &Value) -> Result<Vec<u8>, Outage> {
        self.agent
            .post(format!("{}{path}", self.address))
            .header("Accept", "application/json")
            .header("Authorization", format!("Bearer {token}"))
            .header("Content-Type", "application/json")
            .send(question.to_string())
            .map_err(|_| Outage)
            .and_then(body)
    }
}
impl ConsentProvider for HttpsConsent {
    fn ask(&mut self, token: &str, purpose: &str) -> Result<Vec<u8>, Outage> {
        self.post(CONSENT_PATH, token, &json!({ "purpose": purpose }))
    }
}
impl WithdrawalProvider for HttpsConsent {
    fn since(&mut self, token: &str, purpose: &str, person: &str) -> Result<Vec<u8>, Outage> {
        let question = json!({"purpose": purpose, "person": person});
        self.post(WITHDRAWAL_PATH, token, &question)
    }
}

/// The issuer's own description of itself. Untrusted until it names that issuer.
pub(crate) fn discover(agent: &Agent, issuer: &str) -> Result<Value, ConnectError> {
    check_issuer(issuer)?;
    let url = format!("{issuer}/.well-known/openid-configuration");
    let found = agent
        .get(&url)
        .call()
        .map_err(|_| Outage)
        .and_then(body)
        .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|_| Outage))
        .map_err(|Outage| ConnectError::Unavailable)?;
    if found.get("issuer").and_then(Value::as_str) != Some(issuer) {
        return Err(ConfigError("discovery names a different issuer").into());
    }
    Ok(found)
}
pub(crate) fn endpoint(found: &Value, issuer: &str, name: &str) -> Result<String, ConfigError> {
    found
        .get(name)
        .and_then(Value::as_str)
        .filter(|url| {
            url.strip_prefix(issuer).is_some_and(|r| r.starts_with('/'))
                && check_issuer(url).is_ok()
        })
        .map(str::to_owned)
        .ok_or(ConfigError("endpoint outside the trusted issuer"))
}

pub(crate) fn agent(roots_file: &Path) -> Result<Agent, ConfigError> {
    let pem = fs::read(roots_file).map_err(|_| ConfigError("cannot read certificate roots"))?;
    let roots = parse_pem(&pem)
        .map(|item| match item {
            Ok(PemItem::Certificate(c)) => Ok(c),
            _ => Err(ConfigError("roots file must hold only certificates")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    if roots.is_empty() {
        return Err(ConfigError("roots file has no certificate"));
    }
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::Specific(Arc::new(roots)))
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .build();
    Ok(Agent::config_builder()
        .tls_config(tls)
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(TIMEOUT))
        .user_agent("open-sync-identity")
        .build()
        .new_agent())
}

pub(crate) fn body(mut response: Response<Body>) -> Result<Vec<u8>, Outage> {
    let json = matches!(
        response.body().mime_type(),
        Some("application/json" | "application/jwk-set+json")
    );
    if response.status() != 200 || !json {
        return Err(Outage);
    }
    response
        .body_mut()
        .with_config()
        .limit(MAX_BODY_BYTES)
        .read_to_vec()
        .map_err(|_| Outage)
}
