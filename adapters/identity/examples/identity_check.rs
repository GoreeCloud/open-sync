//! Test service for a disposable Identity server. Never a deployment.
//!
//! One JSON object per line on standard input, one answer per line on standard
//! output. The first line is the configuration. Everything after it goes through
//! the complete `AuthenticatedGateway` over the in-memory reference engine.
use open_sync_core::auth::{AuthenticatedGateway, RequestError};
use open_sync_core::gateway::{Gateway, GatewayError};
use open_sync_core::{Collection, Engine, Mutation, Operation, Principal};
use open_sync_identity::{
    Consent, Credentials, DeviceDigest, DeviceSecret, Enrollments, HttpsConsent, HttpsIdentity,
    IdentityAuthenticator, Policy, SystemClock,
};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::Path;

const EPOCH: u64 = 1;
type Service = AuthenticatedGateway<Engine, IdentityAuthenticator<HttpsIdentity>>;
type Failure = Box<dyn std::error::Error>;

fn text<'a>(from: &'a Value, name: &'static str) -> Result<&'a str, Failure> {
    from[name].as_str().ok_or_else(|| name.into())
}
fn collection() -> Collection {
    Collection {
        app: "fixture".into(),
        profile: "default".into(),
        name: "notes".into(),
    }
}

fn start(config: &Value) -> Result<Service, Failure> {
    let (issuer, audience) = (text(config, "issuer")?, text(config, "audience")?);
    let policy = Policy::new(
        issuer,
        audience,
        text(config, "readScope")?,
        text(config, "writeScope")?,
        &[text(config, "client")?],
    )?;
    let identity = HttpsIdentity::connect(
        issuer,
        audience,
        Path::new(text(config, "key")?),
        Path::new(text(config, "caFile")?),
    )
    .map_err(|e| format!("{e:?}"))?;
    let consent = &config["consent"];
    let shield = HttpsConsent::new(
        text(consent, "address")?,
        Path::new(text(consent, "caFile")?),
    )?;
    let purposes = [(collection().app, text(consent, "purpose")?.to_owned())].into();
    let consent = Consent::new(
        &policy,
        text(consent, "audience")?,
        text(consent, "scope")?,
        purposes,
        Box::new(shield),
    )?;
    let checks = IdentityAuthenticator::new(policy, consent, identity, SystemClock::default());
    let gateway = Gateway::new(Engine::default(), text(config, "instance")?, EPOCH - 1)
        .map_err(|e| format!("{e:?}"))?;
    let mut service = AuthenticatedGateway::new(gateway, checks);
    let granted = config["granted"].as_array().ok_or("granted")?;
    let principals = granted
        .iter()
        .map(|g| {
            Principal::synthetic(text(g, "account")?, text(g, "device")?, vec![collection()])
                .map_err(|e| format!("{e:?}").into())
        })
        .collect::<Result<_, Failure>>()?;
    service
        .reconcile(EPOCH, principals)
        .map_err(|e| format!("{e:?}"))?;
    enroll(&mut service, config)?;
    Ok(service)
}
/// Takes the recovery authority's own document, as a real launcher would.
fn enroll(service: &mut Service, from: &Value) -> Result<(), Failure> {
    let document = text(from, "enrollments")?.as_bytes();
    let enrollments = Enrollments::from_document(document, text(from, "instance")?, EPOCH)?;
    service.authenticator_mut().replace_enrollments(enrollments);
    Ok(())
}

fn read_all(service: &mut Service, given: &Credentials) -> Result<Value, RequestError> {
    service.begin_bootstrap(given, &collection())?;
    let page = service.pull(given, &collection(), None, 100)?;
    service.acknowledge_bootstrap(given, &collection(), &page.next)?;
    let ids: Vec<_> = page.page.events.iter().map(|e| &e.record).collect();
    Ok(json!({"ok": true, "changes": ids}))
}

fn answer(service: &mut Service, ask: &Value) -> Result<Value, Failure> {
    if ask["do"] == "enroll" {
        enroll(service, ask)?;
        return Ok(json!({"ok": true}));
    }
    let secret = DeviceDigest::from_hex(text(ask, "secret")?).ok_or("secret")?;
    let given = Credentials {
        access_token: text(ask, "token")?.into(),
        device: text(ask, "device")?.into(),
        device_secret: DeviceSecret::from_bytes(secret.0),
    };
    let result = match text(ask, "do")? {
        // Always a complete read from the beginning.
        "read" => read_all(service, &given),
        "write" => {
            let id = text(ask, "id")?;
            let change = Mutation {
                id: id.into(),
                record: id.into(),
                base_revision: 0,
                schema_version: 1,
                operation: Operation::Put(b"synthetic".to_vec()),
            };
            service
                .push(&given, EPOCH, &collection(), vec![change])
                .map(|_| json!({"ok": true}))
        }
        _ => return Err("do".into()),
    };
    Ok(result.unwrap_or_else(|refused| {
        let kind = match refused {
            RequestError::Unauthenticated => "unauthenticated",
            RequestError::InsufficientScope => "insufficient_scope",
            RequestError::IdentityUnavailable => "identity_unavailable",
            RequestError::ConsentRequired => "consent_required",
            RequestError::ConsentUnavailable => "consent_unavailable",
            RequestError::Gateway(GatewayError::Denied) => "denied",
            RequestError::Gateway(_) => "gateway",
        };
        let reason = service.authenticator_mut().last_refusal().map(|r| r.reason);
        json!({"ok": false, "refused": kind, "reason": reason})
    }))
}

fn main() -> Result<(), Failure> {
    let mut service = None;
    for line in std::io::stdin().lock().lines() {
        let ask: Value = serde_json::from_str(&line?)?;
        let reply = match &mut service {
            Some(running) => answer(running, &ask)?,
            None => {
                service = Some(start(&ask)?);
                json!({"ready": true})
            }
        };
        println!("{reply}");
        std::io::stdout().flush()?;
    }
    Ok(())
}
