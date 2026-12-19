//! Single sign-on with OpenID Connect: authorization code flow with PKCE, ID token checked
//! (signature, issuer, audience, expiry, nonce). The flow's secrets wait in a short-lived
//! HttpOnly cookie between the redirect to the provider and its return.

use crate::config::OidcConfig;
use anyhow::{Context, Result, anyhow, bail};
use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet, EndpointSet, IssuerUrl,
    Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse, reqwest,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

type Client =
    CoreClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointMaybeSet, EndpointMaybeSet>;

pub const FLOW_COOKIE: &str = "kessl_sso";
pub const CALLBACK_PATH: &str = "/login/sso/callback";
/// Time to sign in at the provider.
pub const FLOW_SECONDS: u32 = 600;
/// Provider metadata and signing keys are fetched again after this (keys rotate).
const METADATA_TTL: Duration = Duration::from_secs(3600);

pub struct Oidc {
    pub cfg: OidcConfig,
    redirect: RedirectUrl,
    http: reqwest::Client,
    client: tokio::sync::Mutex<Option<(Instant, Arc<Client>)>>,
}

/// Who the provider says signed in.
#[derive(Debug)]
pub struct Identity {
    /// `<issuer> <sub>`: stable and unique (emails can change hands).
    pub subject: String,
    /// Lowercase; None if absent, or unverified and not trusted.
    pub email: Option<String>,
    pub name: Option<String>,
}

/// The secrets of a sign-in in progress, kept in the flow cookie.
struct Flow<'a> {
    state: &'a str,
    nonce: &'a str,
    verifier: &'a str,
    next: String,
}

impl<'a> Flow<'a> {
    fn encode(state: &str, nonce: &str, verifier: &str, next: &str) -> String {
        // the random values are base64url: no '.'; `next` is last and may hold some
        let next: String = url::form_urlencoded::byte_serialize(next.as_bytes()).collect();
        format!("{state}.{nonce}.{verifier}.{next}")
    }

    fn decode(cookie: &'a str) -> Option<Self> {
        let mut parts = cookie.splitn(4, '.');
        let (state, nonce, verifier, next) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
        let next = url::form_urlencoded::parse(format!("n={next}").as_bytes()).next()?.1.into_owned();
        (!state.is_empty() && !nonce.is_empty() && !verifier.is_empty()).then_some(Self { state, nonce, verifier, next })
    }
}

impl Oidc {
    pub fn new(cfg: OidcConfig, public_url: &str) -> Result<Self> {
        let redirect = RedirectUrl::new(format!("{public_url}{CALLBACK_PATH}")).context("bad KESSL_PUBLIC_URL")?;
        IssuerUrl::new(cfg.issuer.clone()).context("bad KESSL_OIDC_ISSUER")?;
        let http = reqwest::ClientBuilder::new()
            .redirect(reqwest::redirect::Policy::none()) // following redirects would allow SSRF
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self { cfg, redirect, http, client: Default::default() })
    }

    async fn client(&self) -> Result<Arc<Client>> {
        let mut cached = self.client.lock().await;
        if let Some((at, client)) = &*cached
            && at.elapsed() < METADATA_TTL
        {
            return Ok(client.clone());
        }
        let issuer = IssuerUrl::new(self.cfg.issuer.clone())?;
        let metadata = CoreProviderMetadata::discover_async(issuer, &self.http)
            .await
            .map_err(|e| anyhow!("cannot read the metadata of {}: {e}", self.cfg.issuer))?;
        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(self.cfg.client_id.clone()),
            self.cfg.client_secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(self.redirect.clone());
        let client = Arc::new(client);
        *cached = Some((Instant::now(), client.clone()));
        Ok(client)
    }

    /// Starts a sign-in: the provider URL to send the browser to, and the flow cookie value.
    pub async fn start(&self, next: &str) -> Result<(String, String)> {
        let client = self.client().await?;
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let (url, state, nonce) = client
            .authorize_url(CoreAuthenticationFlow::AuthorizationCode, CsrfToken::new_random, Nonce::new_random)
            .add_scope(Scope::new("email".into()))
            .add_scope(Scope::new("profile".into()))
            .set_pkce_challenge(challenge)
            .url();
        Ok((url.to_string(), Flow::encode(state.secret(), nonce.secret(), verifier.secret(), next)))
    }

    /// Ends a sign-in: checks the returned `state` against the flow cookie, trades the code
    /// for an ID token and checks it. Returns the identity and the page to go back to.
    pub async fn finish(&self, cookie: &str, code: &str, state: &str) -> Result<(Identity, String)> {
        let flow = Flow::decode(cookie).context("bad sign-in cookie")?;
        if !crate::auth::constant_time_eq(flow.state.as_bytes(), state.as_bytes()) {
            bail!("the state returned by the provider does not match this browser's sign-in");
        }
        let client = self.client().await?;
        let token = client
            .exchange_code(AuthorizationCode::new(code.to_string()))?
            .set_pkce_verifier(PkceCodeVerifier::new(flow.verifier.to_string()))
            .request_async(&self.http)
            .await
            .map_err(|e| anyhow!("token request failed: {e}"))?;
        let id_token = token.id_token().context("the provider returned no ID token")?;
        let claims = match id_token.claims(&client.id_token_verifier(), &Nonce::new(flow.nonce.to_string())) {
            Ok(claims) => claims,
            Err(e) => {
                // maybe the provider rotated its keys: fetch them again next time
                *self.client.lock().await = None;
                bail!("invalid ID token: {e}");
            }
        };
        let verified = claims.email_verified().unwrap_or(false) || self.cfg.trust_email;
        let email = claims.email().filter(|_| verified).map(|e| e.as_str().trim().to_lowercase());
        let name = claims
            .name()
            .and_then(|n| n.get(None))
            .map(|n| n.as_str().to_string())
            .or_else(|| claims.preferred_username().map(|u| u.as_str().to_string()))
            .filter(|n| !n.trim().is_empty());
        let identity =
            Identity { subject: format!("{} {}", self.cfg.issuer, claims.subject().as_str()), email, name };
        Ok((identity, flow.next))
    }
}

#[cfg(test)]
mod tests {
    use super::Flow;

    #[test]
    fn flow_cookie() {
        let cookie = Flow::encode("s-_1", "n2", "v3", "/admin/users?x=a.b&y=1");
        assert!(!cookie.contains([';', ',', ' ']));
        let flow = Flow::decode(&cookie).unwrap();
        assert_eq!((flow.state, flow.nonce, flow.verifier), ("s-_1", "n2", "v3"));
        assert_eq!(flow.next, "/admin/users?x=a.b&y=1");
        assert!(Flow::decode("a.b").is_none());
        assert!(Flow::decode("..v.").is_none());
    }
}
