use crate::api::AppState;
use crate::crypto::{diversify, verify_sun, SunCmac, TapCounter, Uid};
use crate::store::{AccessDecision, TapOutcome};
use crate::writer::job_payload;
use axum::{
    extract::{FromRequestParts, Query, Request, State},
    http::{header, request::Parts, HeaderMap, HeaderValue, StatusCode},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use cookie::Cookie;
use jsonwebtoken::{
    jwk::{AlgorithmParameters, Jwk, JwkSet, PublicKeyUse},
    Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use oauth2::{
    basic::{
        BasicErrorResponse, BasicRevocationErrorResponse, BasicTokenIntrospectionResponse,
        BasicTokenType,
    },
    AuthUrl, AuthorizationCode, Client, ClientId, ClientSecret, CsrfToken, EndpointNotSet,
    EndpointSet, ExtraTokenFields, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope,
    StandardRevocableToken, StandardTokenResponse, TokenUrl,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::env;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const SESSION_COOKIE_NAME: &str = "keygate_session";
pub const OIDC_COOKIE_NAME: &str = "keygate_oidc_flow";
/// Counts consecutive `/auth/login` starts inside a short window. A browser
/// that drops the flow or session cookie would otherwise loop
/// `/me` → Authentik → `/auth/callback` → `/auth/login` forever now that
/// protected pages start the flow by themselves.
pub const OIDC_ATTEMPTS_COOKIE_NAME: &str = "keygate_oidc_attempts";
const MAX_LOGIN_ATTEMPTS: u32 = 3;
const LOGIN_ATTEMPT_WINDOW_SECS: i64 = 60;

/// Members stay signed in for a month of activity. The window slides: a
/// visit in its second half renews it, so a regularly returning member is
/// never greeted by a sign-in again, while an idle one still expires.
pub const DEFAULT_SESSION_LIFETIME_HOURS: i64 = 30 * 24;
/// Sessions carrying the admin role stay short, so a revoked admin role
/// stops mattering within hours rather than weeks. Auto-started sign-in
/// makes the bounce back invisible.
pub const DEFAULT_ADMIN_SESSION_LIFETIME_HOURS: i64 = 12;

/// Cookie-signing and lifetime settings. Readable without the rest of the
/// OIDC config because the admin middleware also accepts bearer tokens.
#[derive(Clone, Debug)]
pub struct SessionSettings {
    pub session_secret: String,
    pub session_lifetime_hours: i64,
    pub admin_session_lifetime_hours: i64,
    pub admin_role: String,
    /// `Secure` cookie attribute; true when `PUBLIC_URL` is https.
    pub secure_cookies: bool,
}

impl SessionSettings {
    pub fn from_env() -> Self {
        fn hours(var: &str, default: i64) -> i64 {
            env::var(var)
                .ok()
                .and_then(|v| v.parse().ok())
                .filter(|h: &i64| *h > 0)
                .unwrap_or(default)
        }
        Self {
            session_secret: env::var("SESSION_SECRET")
                .unwrap_or_else(|_| "insecure-dev-session-secret-change-me".to_string()),
            session_lifetime_hours: hours("SESSION_LIFETIME_HOURS", DEFAULT_SESSION_LIFETIME_HOURS),
            admin_session_lifetime_hours: hours(
                "ADMIN_SESSION_LIFETIME_HOURS",
                DEFAULT_ADMIN_SESSION_LIFETIME_HOURS,
            ),
            admin_role: env::var("ADMIN_ROLE").unwrap_or_else(|_| "Onboarder".to_string()),
            secure_cookies: env::var("PUBLIC_URL")
                .map(|u| u.trim().starts_with("https://"))
                .unwrap_or(false),
        }
    }

    /// Window granted to a session holding `roles`: admin sessions cap at
    /// the admin window, everything else gets the member window.
    pub fn lifetime_hours_for(&self, roles: &[String]) -> i64 {
        if roles.iter().any(|r| r == &self.admin_role) {
            self.admin_session_lifetime_hours
        } else {
            self.session_lifetime_hours
        }
    }
}

/// OIDC & Portal Configuration from environment.
#[derive(Clone, Debug)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub public_url: String,
    pub session: SessionSettings,
}

impl OidcConfig {
    pub fn from_env() -> Option<Self> {
        let issuer = env::var("AUTHENTIK_ISSUER")
            .ok()?
            .trim()
            .trim_end_matches('/')
            .to_string();
        let client_id = env::var("AUTHENTIK_CLIENT_ID").ok()?.trim().to_string();
        let client_secret = env::var("AUTHENTIK_CLIENT_SECRET").ok()?.trim().to_string();
        let public_url = env::var("PUBLIC_URL")
            .ok()?
            .trim()
            .trim_end_matches('/')
            .to_string();

        if issuer.is_empty()
            || client_id.is_empty()
            || client_secret.is_empty()
            || public_url.is_empty()
        {
            return None;
        }

        Some(Self {
            issuer,
            client_id,
            client_secret,
            public_url,
            session: SessionSettings::from_env(),
        })
    }
}

#[derive(Clone)]
pub struct PortalState {
    pub app_state: AppState,
    pub oidc_config: Option<OidcConfig>,
    pub http_client: reqwest::Client,
}

/// Claims of the `keygate_session` JWT cookie.
///
/// `member_key` (mirrored in `sub`) is the Authentik user `pk`; `username`
/// is the mutable login name, display only. `member_key` is required: a
/// cookie minted before 0.6.0 (keyed by username) fails to decode and sends
/// the browser through sign-in again rather than looking up the wrong row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionClaims {
    pub sub: String,
    pub member_key: String,
    pub username: String,
    pub roles: Vec<String>,
    pub exp: usize,
    pub iat: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Principal {
    /// Authentik `pk` — the key every roster lookup uses.
    pub member_key: String,
    pub username: String,
    pub roles: Vec<String>,
    pub is_admin: bool,
}

impl Principal {
    pub fn is_admin(&self) -> bool {
        self.is_admin
    }
}

impl SessionClaims {
    pub fn principal(&self, admin_role: &str) -> Principal {
        Principal {
            member_key: self.member_key.clone(),
            username: self.username.clone(),
            is_admin: self.roles.iter().any(|r| r == admin_role),
            roles: self.roles.clone(),
        }
    }

    /// Half-life rule: renew once the cookie has lived half its window, so
    /// an active member is never logged out and an idle one expires on time.
    pub fn renewal_due(&self, settings: &SessionSettings) -> bool {
        let lifetime = settings.lifetime_hours_for(&self.roles) * 3600;
        now_secs().saturating_sub(self.iat)
            >= usize::try_from(lifetime / 2).unwrap_or(usize::MAX).max(1)
    }
}

fn now_secs() -> usize {
    chrono::Utc::now().timestamp().max(0) as usize
}

/// Signature- and expiry-checked decode of a session cookie.
pub fn decode_session_token(token: &str, secret: &str) -> Option<SessionClaims> {
    let key = DecodingKey::from_secret(secret.as_bytes());
    let mut validation = Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.validate_exp = true;
    let claims = jsonwebtoken::decode::<SessionClaims>(token, &key, &validation)
        .ok()?
        .claims;
    (!claims.member_key.is_empty()).then_some(claims)
}

pub fn verify_session_token(token: &str, secret: &str, admin_role: &str) -> Option<Principal> {
    decode_session_token(token, secret).map(|c| c.principal(admin_role))
}

/// Mint a session JWT for an identity. The window follows
/// [`SessionSettings::lifetime_hours_for`].
pub fn encode_session(
    settings: &SessionSettings,
    member_key: &str,
    username: &str,
    roles: &[String],
) -> Result<String, StatusCode> {
    let now_ts = now_secs();
    let lifetime = settings.lifetime_hours_for(roles).max(1) as usize * 3600;
    let session_claims = SessionClaims {
        sub: member_key.to_string(),
        member_key: member_key.to_string(),
        username: username.to_string(),
        roles: roles.to_vec(),
        exp: now_ts + lifetime,
        iat: now_ts,
    };
    jsonwebtoken::encode(
        &Header::default(),
        &session_claims,
        &EncodingKey::from_secret(settings.session_secret.as_bytes()),
    )
    .map_err(|e| {
        tracing::error!(error = %e, "session token encode failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })
}

fn session_cookie(settings: &SessionSettings, jwt: String, roles: &[String]) -> Cookie<'static> {
    let hours = settings.lifetime_hours_for(roles).max(1);
    Cookie::build((SESSION_COOKIE_NAME, jwt))
        .path("/")
        .http_only(true)
        .same_site(cookie::SameSite::Lax)
        .secure(settings.secure_cookies)
        .max_age(cookie::time::Duration::hours(hours))
        .build()
}

fn clear_cookie(
    name: &'static str,
    path: &'static str,
    settings: &SessionSettings,
) -> Cookie<'static> {
    Cookie::build((name, ""))
        .path(path)
        .http_only(true)
        .same_site(cookie::SameSite::Lax)
        .secure(settings.secure_cookies)
        .max_age(cookie::time::Duration::seconds(0))
        .build()
}

fn append_cookie(response: &mut Response, cookie: Cookie<'static>) {
    if let Ok(hdr) = cookie.to_string().parse::<HeaderValue>() {
        response.headers_mut().append(header::SET_COOKIE, hdr);
    }
}

/// First cookie named `name` in the request's Cookie header.
pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let cookie_hdr = headers.get(header::COOKIE)?;
    let cookie_str = cookie_hdr.to_str().ok()?;
    cookie_str.split(';').find_map(|c| {
        c.trim()
            .strip_prefix(&format!("{name}="))
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    })
}

pub fn extract_session_from_headers(
    headers: &HeaderMap,
    secret: &str,
    admin_role: &str,
) -> Option<Principal> {
    let jwt = extract_cookie(headers, SESSION_COOKIE_NAME)?;
    decode_session_token(&jwt, secret).map(|c| c.principal(admin_role))
}

/// Sliding renewal: a session past half-life gets a fresh cookie carrying
/// the same identity. `None` when the session is not yet due.
pub fn renewed_session_cookie(
    settings: &SessionSettings,
    claims: &SessionClaims,
) -> Option<Cookie<'static>> {
    if !claims.renewal_due(settings) {
        return None;
    }
    let jwt = encode_session(
        settings,
        &claims.member_key,
        &claims.username,
        &claims.roles,
    )
    .ok()?;
    Some(session_cookie(settings, jwt, &claims.roles))
}

/// Sliding renewal applied to an outgoing response: when the request's
/// session cookie is valid and past half-life, append a fresh one.
pub fn renew_session_on_response(
    settings: &SessionSettings,
    cookie_jwt: Option<String>,
    response: &mut Response,
) {
    let Some(jwt) = cookie_jwt else { return };
    let Some(claims) = decode_session_token(&jwt, &settings.session_secret) else {
        return;
    };
    if let Some(cookie) = renewed_session_cookie(settings, &claims) {
        append_cookie(response, cookie);
    }
}

// Axum extractor for authenticated portal session
impl<S> FromRequestParts<S> for Principal
where
    S: Send + Sync,
    AppState: FromRef<S>,
    Option<OidcConfig>: FromRef<S>,
{
    type Rejection = (StatusCode, Response);

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let oidc_config = Option::<OidcConfig>::from_ref(state);
        let Some(cfg) = oidc_config else {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "OIDC not configured".into_response(),
            ));
        };

        if let Some(principal) = extract_session_from_headers(
            &parts.headers,
            &cfg.session.session_secret,
            &cfg.session.admin_role,
        ) {
            Ok(principal)
        } else {
            Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "unauthorized", "login_url": "/auth/login" }))
                    .into_response(),
            ))
        }
    }
}

// Axum FromRef helper traits for PortalState
pub trait FromRef<T> {
    fn from_ref(input: &T) -> Self;
}

impl FromRef<PortalState> for AppState {
    fn from_ref(state: &PortalState) -> Self {
        state.app_state.clone()
    }
}

impl FromRef<PortalState> for Option<OidcConfig> {
    fn from_ref(state: &PortalState) -> Self {
        state.oidc_config.clone()
    }
}

/// OpenID Provider metadata from `/.well-known/openid-configuration`
#[derive(Debug, Deserialize)]
struct OpenIdConfig {
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    jwks_uri: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OpenIdTokenFields {
    #[serde(default)]
    pub id_token: Option<String>,
}

impl ExtraTokenFields for OpenIdTokenFields {}

pub type OpenIdTokenResponse = StandardTokenResponse<OpenIdTokenFields, BasicTokenType>;

pub type OpenIdClient<
    HasAuthUrl = EndpointNotSet,
    HasDeviceAuthUrl = EndpointNotSet,
    HasIntrospectionUrl = EndpointNotSet,
    HasRevocationUrl = EndpointNotSet,
    HasTokenUrl = EndpointNotSet,
> = Client<
    BasicErrorResponse,
    OpenIdTokenResponse,
    BasicTokenIntrospectionResponse,
    StandardRevocableToken,
    BasicRevocationErrorResponse,
    HasAuthUrl,
    HasDeviceAuthUrl,
    HasIntrospectionUrl,
    HasRevocationUrl,
    HasTokenUrl,
>;

/// Client after `set_auth_uri` + `set_token_uri`: both endpoint markers set,
/// nothing else (introspection/revocation/device) configured.
type ConfiguredOpenIdClient =
    OpenIdClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointSet>;

fn oidc_client(
    cfg: &OidcConfig,
    discovery: &OpenIdConfig,
) -> Result<ConfiguredOpenIdClient, String> {
    let auth_url = AuthUrl::new(discovery.authorization_endpoint.clone())
        .map_err(|e| format!("invalid authorization endpoint: {e}"))?;
    let token_url = TokenUrl::new(discovery.token_endpoint.clone())
        .map_err(|e| format!("invalid token endpoint: {e}"))?;
    let redirect_url = RedirectUrl::new(format!("{}/auth/callback", cfg.public_url))
        .map_err(|e| format!("invalid redirect URL: {e}"))?;
    Ok(OpenIdClient::new(ClientId::new(cfg.client_id.clone()))
        .set_client_secret(ClientSecret::new(cfg.client_secret.clone()))
        .set_auth_uri(auth_url)
        .set_token_uri(token_url)
        .set_redirect_uri(redirect_url))
}

/// Discovery document, or a ready-made error response. Boxed because
/// `Response` is large (clippy `result_large_err`).
async fn fetch_discovery(
    state: &PortalState,
    cfg: &OidcConfig,
) -> Result<OpenIdConfig, Box<Response>> {
    let discovery_url = format!("{}/.well-known/openid-configuration", cfg.issuer);
    let res = state
        .http_client
        .get(&discovery_url)
        .send()
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Failed to reach OIDC issuer");
            Box::new(oidc_failure_page(
                StatusCode::BAD_GATEWAY,
                &format!("Failed to reach OIDC issuer at {discovery_url}: {e}"),
            ))
        })?;
    if !res.status().is_success() {
        tracing::error!(status = %res.status(), "OIDC discovery failed");
        return Err(Box::new(oidc_failure_page(
            StatusCode::BAD_GATEWAY,
            &format!(
                "OIDC discovery HTTP failure at {discovery_url}: {}",
                res.status()
            ),
        )));
    }
    res.json().await.map_err(|e| {
        tracing::error!(error = %e, "Failed to parse OIDC discovery");
        Box::new(oidc_failure_page(
            StatusCode::BAD_GATEWAY,
            &format!("OIDC discovery parse error: {e}"),
        ))
    })
}

/// PKCE verifier + CSRF state + nonce for one sign-in attempt, carried in
/// the short-lived `keygate_oidc_flow` cookie (path `/auth/callback`).
#[derive(Debug, Serialize, Deserialize)]
struct OidcFlowCookie {
    pkce_verifier: String,
    csrf_token: String,
    nonce: String,
    /// Same-origin path to land on after the callback (default `/me`).
    /// Absent in cookies written before 0.6.0.
    #[serde(default)]
    next: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IdTokenClaims {
    // iss/aud/exp are enforced by `Validation` inside `verify_id_token`;
    // unknown claims are ignored on deserialize.
    /// Subject. With the Authentik provider's *Sub mode* set to "Based on
    /// user ID" this is the user `pk` as a decimal string — the stable
    /// identity the roster is keyed by.
    sub: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    roles: Option<Vec<String>>,
    #[serde(default)]
    groups: Option<Vec<String>>,
}

/// Cached JWKS document plus its endpoint URL and fetch time.
struct JwksCache {
    url: String,
    keys: JwkSet,
    fetched_at: Instant,
}

/// Process-wide JWKS cache; entries are refetched when older than
/// [`JWKS_MAX_AGE`] or when a token references an unknown `kid`.
static JWKS_CACHE: Mutex<Option<JwksCache>> = Mutex::new(None);

const JWKS_MAX_AGE: Duration = Duration::from_secs(3600);

fn cached_jwks(url: &str) -> Option<JwkSet> {
    let guard = JWKS_CACHE.lock().ok()?;
    let cache = guard.as_ref()?;
    (cache.url == url && cache.fetched_at.elapsed() < JWKS_MAX_AGE).then(|| cache.keys.clone())
}

async fn fetch_jwks(state: &PortalState, url: &str) -> Result<JwkSet, Box<Response>> {
    let keys: JwkSet = match state.http_client.get(url).send().await {
        Ok(res) if res.status().is_success() => match res.json().await {
            Ok(keys) => keys,
            Err(e) => {
                tracing::error!(error = %e, "Failed to parse JWKS");
                return Err(Box::new(
                    (StatusCode::BAD_GATEWAY, "JWKS parse error").into_response(),
                ));
            }
        },
        Ok(res) => {
            tracing::error!(status = %res.status(), "JWKS endpoint returned error");
            return Err(Box::new(
                (StatusCode::BAD_GATEWAY, "JWKS fetch failed").into_response(),
            ));
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to reach JWKS endpoint");
            return Err(Box::new(
                (StatusCode::BAD_GATEWAY, "Failed to reach JWKS endpoint").into_response(),
            ));
        }
    };
    if let Ok(mut guard) = JWKS_CACHE.lock() {
        *guard = Some(JwksCache {
            url: url.to_string(),
            keys: keys.clone(),
            fetched_at: Instant::now(),
        });
    }
    Ok(keys)
}

/// Pick the RSA signing key matching the token's `kid` (any RSA signing key
/// when the token header omits `kid`).
fn signing_jwk<'a>(keys: &'a JwkSet, kid: Option<&str>) -> Option<&'a Jwk> {
    keys.keys.iter().find(|jwk| {
        matches!(jwk.algorithm, AlgorithmParameters::RSA(_))
            && jwk.common.public_key_use != Some(PublicKeyUse::Encryption)
            && kid.is_none_or(|k| jwk.common.key_id.as_deref() == Some(k))
    })
}

/// Verify an OIDC ID token's RS256 signature against the issuer's JWKS and
/// enforce iss/aud/exp via `Validation`. On an unknown `kid`, refreshes the
/// JWKS once (key rollover) before failing.
async fn verify_id_token(
    state: &PortalState,
    cfg: &OidcConfig,
    jwks_uri: &str,
    id_token: &str,
) -> Result<IdTokenClaims, Box<Response>> {
    let header = jsonwebtoken::decode_header(id_token).map_err(|e| {
        tracing::warn!(error = %e, "ID token header decode failed");
        Box::new(oidc_failure_page(
            StatusCode::UNAUTHORIZED,
            &format!("ID token header invalid: {e}"),
        ))
    })?;

    let keys = match cached_jwks(jwks_uri) {
        Some(keys) => keys,
        None => fetch_jwks(state, jwks_uri).await?,
    };

    let kid = header.kid.as_deref();
    let mut jwk = signing_jwk(&keys, kid).cloned();
    if jwk.is_none() {
        // Unknown or missing kid: force one JWKS refresh (key rollover) and retry.
        let keys = fetch_jwks(state, jwks_uri).await?;
        jwk = signing_jwk(&keys, kid).cloned();
    }
    let jwk = jwk.ok_or_else(|| {
        Box::new(oidc_failure_page(
            StatusCode::UNAUTHORIZED,
            "ID token signing key not found in JWKS",
        ))
    })?;

    let decoding_key = DecodingKey::from_jwk(&jwk).map_err(|e| {
        tracing::warn!(error = %e, "JWK to decoding key conversion failed");
        Box::new(oidc_failure_page(
            StatusCode::UNAUTHORIZED,
            &format!("ID token signing key invalid: {e}"),
        ))
    })?;

    let mut validation = Validation::new(Algorithm::RS256);
    // Accept the issuer with and without a trailing slash: OIDC-issued `iss`
    // values (Authentik's included) frequently carry it, while operators
    // configure `AUTHENTIK_ISSUER` without one. `from_env` trims it for URL
    // construction, so normalize both directions here.
    validation.iss = Some([cfg.issuer.clone(), format!("{}/", cfg.issuer)].into());
    validation.aud = Some([cfg.client_id.clone()].into());
    validation.validate_exp = true;

    let token_data = jsonwebtoken::decode::<IdTokenClaims>(id_token, &decoding_key, &validation)
        .map_err(|e| {
            tracing::warn!(error = %e, "ID token validation failed");
            Box::new(oidc_failure_page(
                StatusCode::UNAUTHORIZED,
                &format!("ID token invalid: {e}"),
            ))
        })?;

    Ok(token_data.claims)
}

/// `/auth/login?next=…` — same-origin path to land on after the callback.
#[derive(Debug, Default, Deserialize)]
struct LoginParams {
    #[serde(default)]
    next: Option<String>,
}

/// Only same-origin paths may be a post-login destination: no
/// protocol-relative `//host`, no backslashes (browsers normalize `/\host`
/// to `//host`), no control characters, and nothing under `/auth/` itself
/// (that would start another flow). Everything else falls back to `/me`.
pub fn safe_next_path(raw: Option<&str>) -> String {
    match raw {
        Some(p)
            if p.starts_with('/')
                && !p.starts_with("//")
                && !p.contains('\\')
                && !p.starts_with("/auth/")
                && !p.chars().any(char::is_control) =>
        {
            p.to_string()
        }
        _ => "/me".to_string(),
    }
}

/// The Authentik user `pk` as carried by the ID token `sub` claim: a
/// non-empty decimal string (provider *Sub mode* = "Based on user ID").
pub fn pk_from_sub(sub: &str) -> Option<&str> {
    let s = sub.trim();
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then_some(s)
}

/// Resolve a user's `pk` through the Authentik REST API when the ID token's
/// `sub` is not a pk (provider *Sub mode* still on "Based on the username").
/// The IdP knows the current name, so a renamed user still resolves.
async fn resolve_pk_via_api(username: &str) -> Option<String> {
    let sync_cfg = crate::sync::SyncConfig::from_env()
        .ok()
        .filter(|c| c.is_enabled())?;
    match crate::sync::lookup_user_pk_by_username(&sync_cfg, username).await {
        Ok(pk) => pk,
        Err(e) => {
            tracing::warn!(error = %e, "Authentik username → pk lookup failed");
            None
        }
    }
}

fn login_attempts(headers: &HeaderMap) -> u32 {
    extract_cookie(headers, OIDC_ATTEMPTS_COOKIE_NAME)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

fn attempts_cookie(settings: &SessionSettings, attempts: u32) -> Cookie<'static> {
    Cookie::build((OIDC_ATTEMPTS_COOKIE_NAME, attempts.to_string()))
        .path("/")
        .http_only(true)
        .same_site(cookie::SameSite::Lax)
        .secure(settings.secure_cookies)
        .max_age(cookie::time::Duration::seconds(LOGIN_ATTEMPT_WINDOW_SECS))
        .build()
}

pub fn router(app_state: AppState) -> Router {
    let oidc_config = OidcConfig::from_env();
    let portal_state = PortalState {
        app_state,
        oidc_config,
        http_client: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default(),
    };

    // Every /me route rides the same sliding-renewal layer.
    let me_routes = Router::new()
        .route("/me", get(me_ui))
        .route("/me/api/status", get(me_status))
        .route("/me/provision", post(me_provision))
        .route("/me/revoke", post(me_revoke))
        .route("/me/api/taps", get(me_taps))
        .layer(axum::middleware::from_fn_with_state(
            portal_state.clone(),
            renew_session,
        ));

    Router::new()
        .route("/", get(root_handler))
        .route("/tap/report-lost", post(tap_report_lost))
        .route("/auth/login", get(auth_login))
        .route("/auth/callback", get(auth_callback))
        .route("/auth/logout", post(auth_logout))
        .route("/auth/signed-out", get(signed_out_ui))
        .merge(me_routes)
        .with_state(portal_state)
}

/// Sliding session renewal for the portal: a valid session past half-life
/// gets a fresh cookie on the way out. Handlers still authenticate through
/// the `Principal` extractor; this only extends the window.
async fn renew_session(State(state): State<PortalState>, req: Request, next: Next) -> Response {
    let cookie_jwt = extract_cookie(req.headers(), SESSION_COOKIE_NAME);
    let mut response = next.run(req).await;
    if let Some(cfg) = state.oidc_config.as_ref() {
        renew_session_on_response(&cfg.session, cookie_jwt, &mut response);
    }
    response
}

// ---------------------------------------------------------------------------
// SUN tap landing (public): a tapped NTAG 424 DNA card opens
// https://keys.10bitworks.org/?uid=..&c=..&cmac=.. and the holder sees the
// key's identity, live tap counter, and self-service actions — no sign-in
// required. Possession of a valid (uid, counter, CMAC) triple IS the card.
// ---------------------------------------------------------------------------

/// NTAG 424 SUN tap counters are 24-bit.
const TAP_MAX_COUNTER: u64 = 0xFF_FFFF;

fn query_param<'q>(query: &'q str, name: &str) -> Option<&'q str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == name).then_some(v)
    })
}

async fn root_handler(State(state): State<PortalState>, req: Request) -> Response {
    let query = req.uri().query().unwrap_or("");
    match (
        query_param(query, "uid"),
        query_param(query, "c"),
        query_param(query, "cmac"),
    ) {
        (Some(uid), Some(c), Some(cmac)) => {
            tap_landing(state, uid.to_string(), c.to_string(), cmac.to_string()).await
        }
        _ => Redirect::to("/me").into_response(),
    }
}

/// Minimal HTML escaping for template interpolation.
fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Small styled page for the auth states that are not the portal proper
/// (not configured, signed out, sign-in loop). `body_html` is trusted
/// server-authored markup. `action` renders one button as `{label, href}`.
fn auth_page(title: &str, body_html: &str, action: Option<(&str, &str)>) -> Response {
    let action_html = match action {
        Some((label, href)) => format!(
            r#"<p style="margin-top:20px;"><a class="btn" href="{href}">{label}</a></p>"#,
            href = html_escape(href),
            label = html_escape(label),
        ),
        None => String::new(),
    };
    (
        [(header::CACHE_CONTROL, "no-store")],
        Html(format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{title} — 10BitWorks Key Portal</title>
    <style>
        body {{ font-family: system-ui, sans-serif; margin: 0; padding: 48px 16px; background: #F5F0E6; color: #1A1A1A; line-height: 1.5; }}
        main {{ max-width: 560px; margin: 0 auto; background: #fff; border: 1px solid #D1D1D1; padding: 28px 32px; }}
        h1 {{ font-size: 1.5rem; margin: 0 0 12px; }}
        p {{ margin: 0 0 12px; }}
        code {{ background: #ECE6DA; padding: 2px 6px; }}
        .btn {{ display: inline-block; background: #C9952A; color: #1A1A1A; font-weight: 600; text-transform: uppercase; letter-spacing: .04em; text-decoration: none; padding: 10px 24px; }}
    </style>
</head>
<body>
    <main>
        <h1>{title}</h1>
        {body}
        {action}
    </main>
</body>
</html>"#,
            title = html_escape(title),
            body = body_html,
            action = action_html,
        )),
    )
        .into_response()
}

/// Friendly failure page for anything that goes wrong between the portal and
/// Authentik. The technical detail stays visible (the runbook keys off some
/// of these strings) with a plain-language line above it and a way back in —
/// the member usually still holds the Authentik session, so "try again" is
/// silent and instant.
fn oidc_failure_page(status: StatusCode, detail: &str) -> Response {
    let body = format!(
        "<p>Signing in with Authentik did not complete. Door access is not affected.</p>\
         <p>Detail: <code>{}</code></p>\
         <p>If this keeps happening, tell an admin and include the detail line above.</p>",
        html_escape(detail)
    );
    (
        status,
        auth_page(
            "Sign-in failed",
            &body,
            Some(("Try signing in again", "/auth/login")),
        ),
    )
        .into_response()
}

/// True when a token exchange failed because the authorization code is dead:
/// single-use and already consumed (a reload or double-submitted callback),
/// or expired (a slow hand-off from Authentik's redirect). The user still
/// holds the Authentik session, so the right move is a fresh login, not a
/// dead end.
fn is_stale_authorization_code(e: &impl std::fmt::Display) -> bool {
    let s = e.to_string().to_lowercase();
    s.contains("invalid_grant") || s.contains("invalid grant") || s.contains("code does not exist")
}

fn not_configured_page() -> Response {
    auth_page(
        "Key Portal Not Configured",
        "<p>OIDC authentication environment variables are not set on this server.</p>\
         <p>Admin API remains accessible via configured bearer token at <code>/admin</code>.</p>",
        None,
    )
}

async fn signed_out_ui() -> Response {
    auth_page(
        "Signed out",
        "<p>You are signed out of the 10BitWorks Key Portal.</p>\
         <p>Your 10BitWorks Authentik session may still be active, so opening a page that \
         needs it signs you straight back in — no password, no prompt.</p>",
        Some(("Sign in", "/auth/login")),
    )
}

fn login_loop_page() -> Response {
    auth_page(
        "Sign-in is not completing",
        "<p>The sign-in handshake with Authentik did not complete. This is almost always \
         cookies being blocked or cleared for this site while a sign-in is in progress.</p>\
         <p>Check that cookies are allowed for this site (and that the clock is right), \
         then try again in a minute.</p>",
        Some(("Sign in", "/auth/login")),
    )
}

/// The generic "not recognized" page. Deliberately IDENTICAL for parse
/// failures, unknown UIDs, and CMAC mismatches so the endpoint cannot be
/// used as a validity oracle for guessed UIDs.
fn tap_generic_page() -> Response {
    Html(
        include_str!("tap.html")
            .replace(
                "__GENERIC_BLOCK__",
                r#"<div class="card">
                <div class="card-header">
                    <h2>Unrecognized Key</h2>
                    <span class="card-ref">FIG. 00 · DENIED</span>
                </div>
                <p style="margin:0;">This key link is not recognized. If this is your card, contact a 10BitWorks admin, or sign in to the member portal.</p>
                <div class="actions" style="margin-top:16px;">
                    <a class="btn btn-primary" href="/auth/login">Sign in</a>
                </div>
            </div>"#,
            )
            .replace("__MEMBER_NAME__", "")
            .replace("__PHONE__", "")
            .replace("__PHONE_HIDDEN__", "hidden")
            .replace("__STATUS__", "")
            .replace("__STATUS_CLASS__", "")
            .replace("__STALE_NOTICE__", "")
            .replace("__COUNTER__", "")
            .replace("__ENROLLED__", "")
            .replace("__KEY_VERSION__", "")
            .replace("__UID__", "")
            .replace("__C__", "")
            .replace("__CMAC__", ""),
    )
    .into_response()
}

async fn tap_landing(
    state: PortalState,
    uid_param: String,
    c: String,
    cmac_hex: String,
) -> Response {
    // Cards mirror their UID as UPPERCASE hex; the tags table stores
    // lowercase. Normalize before any lookup (the MQTT door path does the
    // same in api::auth).
    let uid_hex = uid_param.to_ascii_lowercase();
    let Ok(uid) = Uid::from_hex(&uid_hex) else {
        return tap_generic_page();
    };
    let Ok(tap_counter) = TapCounter::from_hex(&c) else {
        return tap_generic_page();
    };
    let Ok(cmac) = SunCmac::from_hex(&cmac_hex) else {
        return tap_generic_page();
    };
    let counter_u64 = tap_counter.to_u32() as u64;
    if counter_u64 > TAP_MAX_COUNTER {
        return tap_generic_page();
    }

    let now = chrono::Utc::now().to_rfc3339();

    // Validate + record inside one store lock, mirroring the MQTT auth path.
    let tap_view = {
        let mut store = state.app_state.store.lock().expect("store lock poisoned");
        let Some(tag) = store.tag_by_uid(&uid_hex).ok().flatten() else {
            return tap_generic_page();
        };
        let tag_key = diversify(&state.app_state.master, &uid);
        if verify_sun(&uid, &tap_counter, &cmac, &tag_key).is_err() {
            return tap_generic_page();
        }

        let decision = store.effective_access(&uid_hex, &now).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "effective_access failed");
            AccessDecision::Denied("member_inactive".to_string())
        });
        let outcome = store
            .record_tap(
                &uid_hex,
                counter_u64 as i64,
                Some("web-tap"),
                &now,
                decision.clone(),
            )
            .unwrap_or_else(|e| {
                tracing::warn!(error = %e, "record_tap failed");
                TapOutcome::Denied("member_inactive".to_string())
            });

        let (stale, shown_counter) = match &outcome {
            TapOutcome::Granted => (false, counter_u64 as i64),
            TapOutcome::Denied(reason) if reason == "counter_replay" => {
                // Stale link (counter already seen): still show the page, but
                // display the card's authoritative stored counter.
                let last = store
                    .tag_by_uid(&uid_hex)
                    .ok()
                    .flatten()
                    .map(|t| t.last_counter)
                    .unwrap_or(counter_u64 as i64);
                (true, last)
            }
            TapOutcome::Denied(_) => (false, counter_u64 as i64),
        };

        let contact = store.member_contact(&tag.member_key).ok().flatten();
        (tag, decision, stale, shown_counter, contact)
    };

    let (tag, decision, stale, shown_counter, contact) = tap_view;
    // `member_key` is an opaque pk; a person must never see it as a name.
    let member_name = contact
        .as_ref()
        .map(|c| c.label(&tag.member_key).to_string())
        .unwrap_or_else(|| tag.member_key.clone());
    let phone = contact.and_then(|c| c.phone);

    let (status_label, status_class) = if tag.status != "active" {
        ("Deactivated", "badge-expired")
    } else {
        match &decision {
            AccessDecision::Granted => ("Active", "badge-active"),
            AccessDecision::Denied(_) => ("Expired", "badge-expired"),
        }
    };

    let stale_notice = if stale {
        r#"<p class="notice">This tap link was already scanned — showing the card's stored counter.</p>"#
    } else {
        ""
    };

    Html(
        include_str!("tap.html")
            .replace("__GENERIC_BLOCK__", "")
            .replace(
                "<div id=\"tap-content\" style=\"display:none;\">",
                "<div id=\"tap-content\">",
            )
            .replace("__MEMBER_NAME__", &html_escape(&member_name))
            .replace("__PHONE__", &html_escape(phone.as_deref().unwrap_or("")))
            .replace(
                "__PHONE_HIDDEN__",
                if phone.is_some() { "" } else { "hidden" },
            )
            .replace("__STATUS__", status_label)
            .replace("__STATUS_CLASS__", status_class)
            .replace("__STALE_NOTICE__", stale_notice)
            .replace("__COUNTER__", &html_escape(&shown_counter.to_string()))
            .replace("__ENROLLED__", &html_escape(&tag.enrolled_at))
            .replace(
                "__KEY_VERSION__",
                &html_escape(&tag.key_version.to_string()),
            )
            .replace("__UID__", &html_escape(&uid_hex))
            .replace("__C__", &html_escape(&c))
            .replace("__CMAC__", &html_escape(&cmac_hex)),
    )
    .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportLostBody {
    uid: String,
    c: String,
    cmac: String,
}

fn unrecognized_key(status: StatusCode) -> Response {
    (
        status,
        Json(json!({"ok": false, "error": "unrecognized key"})),
    )
        .into_response()
}

/// Instant de-provisioning from the tap landing page. Re-validates the SUN
/// CMAC (possession of the card == possession of the triple), then revokes
/// the tag and notifies Slack. Replay-tolerant by design: the GET already
/// recorded the counter, so the same triple is accepted here without
/// recording a second tap.
async fn tap_report_lost(
    State(state): State<PortalState>,
    Json(body): Json<ReportLostBody>,
) -> Response {
    // Cards mirror UIDs uppercase; the store keeps them lowercase.
    let uid_lookup = body.uid.to_ascii_lowercase();
    let Ok(uid) = Uid::from_hex(&uid_lookup) else {
        return unrecognized_key(StatusCode::BAD_REQUEST);
    };
    let Ok(tap_counter) = TapCounter::from_hex(&body.c) else {
        return unrecognized_key(StatusCode::BAD_REQUEST);
    };
    let Ok(cmac) = SunCmac::from_hex(&body.cmac) else {
        return unrecognized_key(StatusCode::BAD_REQUEST);
    };
    let counter_i64 = tap_counter.to_u32() as i64;

    let (member_name, member_user) = {
        let mut store = state.app_state.store.lock().expect("store lock poisoned");
        let Some(tag) = store.tag_by_uid(&uid_lookup).ok().flatten() else {
            return unrecognized_key(StatusCode::NOT_FOUND);
        };
        let tag_key = diversify(&state.app_state.master, &uid);
        if verify_sun(&uid, &tap_counter, &cmac, &tag_key).is_err() {
            return unrecognized_key(StatusCode::NOT_FOUND);
        }
        if tag.status != "active" {
            return (
                StatusCode::OK,
                Json(json!({"ok": true, "message": "Key was already deactivated."})),
            )
                .into_response();
        }
        if let Err(e) = store.revoke_tag(&uid_lookup) {
            tracing::warn!(error = %e, "revoke_tag failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"ok": false, "error": "deactivation failed; try again"})),
            )
                .into_response();
        }
        let now = chrono::Utc::now().to_rfc3339();
        let _ = store.audit_event_with_member(
            &now,
            Some("web-tap"),
            Some(&uid_lookup),
            Some(counter_i64),
            "denied",
            "reported_lost",
            Some(&tag.member_key),
        );
        let contact = store.member_contact(&tag.member_key).ok().flatten();
        let name = contact
            .as_ref()
            .map(|c| c.label(&tag.member_key).to_string())
            .unwrap_or_else(|| tag.member_key.clone());
        let user = contact
            .and_then(|c| c.username)
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| tag.member_key.clone());
        (name, user)
    };

    notify_slack(
        &state.http_client,
        format!(
            ":key: *Lost key reported* — {}'s card `{}` was deactivated instantly after a web tap ({}, member `{}`).",
            member_name, body.uid, chrono::Utc::now().to_rfc3339(), member_user
        ),
    )
    .await;

    (
        StatusCode::OK,
        Json(json!({"ok": true, "message": "Key deactivated"})),
    )
        .into_response()
}

/// Fire-and-forget Slack webhook post. Disabled when SLACK_WEBHOOK_URL is
/// unset; failures are logged, never propagated.
async fn notify_slack(client: &reqwest::Client, text: String) {
    let Ok(url) = env::var("SLACK_WEBHOOK_URL") else {
        tracing::warn!("SLACK_WEBHOOK_URL not set; Slack notification skipped");
        return;
    };
    if url.is_empty() {
        tracing::warn!("SLACK_WEBHOOK_URL empty; Slack notification skipped");
        return;
    }
    let client = client.clone();
    tokio::spawn(async move {
        // Slack workflow trigger payload: {"message": "..."} (not the
        // incoming-webhook {"text": ...} shape).
        match client
            .post(&url)
            .json(&json!({ "message": text }))
            .send()
            .await
        {
            Ok(res) if res.status().is_success() => {}
            Ok(res) => tracing::warn!(status = %res.status(), "Slack webhook post failed"),
            Err(e) => tracing::warn!(error = %e, "Slack webhook post failed"),
        }
    });
}

// ---------------------------------------------------------------------------
// OIDC sign-in
// ---------------------------------------------------------------------------

/// `GET /auth/login?next=<path>` — start the authorization-code + PKCE
/// flow. Any page that needs a session redirects here, so with a live
/// Authentik session the whole thing is an invisible bounce.
async fn auth_login(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(params): Query<LoginParams>,
) -> Response {
    let Some(cfg) = state.oidc_config.as_ref() else {
        return not_configured_page();
    };

    // Loop guard: if the flow or session cookie is not coming back, stop
    // after MAX_LOGIN_ATTEMPTS bounces inside the window instead of
    // redirecting to Authentik forever.
    let attempts = login_attempts(&headers);
    if attempts >= MAX_LOGIN_ATTEMPTS {
        tracing::error!(
            attempts,
            "OIDC sign-in is looping (flow/session cookie not returned); refusing to redirect again"
        );
        return login_loop_page();
    }
    let next = safe_next_path(params.next.as_deref());

    let discovery = match fetch_discovery(&state, cfg).await {
        Ok(d) => d,
        Err(resp) => return *resp,
    };
    let client = match oidc_client(cfg, &discovery) {
        Ok(c) => c,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let (authorize_url, csrf_token) = client
        .authorize_url(CsrfToken::new_random)
        .add_scope(Scope::new("openid".to_string()))
        .add_scope(Scope::new("profile".to_string()))
        .add_scope(Scope::new("email".to_string()))
        .add_scope(Scope::new("roles".to_string()))
        .set_pkce_challenge(pkce_challenge)
        .url();

    let nonce = CsrfToken::new_random().secret().to_string();
    let mut url_with_nonce = authorize_url;
    url_with_nonce
        .query_pairs_mut()
        .append_pair("nonce", &nonce);

    let flow_state = OidcFlowCookie {
        pkce_verifier: pkce_verifier.secret().to_string(),
        csrf_token: csrf_token.secret().to_string(),
        nonce,
        next: Some(next),
    };

    use base64::Engine;
    let flow_raw_json = serde_json::to_string(&flow_state).unwrap_or_default();
    let flow_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(flow_raw_json.as_bytes());
    let flow_cookie = Cookie::build((OIDC_COOKIE_NAME, flow_b64))
        .path("/auth/callback")
        .http_only(true)
        .same_site(cookie::SameSite::Lax)
        .secure(cfg.session.secure_cookies)
        .max_age(cookie::time::Duration::minutes(15))
        .build();

    let mut response = Redirect::to(url_with_nonce.as_str()).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    append_cookie(&mut response, flow_cookie);
    append_cookie(&mut response, attempts_cookie(&cfg.session, attempts + 1));
    response
}

#[derive(Deserialize)]
struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

fn base64_decode_flow(raw: &str) -> Option<String> {
    use base64::Engine;
    let raw = raw.trim_matches('"');
    // URL-safe first; standard alphabet accepted for cookies written before
    // the encoding was fixed. Falls back to the raw value (legacy plain JSON).
    for engine in [
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &base64::engine::general_purpose::STANDARD,
    ] {
        if let Ok(bytes) = engine.decode(raw) {
            if let Ok(s) = String::from_utf8(bytes) {
                return Some(s);
            }
        }
    }
    Some(raw.to_string())
}

async fn auth_callback(
    State(state): State<PortalState>,
    headers: HeaderMap,
    Query(params): Query<CallbackParams>,
) -> Response {
    let Some(cfg) = state.oidc_config.as_ref() else {
        return not_configured_page();
    };

    // A terminal failure ends the attempt chain: the next deliberate
    // click starts with a clean slate. Only the "no flow cookie → login"
    // redirect keeps the counter, because that one can loop.
    let terminal = |status: StatusCode, msg: String| -> Response {
        let mut resp = oidc_failure_page(status, &msg);
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        append_cookie(
            &mut resp,
            clear_cookie(OIDC_ATTEMPTS_COOKIE_NAME, "/", &cfg.session),
        );
        resp
    };
    let restart_login = |msg: &'static str| -> Response {
        (
            StatusCode::SEE_OTHER,
            [(header::LOCATION, "/auth/login")],
            msg,
        )
            .into_response()
    };

    if let Some(err) = params.error {
        let desc = params.error_description.unwrap_or_default();
        tracing::warn!(error = %err, desc = %desc, "OIDC authorization error");
        return terminal(
            StatusCode::BAD_REQUEST,
            format!("Auth error: {err} ({desc})"),
        );
    }

    let (Some(code), Some(ret_state)) = (params.code, params.state) else {
        return terminal(StatusCode::BAD_REQUEST, "Missing code or state".to_string());
    };

    let Some(flow_raw) = extract_cookie(&headers, OIDC_COOKIE_NAME) else {
        tracing::warn!(
            "OIDC callback missing flow cookie; redirecting to login to re-authenticate"
        );
        return restart_login("Session expired; redirecting to login...");
    };
    let Some(flow_json) = base64_decode_flow(&flow_raw) else {
        return restart_login("Invalid session state; redirecting to login...");
    };
    let flow: OidcFlowCookie = match serde_json::from_str(&flow_json) {
        Ok(f) => f,
        Err(_) => {
            tracing::warn!("Invalid flow cookie; redirecting to login");
            return restart_login("Invalid session state; redirecting to login...");
        }
    };

    if flow.csrf_token != ret_state {
        return terminal(StatusCode::BAD_REQUEST, "CSRF state mismatch".to_string());
    }

    let discovery = match fetch_discovery(&state, cfg).await {
        Ok(d) => d,
        Err(resp) => return *resp,
    };
    let client = match oidc_client(cfg, &discovery) {
        Ok(c) => c,
        Err(e) => return terminal(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let token_res = match client
        .exchange_code(AuthorizationCode::new(code))
        .set_pkce_verifier(PkceCodeVerifier::new(flow.pkce_verifier))
        .request_async(&state.http_client)
        .await
    {
        Ok(res) => res,
        Err(e) => {
            tracing::warn!(error = %e, "OIDC code exchange failed");
            // A dead authorization code is not a terminal failure: the member
            // is still signed in to Authentik, so a fresh login completes
            // silently. Bounded by the same attempts guard as the login loop,
            // because a stuck callback URL could otherwise bounce forever.
            if is_stale_authorization_code(&e) {
                let attempts = login_attempts(&headers);
                if attempts + 1 >= MAX_LOGIN_ATTEMPTS {
                    return terminal(
                        StatusCode::UNAUTHORIZED,
                        "Sign-in kept restarting with an expired code (invalid_grant). \
                         The callback page was probably reloaded or re-shared; open the \
                         portal fresh and sign in again."
                            .to_string(),
                    );
                }
                let mut resp = restart_login("Sign-in code expired; starting a fresh sign-in…");
                append_cookie(&mut resp, attempts_cookie(&cfg.session, attempts + 1));
                return resp;
            }
            return terminal(
                StatusCode::UNAUTHORIZED,
                format!("Token exchange failed: {e}"),
            );
        }
    };

    // Extract ID token
    let extra = token_res.extra_fields();
    let id_token_str = match &extra.id_token {
        Some(s) => s.as_str(),
        None => {
            return terminal(
                StatusCode::BAD_GATEWAY,
                "Token response missing id_token".to_string(),
            );
        }
    };

    // Verify ID token signature via the issuer's JWKS; iss/aud/exp are
    // enforced by `Validation` inside verify_id_token.
    let Some(jwks_uri) = discovery.jwks_uri.as_deref() else {
        return terminal(
            StatusCode::BAD_GATEWAY,
            "Discovery document missing jwks_uri".to_string(),
        );
    };

    let claims: IdTokenClaims = match verify_id_token(&state, cfg, jwks_uri, id_token_str).await {
        Ok(c) => c,
        Err(resp) => {
            // Keep the verification message (it is what the runbook's
            // gotchas key off) and still end the attempt chain.
            let mut resp = *resp;
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            append_cookie(
                &mut resp,
                clear_cookie(OIDC_ATTEMPTS_COOKIE_NAME, "/", &cfg.session),
            );
            return resp;
        }
    };

    // Validate Nonce
    if claims.nonce.as_deref() != Some(&flow.nonce) {
        return terminal(
            StatusCode::UNAUTHORIZED,
            "ID token nonce mismatch".to_string(),
        );
    }

    // Display identity: the (mutable) username.
    let Some(username) = claims.preferred_username.clone().filter(|u| !u.is_empty()) else {
        return terminal(
            StatusCode::BAD_REQUEST,
            "ID token missing preferred_username claim".to_string(),
        );
    };

    // Stable identity: the Authentik pk. Primary source is the ID token
    // `sub` (provider Sub mode "Based on user ID"); if the provider still
    // issues a username `sub`, ask Authentik directly so a renamed user
    // still lands on the right roster row.
    let member_key = match pk_from_sub(&claims.sub) {
        Some(pk) => pk.to_string(),
        None => match resolve_pk_via_api(&username).await {
            Some(pk) => pk,
            None => {
                tracing::error!(
                    username = %username,
                    "ID token sub is not an Authentik pk and the username lookup found no user"
                );
                return terminal(
                    StatusCode::BAD_REQUEST,
                    "Sign-in could not be linked to a member: the Authentik provider's \
                     Sub mode must be \"Based on user ID\"."
                        .to_string(),
                );
            }
        },
    };

    // Extract roles (support custom `roles` claim or fallback to `groups`)
    let roles = claims.roles.or(claims.groups).unwrap_or_default();
    tracing::info!(
        member_key = %member_key,
        username = %username,
        ?roles,
        "OIDC user authenticated, issuing session cookie"
    );

    // New members must not wait for the hourly roster sync: if this user has
    // no roster record yet, run a sync cycle right now so /me shows membership
    // immediately. Failure to sync never blocks the login itself.
    if let Ok(sync_cfg) = crate::sync::SyncConfig::from_env() {
        if sync_cfg.is_enabled() {
            let member_exists = state
                .app_state
                .store
                .lock()
                .ok()
                .and_then(|guard| guard.get_member(&member_key).ok())
                .flatten()
                .is_some();
            if !member_exists {
                match crate::sync::run_sync_cycle(state.app_state.store.clone(), &sync_cfg).await {
                    Ok(stats) => tracing::info!(
                        member_key = %member_key,
                        added_or_updated = stats.added_or_updated,
                        removed = stats.removed,
                        "roster sync on first portal login"
                    ),
                    Err(e) => tracing::warn!(
                        member_key = %member_key,
                        error = %e,
                        "roster sync on first portal login failed"
                    ),
                }
            }
        }
    }

    let jwt = match encode_session(&cfg.session, &member_key, &username, &roles) {
        Ok(j) => j,
        Err(status) => return terminal(status, "Could not create session".to_string()),
    };

    let next = safe_next_path(flow.next.as_deref());
    let mut response = Redirect::to(&next).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    append_cookie(&mut response, session_cookie(&cfg.session, jwt, &roles));
    append_cookie(
        &mut response,
        clear_cookie(OIDC_COOKIE_NAME, "/auth/callback", &cfg.session),
    );
    append_cookie(
        &mut response,
        clear_cookie(OIDC_ATTEMPTS_COOKIE_NAME, "/", &cfg.session),
    );
    response
}

/// `POST /auth/logout` — drop the portal session and show the signed-out
/// page. Deliberately a page (not a redirect to `/me`): `/me` would start
/// the Authentik flow again and, with a live Authentik session, sign the
/// user straight back in.
async fn auth_logout(State(state): State<PortalState>) -> Response {
    let settings = state
        .oidc_config
        .as_ref()
        .map(|c| c.session.clone())
        .unwrap_or_else(SessionSettings::from_env);

    let mut response = Redirect::to("/auth/signed-out").into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    append_cookie(
        &mut response,
        clear_cookie(SESSION_COOKIE_NAME, "/", &settings),
    );
    response
}

// ---------------------------------------------------------------------------
// Self-service portal (/me)
// ---------------------------------------------------------------------------

/// `GET /me` — the portal when signed in; otherwise straight into the
/// Authentik flow (no sign-in card to click through).
async fn me_ui(State(state): State<PortalState>, headers: HeaderMap) -> Response {
    let Some(cfg) = state.oidc_config.as_ref() else {
        return not_configured_page();
    };
    if extract_session_from_headers(
        &headers,
        &cfg.session.session_secret,
        &cfg.session.admin_role,
    )
    .is_none()
    {
        return Redirect::to("/auth/login").into_response();
    }
    (
        [(header::CACHE_CONTROL, "no-store")],
        Html(include_str!("me.html")),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Backing JSON API for /me
// ---------------------------------------------------------------------------

async fn me_status(
    State(state): State<PortalState>,
    principal_res: Result<Principal, (StatusCode, Response)>,
) -> Response {
    let principal = match principal_res {
        Ok(p) => p,
        Err((status, resp)) => return (status, resp).into_response(),
    };

    let store = state.app_state.store.lock().expect("store lock poisoned");
    let now = chrono::Utc::now().to_rfc3339();

    let membership = store.get_member(&principal.member_key).unwrap_or(None);
    let is_active = store
        .is_member_active(&principal.member_key, &now)
        .unwrap_or(false);
    let active_tag = store
        .get_active_tag_for_member(&principal.member_key)
        .unwrap_or(None);
    let pending_job = store
        .pending_job_for_member(&principal.member_key, &now)
        .unwrap_or(None);
    let latest_job = store
        .latest_job_for_member(&principal.member_key)
        .unwrap_or(None);

    (
        StatusCode::OK,
        Json(json!({
            "principal": principal,
            "membership": membership,
            "is_active": is_active,
            "active_tag": active_tag,
            "pending_job": pending_job,
            "latest_job": latest_job,
        })),
    )
        .into_response()
}

async fn me_provision(
    State(state): State<PortalState>,
    principal_res: Result<Principal, (StatusCode, Response)>,
) -> Response {
    let principal = match principal_res {
        Ok(p) => p,
        Err((status, resp)) => return (status, resp).into_response(),
    };

    let now_dt = chrono::Utc::now();
    let now = now_dt.to_rfc3339();
    let ttl_secs: u64 = 60;
    let expires_at = (now_dt + chrono::Duration::seconds(ttl_secs as i64)).to_rfc3339();

    let (job_id, writer_devices) = {
        let mut store = state.app_state.store.lock().expect("store lock poisoned");

        // 1. Guard: member row must exist
        let member = match store.get_member(&principal.member_key) {
            Ok(Some(m)) => m,
            Ok(None) => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({ "error": "No membership record exists for your account" })),
                )
                    .into_response();
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        };

        // 2. Guard: member must be active (under same rules as effective_access)
        let is_active = match store.is_member_active(&member.member_key, &now) {
            Ok(a) => a,
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        };

        if !is_active {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "Membership is inactive or expired; key cannot be provisioned" })),
            )
                .into_response();
        }

        // 3. Guard: at most one live pending job per member
        if let Ok(Some(_)) = store.pending_job_for_member(&principal.member_key, &now) {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "A provisioning job is already pending for your account" })),
            )
                .into_response();
        }

        // Create wildcard job: uid="" (bound on tap), device_id="*" (claimable at any writer)
        let job_id = match store.create_job("", &principal.member_key, "*", &now, &expires_at) {
            Ok(id) => id,
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        };

        // Audit the arming event (analogous to admin arming)
        tracing::info!(
            member_key = %principal.member_key,
            job_id = %job_id,
            "provisioning job armed via self-service portal"
        );
        let _ = store.audit_event_with_member(
            &now,
            Some("self-service"),
            None,
            None,
            "granted",
            "self_service_provision_armed",
            Some(&principal.member_key),
        );

        let writer_devices = store.list_writer_devices().unwrap_or_default();
        (job_id, writer_devices)
    };

    // Deliver arming payload to all current writer devices (and wildcard target "*")
    let payload = job_payload("", "", &job_id, &expires_at);
    state.app_state.jobs.publish_job("*", &payload);
    for device_id in writer_devices {
        state.app_state.jobs.publish_job(&device_id, &payload);
    }

    (
        StatusCode::CREATED,
        Json(json!({
            "status": "ok",
            "job_id": job_id,
            "expires_at": expires_at,
            "ttl_secs": ttl_secs,
        })),
    )
        .into_response()
}

async fn me_revoke(
    State(state): State<PortalState>,
    principal_res: Result<Principal, (StatusCode, Response)>,
) -> Response {
    let principal = match principal_res {
        Ok(p) => p,
        Err((status, resp)) => return (status, resp).into_response(),
    };

    let now = chrono::Utc::now().to_rfc3339();
    let mut store = state.app_state.store.lock().expect("store lock poisoned");

    match store.revoke_active_tags_for_member(&principal.member_key) {
        Ok(revoked_uids) => {
            for _uid in &revoked_uids {
                let _ = store.audit_event_with_member(
                    &now,
                    Some("self-service"),
                    None,
                    None,
                    "granted",
                    "self_service_revoked",
                    Some(&principal.member_key),
                );
            }
            (
                StatusCode::OK,
                Json(json!({ "status": "ok", "revoked_uids": revoked_uids })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn me_taps(
    State(state): State<PortalState>,
    principal_res: Result<Principal, (StatusCode, Response)>,
) -> Response {
    let principal = match principal_res {
        Ok(p) => p,
        Err((status, resp)) => return (status, resp).into_response(),
    };

    let store = state.app_state.store.lock().expect("store lock poisoned");
    let tags = store
        .list_tags_for_member(&principal.member_key)
        .unwrap_or_default();
    let uids: Vec<String> = tags.into_iter().map(|t| t.uid).collect();

    match store.list_audit_for_uids(&uids, 25) {
        Ok(audit) => (StatusCode::OK, Json(audit)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}
