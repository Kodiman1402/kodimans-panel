//! HTTP response helpers shared by all routes.
//!
//! Every HTML response passes through [`html`], so the security headers
//! (`no-store`, CSP, `nosniff`, referrer policy) cannot be forgotten in a new
//! handler.

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};

use crate::auth;
use crate::state::AppState;
use crate::view;

/// Escape hatch for handlers that need a plain redirect.
pub fn redirect(path: &str) -> Response {
    Redirect::to(path).into_response()
}

pub fn html(status: StatusCode, body: String) -> Response {
    let mut response = (status, Html(body)).into_response();
    harden(&mut response);
    response
}

/// Attach a `Set-Cookie` header without dropping existing ones.
pub fn with_cookie(mut response: Response, cookie: String) -> Response {
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

/// `true` when the browser reached the panel over HTTPS.
///
/// `panel-web` speaks plain HTTP on loopback, so HTTPS can only be detected via
/// the reverse proxy — and only if the operator opted in with `trust_proxy`,
/// because a client that reaches the UI directly could send the header too.
pub fn secure_request(state: &AppState, headers: &HeaderMap) -> bool {
    if !state.config.trust_proxy {
        return false;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"))
}

fn harden(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // `img-src 'self'`: die Seiten laden genau ein Bild, das Maskottchen aus
    // `/brand/icon.png` (siehe [`image`]). Ohne diese Quelle blockiert
    // `default-src 'none'` es, und `'self'` hält es bei der eigenen Herkunft —
    // kein `data:`, kein fremder Host.
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; \
             form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
}

/// Double-submit check for the unauthenticated forms (setup, login).
pub fn csrf_matches(headers: &HeaderMap, submitted: &str, cookie_name: &str) -> bool {
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    match auth::cookie_value(cookie, cookie_name) {
        Some(expected) if !expected.is_empty() => auth::const_eq(&expected, submitted),
        _ => false,
    }
}

pub fn csrf_failure() -> Response {
    html(
        StatusCode::BAD_REQUEST,
        view::notice(
            "Formular abgelaufen",
            "Formular abgelaufen",
            "Das Formular ist abgelaufen oder stammt nicht von dieser Seite. Bitte neu laden.",
            "/login",
            "Neu laden",
        ),
    )
}

/// The session is valid but the account must not perform this action.
pub fn forbidden() -> Response {
    html(
        StatusCode::FORBIDDEN,
        view::notice(
            "Keine Berechtigung",
            "Keine Berechtigung",
            "Dieses Konto darf die Aktion nicht ausführen. Wende dich an einen Administrator.",
            "/",
            "Zum Dashboard",
        ),
    )
}

/// Plain-text answer for machine callers (the Git webhook).
///
/// No HTML, no CSP: forges only look at the status code and a short message,
/// and a `text/plain` body makes a misconfigured browser visit readable.
pub fn plain(status: StatusCode, body: &str) -> Response {
    let mut response = (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        body.to_string(),
    )
        .into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// JSON answer for the machine endpoints under `/api/`.
///
/// `no-store` for the same reason as [`html`] — an answer carries host names,
/// certificate subjects and timings — and `nosniff`, so a browser that was
/// talked into opening the URL cannot treat the body as a document. No CSP: a
/// JSON body is not a document that could run anything.
///
/// Serialising our own types cannot fail (no map with a non-string key, no
/// float), but the `Err` arm still answers in JSON: a client that receives an
/// HTML error page has to guess what happened, a client that receives
/// `{"error": …}` does not.
pub fn json<T: serde::Serialize>(status: StatusCode, body: &T) -> Response {
    let bytes = match serde_json::to_vec(body) {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::error!(error = %err, "cannot serialise a JSON answer");
            br#"{"error":"Antwort nicht serialisierbar"}"#.to_vec()
        }
    };
    let mut response =
        (status, [(header::CONTENT_TYPE, "application/json")], bytes).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// The one shape every `/api/` refusal has: a status code and a sentence.
///
/// Used by the handlers and by both middlewares, so an API client never has to
/// parse a login page to learn that its address is filtered or its admin still
/// owes the second factor.
pub fn api_error(status: StatusCode, message: &str) -> Response {
    json(status, &serde_json::json!({ "error": message }))
}

/// Attachment download: a body the browser must save, not render.
///
/// `no-store` keeps a copy of the log out of the disk cache, `nosniff` stops a
/// browser from re-interpreting the body as HTML, and the CSP of [`html`] is
/// pointless here (a CSV is not a document). The filename is built by the
/// caller from constants — no user input reaches the header.
pub fn attachment(body: String, content_type: &'static str, filename: &str) -> Response {
    let mut response =
        (StatusCode::OK, [(header::CONTENT_TYPE, content_type)], body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

/// Attachment download with a binary body.
///
/// [`attachment`] takes a `String`, which is right for the CSV export; a file
/// out of a release is arbitrary bytes. Everything else is the same, and the
/// caller is responsible for a `filename` without quotes or non-ASCII — a value
/// from the filesystem would otherwise be able to break the header.
pub fn download(bytes: Vec<u8>, content_type: &'static str, filename: &str) -> Response {
    let mut response = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, content_type)],
        bytes,
    )
        .into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

/// The one picture of the panel: the mascot in the sidebar header.
///
/// Unlike every page this may be cached — the bytes come from the binary and
/// change only with a new build, so `max-age=86400` saves a request per page
/// view. `private` keeps a shared proxy from handing the picture to a browser
/// that is not signed in to this panel; see `docs/SECURITY.md` for why this is
/// the single exception to `no-store`.
pub fn image(bytes: &'static [u8], content_type: &'static str) -> Response {
    let mut response = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, content_type)],
        bytes,
    )
        .into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=86400"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

pub fn internal_error(err: &anyhow::Error) -> Response {
    tracing::error!(error = %err, "request failed");
    html(
        StatusCode::INTERNAL_SERVER_ERROR,
        view::notice(
            "Interner Fehler",
            "Interner Fehler",
            "Der Vorgang ist fehlgeschlagen. Details stehen im Log von panel-web.",
            "/",
            "Zum Dashboard",
        ),
    )
}

pub fn not_found() -> Response {
    html(
        StatusCode::NOT_FOUND,
        view::notice(
            "Nicht gefunden",
            "Seite nicht gefunden",
            "Diese Adresse kennt das Panel nicht.",
            "/",
            "Zum Dashboard",
        ),
    )
}
