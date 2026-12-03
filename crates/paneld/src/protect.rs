//! `Request::Protect*`: HTTP Basic protection for a site.
//!
//! All rules — realm checks, password length, the bcrypt hash, the atomic write
//! and the reload with rollback — live in `panel_system::protect`. This module
//! only maps the wire types, so a second client cannot get a weaker policy.
//!
//! Every mutation answers with the full state: the page renders from the answer
//! instead of from its own optimistic guess.

use panel_core::Slug;
use panel_ipc::{ProtectReport as WireReport, Response, RpcError};
use panel_system::{Layout, ProtectReport, ProtectState, Protector};

fn parse_slug(raw: &str) -> Result<Slug, RpcError> {
    Slug::parse(raw).map_err(|err| RpcError::from_validation(&err))
}

/// The daemon created the site directory; a stale client gets a clear answer.
fn known_site(layout: &Layout, slug: &Slug) -> Result<(), RpcError> {
    if layout.site_root(slug).is_dir() {
        Ok(())
    } else {
        Err(RpcError::new(
            "not_found",
            format!("site `{slug}` does not exist"),
        ))
    }
}

fn wire(slug: &Slug, state: ProtectState, reloaded: bool) -> WireReport {
    WireReport {
        slug: slug.to_string(),
        enabled: state.enabled,
        realm: state.realm,
        users: state.users,
        reloaded,
    }
}

fn failed(err: panel_system::SystemError) -> Response {
    Response::Error(RpcError::new(crate::error_code(&err), err.to_string()))
}

fn done(slug: &Slug, report: ProtectReport) -> Response {
    Response::Protect(wire(slug, report.state, report.reloaded))
}

/// Read-only: works for a site without an active protection and without files.
pub fn status(protector: &Protector, raw_slug: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    match protector.status(&slug) {
        // A stored state never triggers a reload, so `reloaded` stays false.
        Ok(state) => Response::Protect(wire(&slug, state, false)),
        Err(err) => failed(err),
    }
}

pub fn enable(protector: &Protector, raw_slug: &str, realm: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    if let Err(err) = known_site(protector.layout(), &slug) {
        return Response::Error(err);
    }
    match protector.enable(&slug, realm) {
        Ok(report) => done(&slug, report),
        Err(err) => failed(err),
    }
}

pub fn disable(protector: &Protector, raw_slug: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    if let Err(err) = known_site(protector.layout(), &slug) {
        return Response::Error(err);
    }
    match protector.disable(&slug) {
        Ok(report) => done(&slug, report),
        Err(err) => failed(err),
    }
}

pub fn add_user(protector: &Protector, raw_slug: &str, name: &str, password: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    if let Err(err) = known_site(protector.layout(), &slug) {
        return Response::Error(err);
    }
    match protector.add_user(&slug, name, password) {
        Ok(report) => done(&slug, report),
        Err(err) => failed(err),
    }
}

/// Removing the last user switches protection off (see `Protector::remove_user`).
pub fn remove_user(protector: &Protector, raw_slug: &str, name: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    if let Err(err) = known_site(protector.layout(), &slug) {
        return Response::Error(err);
    }
    match protector.remove_user(&slug, name) {
        Ok(report) => done(&slug, report),
        Err(err) => failed(err),
    }
}
