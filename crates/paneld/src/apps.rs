//! The packaged helper accepts a fixed app and structured settings on stdin.
//! Never send credentials via command arguments, process logs or status fields.
use panel_ipc::{protocol::AppSettings, Response, RpcError};
use panel_system::{Config, ProfileKind};
use std::io::Write;
use std::process::{Command, Stdio};

pub enum Action<'a> {
    Status,
    Install(&'a AppSettings),
    Approve(&'a str),
}

fn refuse(message: &str) -> Response {
    Response::Error(RpcError::new("app", message))
}

pub fn run(config: &Config, app: &str, action: Action<'_>) -> Response {
    tokio::task::block_in_place(|| invoke(config, app, action))
}

fn invoke(config: &Config, app: &str, action: Action<'_>) -> Response {
    if !matches!(app, "dockhand" | "hermes" | "openclaw") {
        return refuse("Unbekannte Anwendung.");
    }
    if config.profile != ProfileKind::Production {
        return refuse("Die App-Einrichtung benötigt das Linux-Produktionsprofil.");
    }
    let prefix = config
        .docker_allowed_prefixes
        .first()
        .map_or("", String::as_str);
    if prefix.is_empty() || !panel_system::docker::valid_name(prefix) || prefix.len() > 64 {
        return refuse("Docker ist schreibgeschützt. Richte in panel.toml ein gültiges docker_allowed_prefixes ein.");
    }
    let (verb, data) = match action {
        Action::Status => ("status", Ok(Vec::new())),
        Action::Install(settings) => ("install", serde_json::to_vec(settings)),
        Action::Approve(id) => ("approve", serde_json::to_vec(id)),
    };
    let Ok(data) = data else {
        return refuse("Formular konnte nicht verarbeitet werden.");
    };
    if data.len() > 16384 {
        return refuse("Die Eingabe ist zu lang.");
    }
    let failed =
        || refuse("Die App-Verwaltung ist nicht verfügbar. Prüfe das Panel-Paket und Python 3.");
    let Ok(mut child) = Command::new("/usr/bin/python3")
        .args([
            "-I",
            "-B",
            "/usr/lib/kodimans-panel/apps/manager.py",
            verb,
            app,
            prefix,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return failed();
    };
    let sent = child
        .stdin
        .take()
        .is_some_and(|mut pipe| pipe.write_all(&data).is_ok());
    let Ok(out) = child.wait_with_output() else {
        return failed();
    };
    if !sent || out.stdout.len() > 32768 {
        return failed();
    }
    if !out.status.success() {
        return match serde_json::from_slice::<String>(&out.stdout) {
            Ok(message) => refuse(&message),
            Err(_) => failed(),
        };
    }
    match serde_json::from_slice(&out.stdout) {
        Ok(report) => Response::AppStatus(report),
        Err(_) => failed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn app_ipc_does_not_log_credentials() {
        let req = panel_ipc::Request::AppInstall(Box::new(AppSettings {
            app: "hermes".into(),
            password: "example-secret".into(),
            api_key: "example-secret".into(),
            telegram_token: "example-secret".into(),
            ..Default::default()
        }));
        let bytes = serde_json::to_vec(&req).unwrap();
        assert_eq!(req, serde_json::from_slice(&bytes).unwrap());
        assert!(!format!("{req:?}").contains("example-secret"));
    }
}
