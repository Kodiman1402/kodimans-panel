//! `Request::SshStatus` / `Request::SshSave`: the host's SSH settings.
//!
//! The daemon is the only process that may write `<sshd_dir>/kodimans-ssh.conf`
//! and ask `sshd` about it. The web layer renders what this module answers; it
//! never builds the file. See [`panel_system::ssh`] for the order (write, test,
//! reload, roll back).

use panel_ipc::{Response, RpcError, SshKeyReport, SshReport, SshSettingsReport};
use panel_system::ssh::{Settings, Ssh};

use crate::DaemonState;

/// Read the current state.
pub fn status(state: &DaemonState) -> Response {
    let ssh = Ssh::new(&state.config);
    match report(&ssh, false) {
        Ok(report) => Response::Ssh(report),
        Err(err) => Response::Error(RpcError::new(crate::error_code(&err), err.to_string())),
    }
}

/// Write the four settings and reload sshd.
///
/// The numbers arrive as typed; the daemon validates them again even though the
/// form did — a hand-written IPC frame is exactly the input that matters here.
pub fn save(
    state: &DaemonState,
    port: u16,
    password_auth: bool,
    root_login: bool,
    max_auth_tries: u8,
) -> Response {
    let settings = Settings {
        port,
        password_auth,
        root_login,
        max_auth_tries,
    };
    let ssh = Ssh::new(&state.config);

    match ssh.save(&settings) {
        Ok(result) => match report(&ssh, result.reloaded) {
            Ok(mut report) => {
                if !result.reloaded && result.changed && ssh.available() {
                    report.note = Some(
                        "Die Datei wurde geschrieben, aber der Dienst konnte nicht neu geladen \
                         werden (kein systemd oder kein `ssh`/`sshd`-Unit)."
                            .to_string(),
                    );
                }
                Response::Ssh(report)
            }
            Err(err) => Response::Error(RpcError::new(crate::error_code(&err), err.to_string())),
        },
        Err(err) => Response::Error(RpcError::new(crate::error_code(&err), err.to_string())),
    }
}

/// The answer both requests return.
fn report(ssh: &Ssh, reloaded: bool) -> panel_system::Result<SshReport> {
    let settings = ssh.load()?;
    let available = ssh.available();

    Ok(SshReport {
        available,
        fragment: ssh.fragment().display().to_string(),
        managed: settings.is_some(),
        settings: settings.map(setting),
        effective: ssh.effective().map(setting),
        keys: ssh
            .authorized_keys()
            .into_iter()
            .map(|key| SshKeyReport {
                key_type: key.key_type,
                comment: key.comment,
            })
            .collect(),
        reloaded,
        note: if available {
            None
        } else {
            Some(
                "Auf diesem Host ist kein `sshd` installiert. Die Datei wird geschrieben, aber \
                 nicht geprüft und nicht geladen."
                    .to_string(),
            )
        },
    })
}

fn setting(settings: Settings) -> SshSettingsReport {
    SshSettingsReport {
        port: settings.port,
        password_auth: settings.password_auth,
        root_login: settings.root_login,
        max_auth_tries: settings.max_auth_tries,
    }
}
