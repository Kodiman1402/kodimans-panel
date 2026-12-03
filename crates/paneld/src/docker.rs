//! Containers of the host: the daemon side of `Request::Docker*`.
//!
//! The installer checks the id, the allowlist and that the container still
//! exists; this layer maps the report onto the wire format and refuses
//! `reload`, which a container does not have.

use panel_ipc::{
    DockerContainerReport, DockerDiskReport, DockerImageReport, DockerJobReport,
    DockerNetworkReport, DockerReport, DockerStackReport, DockerTemplateReport, DockerVolumeReport,
    Response, RpcError, ServiceAction, StackVerb, TemplateSource,
};
use panel_system::{Docker, DockerAction, DockerStackAction};

fn job(job: &panel_system::DockerJob) -> DockerJobReport {
    DockerJobReport {
        unit: job.unit.clone(),
        label: job.label.clone(),
        active_state: job.active_state.clone(),
        log: job.log.clone(),
    }
}

fn report(docker: &Docker) -> DockerReport {
    let report = docker.report();
    DockerReport {
        available: report.available,
        note: report.note.clone(),
        allowed_prefixes: report.allowed_prefixes.clone(),
        templates: report
            .templates
            .iter()
            .map(|template| DockerTemplateReport {
                name: template.name.trim().to_string(),
                image: template.image.clone(),
                tag: template.tag.clone(),
                ports: template.ports.clone(),
                volumes: template.volumes.clone(),
                env: template.env.clone(),
                source: TemplateSource::Panel,
                title: String::new(),
                summary: String::new(),
            })
            .collect(),
        // The catalog is code, but it lands on the wire in the same shape as a
        // configured template: the page renders one kind of card and posts one
        // kind of form, and `create` takes one path for both.
        catalog: report
            .catalog
            .iter()
            .map(|app| {
                let template = app.template();
                DockerTemplateReport {
                    name: template.name,
                    image: template.image,
                    tag: template.tag,
                    ports: template.ports,
                    volumes: template.volumes,
                    env: template.env,
                    source: TemplateSource::Catalog,
                    title: app.title.to_string(),
                    summary: app.summary.to_string(),
                }
            })
            .collect(),
        containers: report
            .containers
            .iter()
            .map(|container| DockerContainerReport {
                id: container.id.clone(),
                name: container.name.clone(),
                image: container.image.clone(),
                state: container.state.clone(),
                status: container.status.clone(),
                ports: container.ports.clone(),
                actionable: report.may_act(&container.name),
                cpu: container.cpu.clone(),
                mem: container.mem.clone(),
            })
            .collect(),
        images: report
            .images
            .iter()
            .map(|image| DockerImageReport {
                id: image.id.clone(),
                repository: image.repository.clone(),
                tag: image.tag.clone(),
                size: image.size.clone(),
                created: image.created.clone(),
            })
            .collect(),
        stacks: report
            .stacks
            .iter()
            .map(|stack| DockerStackReport {
                name: stack.name.clone(),
                services: stack.services as u32,
                file: stack.file.display().to_string(),
                written: stack.written,
                yaml: stack.yaml.clone(),
                containers: stack.containers as u32,
                running: stack.running as u32,
                job: stack.job.as_ref().map(job),
            })
            .collect(),
        compose_available: report.compose_available,
        compose_note: report.compose_note.clone(),
        pull: report.pull.as_ref().map(job),
        volumes: report
            .volumes
            .iter()
            .map(|volume| DockerVolumeReport {
                name: volume.name.clone(),
                driver: volume.driver.clone(),
                mountpoint: volume.mountpoint.clone(),
            })
            .collect(),
        networks: report
            .networks
            .iter()
            .map(|network| DockerNetworkReport {
                name: network.name.clone(),
                driver: network.driver.clone(),
                scope: network.scope.clone(),
            })
            .collect(),
        disk: report
            .disk
            .iter()
            .map(|row| DockerDiskReport {
                kind: row.kind.clone(),
                total: row.total,
                active: row.active,
                size: row.size.clone(),
                reclaimable: row.reclaimable.clone(),
                percent: row.percent,
            })
            .collect(),
        inventory_note: report.inventory_note.clone(),
    }
}

fn error(err: &panel_system::SystemError) -> RpcError {
    let code = match err {
        panel_system::SystemError::Invalid(_) => "validation",
        panel_system::SystemError::Command { .. } => "docker",
        _ => "internal",
    };
    RpcError::new(code, err.to_string())
}

/// `Request::DockerStatus`
pub fn status(docker: &Docker) -> Response {
    Response::Docker(report(docker))
}

/// `Request::DockerLogs`
pub fn logs(docker: &Docker, id: &str, lines: u32) -> Response {
    match docker.logs(id, lines) {
        Ok(lines) => Response::DockerLogs { lines },
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::DockerAction`
pub fn act(docker: &Docker, id: &str, verb: ServiceAction) -> Response {
    let action = match verb {
        ServiceAction::Start => DockerAction::Start,
        ServiceAction::Stop => DockerAction::Stop,
        ServiceAction::Restart => DockerAction::Restart,
        ServiceAction::Reload => {
            return Response::Error(RpcError::new(
                "validation",
                "ein Container wird gestartet, gestoppt oder neu gestartet, nicht neu geladen",
            ))
        }
    };
    match docker.act(id, action) {
        Ok(_) => Response::Docker(report(docker)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::DockerCreate`
pub fn create(docker: &Docker, template: &str, name: &str, tag: &str) -> Response {
    match docker.create(template, name, tag) {
        Ok(_) => Response::Docker(report(docker)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::DockerRemove`
///
/// The installer refuses a running container: `rm` is only offered without
/// `--force`, so stopping it is a separate, visible step.
pub fn remove(docker: &Docker, id: &str) -> Response {
    match docker.act(id, DockerAction::Remove) {
        Ok(_) => Response::Docker(report(docker)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::DockerImagePull`
///
/// The pull runs in its own unit; the answer is the fresh report plus the job
/// card in it.
pub fn image_pull(docker: &Docker, reference: &str) -> Response {
    match docker.pull(reference) {
        Ok(_) => Response::Docker(report(docker)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::DockerImageRemove`
pub fn image_remove(docker: &Docker, reference: &str) -> Response {
    match docker.remove_image(reference) {
        Ok(_) => Response::Docker(report(docker)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::DockerStackAction`
pub fn stack_act(docker: &Docker, name: &str, verb: StackVerb) -> Response {
    let action = match verb {
        StackVerb::Up => DockerStackAction::Up,
        StackVerb::Down => DockerStackAction::Down,
        StackVerb::Restart => DockerStackAction::Restart,
    };
    match docker.stack_act(name, action) {
        Ok(_) => Response::Docker(report(docker)),
        Err(err) => Response::Error(error(&err)),
    }
}
