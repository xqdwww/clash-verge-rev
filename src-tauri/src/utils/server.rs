use super::resolve;
use crate::{
    cmd::is_port_in_use,
    config::{Config, DEFAULT_PAC, IVerge},
    module::lightweight,
    process::AsyncHandler,
    utils::window_manager::WindowManager,
};
use anyhow::{Result, bail};
use clash_verge_logging::{Type, logging, logging_error};
use once_cell::sync::OnceCell;
use parking_lot::Mutex;
use reqwest::ClientBuilder;
use serde::{Deserialize, Serialize};
use smartstring::alias::String;
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::time::Duration;
use subtle::ConstantTimeEq as _;
use tokio::sync::oneshot;
use warp::Filter as _;

const SOURCE_REFRESH_PORT_ENV: &str = "CLASH_VERGE_SOURCE_REFRESH_PORT";
const DEFAULT_SOURCE_REFRESH_PORT: u16 = 33332;

#[derive(serde::Deserialize, Debug)]
struct QueryParam {
    param: String,
}

// 关闭 embedded server 的信号发送端
static SHUTDOWN_SENDER: OnceCell<Mutex<Option<oneshot::Sender<()>>>> = OnceCell::new();

struct SourceRefreshAdapterState {
    token: std::string::String,
    seen_nonces: Mutex<HashSet<std::string::String>>,
}

static SOURCE_REFRESH_ADAPTER: OnceCell<SourceRefreshAdapterState> = OnceCell::new();

fn source_refresh_port_from(value: Option<&str>) -> Result<u16> {
    let port = match value {
        Some(value) => value.parse::<u16>()?,
        None => DEFAULT_SOURCE_REFRESH_PORT,
    };
    if port < 1024 || port == IVerge::get_singleton_port() {
        bail!("invalid source refresh port");
    }
    Ok(port)
}

fn embedded_server_port() -> Result<u16> {
    if resolve::is_source_refresh_mode() {
        return source_refresh_port_from(std::env::var(SOURCE_REFRESH_PORT_ENV).ok().as_deref());
    }
    Ok(IVerge::get_singleton_port())
}

#[derive(Deserialize)]
struct SourceRefreshRequest {
    profile_uid: std::string::String,
    expected_profile_identity: std::string::String,
    request_nonce: std::string::String,
}

#[derive(Deserialize)]
struct SourceRefreshControlRequest {
    request_nonce: std::string::String,
}

#[derive(Serialize)]
struct AdapterStatusResponse {
    outcome: &'static str,
    request_nonce: Option<std::string::String>,
}

fn source_refresh_token_path() -> Result<std::path::PathBuf> {
    Ok(crate::utils::dirs::app_home_dir()?.join(".source-refresh-adapter-token"))
}

fn encode_hex(bytes: &[u8]) -> std::string::String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn initialize_source_refresh_adapter() -> Result<()> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes)?;
    let token = encode_hex(&bytes);
    let path = source_refresh_token_path()?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&path)?;
    file.write_all(token.as_bytes())?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    SOURCE_REFRESH_ADAPTER
        .set(SourceRefreshAdapterState {
            token,
            seen_nonces: Mutex::new(HashSet::new()),
        })
        .map_err(|_| anyhow::anyhow!("source refresh adapter already initialized"))
}

fn authorize_source_refresh(header: Option<std::string::String>) -> bool {
    let Some(state) = SOURCE_REFRESH_ADAPTER.get() else {
        return false;
    };
    token_matches(&state.token, header.as_deref())
}

fn token_matches(expected: &str, header: Option<&str>) -> bool {
    let Some(value) = header.and_then(|value| value.strip_prefix("Bearer ")) else {
        return false;
    };
    bool::from(value.as_bytes().ct_eq(expected.as_bytes()))
}

fn valid_nonce(nonce: &str) -> bool {
    (16..=128).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

fn accept_nonce(nonce: &str) -> bool {
    if !valid_nonce(nonce) {
        return false;
    }
    let Some(state) = SOURCE_REFRESH_ADAPTER.get() else {
        return false;
    };
    let mut seen = state.seen_nonces.lock();
    if seen.len() >= 1024 {
        return false;
    }
    seen.insert(nonce.to_owned())
}

#[cfg(test)]
mod source_refresh_tests {
    use super::*;

    #[test]
    fn bearer_auth_is_exact() {
        assert!(token_matches("secret", Some("Bearer secret")));
        assert!(!token_matches("secret", Some("Bearer secret2")));
        assert!(!token_matches("secret", Some("secret")));
        assert!(!token_matches("secret", None));
    }

    #[test]
    fn nonce_syntax_is_bounded() {
        assert!(valid_nonce("0123456789abcdef"));
        assert!(valid_nonce("abcDEF0123456789-_"));
        assert!(!valid_nonce("short"));
        assert!(!valid_nonce("0123456789abcde!"));
        assert!(!valid_nonce(&"a".repeat(129)));
    }

    #[test]
    fn source_refresh_port_is_dedicated_and_validated() {
        assert_eq!(source_refresh_port_from(None).unwrap(), 33332);
        assert_eq!(source_refresh_port_from(Some("34001")).unwrap(), 34001);
        assert!(source_refresh_port_from(Some("33331")).is_err());
        assert!(source_refresh_port_from(Some("80")).is_err());
        assert!(source_refresh_port_from(Some("invalid")).is_err());
    }
}

fn remove_source_refresh_token() {
    if let Ok(path) = source_refresh_token_path() {
        let _ = std::fs::remove_file(path);
    }
}

/// check whether there is already exists
pub async fn check_singleton() -> Result<()> {
    let port = embedded_server_port()?;
    if is_port_in_use(port) {
        let client = ClientBuilder::new().timeout(Duration::from_millis(500)).build()?;
        // 需要确保 Send
        #[allow(clippy::needless_collect)]
        let argvs: Vec<std::string::String> = std::env::args().collect();
        if argvs.len() > 1 {
            #[cfg(not(target_os = "macos"))]
            {
                let param = argvs[1].as_str();
                if param.starts_with("clash:") {
                    client
                        .get(format!("http://127.0.0.1:{port}/commands/scheme?param={param}"))
                        .send()
                        .await?;
                }
            }
        } else {
            client
                .get(format!("http://127.0.0.1:{port}/commands/visible"))
                .send()
                .await?;
        }
        logging!(error, Type::Window, "failed to setup singleton listen server");
        bail!("app exists");
    }
    Ok(())
}

/// The embed server only be used to implement singleton process
/// maybe it can be used as pac server later
pub fn embed_server() {
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    #[allow(clippy::expect_used)]
    SHUTDOWN_SENDER
        .set(Mutex::new(Some(shutdown_tx)))
        .expect("failed to set shutdown signal for embedded server");
    let port = match embedded_server_port() {
        Ok(port) => port,
        Err(error) => {
            logging!(error, Type::Window, "invalid embedded server port: {error}");
            return;
        }
    };

    let visible = warp::path!("commands" / "visible").and_then(|| async {
        logging!(info, Type::Window, "检测到从单例模式恢复应用窗口");
        if !lightweight::exit_lightweight_mode().await {
            WindowManager::show_main_window().await;
        } else {
            logging!(error, Type::Window, "轻量模式退出失败，无法恢复应用窗口");
        };
        Ok::<_, warp::Rejection>(warp::reply::with_status::<std::string::String>(
            "ok".to_string(),
            warp::http::StatusCode::OK,
        ))
    });

    let pac = warp::path!("commands" / "pac").and_then(|| async move {
        let verge_config = Config::verge().await;
        let clash_config = Config::clash().await;

        let verge_data = verge_config.data_arc();
        let clash_data = clash_config.data_arc();

        let pac_content = verge_data.pac_file_content.as_deref().unwrap_or(DEFAULT_PAC);

        let pac_port = verge_data
            .verge_mixed_port
            .unwrap_or_else(|| clash_data.get_mixed_port());
        let processed_content = pac_content.replace("%mixed-port%", &format!("{pac_port}"));
        Ok::<_, warp::Rejection>(
            warp::http::Response::builder()
                .header("Content-Type", "application/x-ns-proxy-autoconfig")
                .body(processed_content)
                .unwrap_or_default(),
        )
    });

    // Use map instead of and_then to avoid Send issues
    let scheme = warp::path!("commands" / "scheme")
        .and(warp::query::<QueryParam>())
        .and_then(|query: QueryParam| async move {
            AsyncHandler::spawn(|| async move {
                logging_error!(Type::Setup, resolve::resolve_scheme(&query.param).await);
            });
            Ok::<_, warp::Rejection>(warp::reply::with_status::<std::string::String>(
                "ok".to_string(),
                warp::http::StatusCode::OK,
            ))
        });

    let commands = visible.or(scheme).or(pac);

    if resolve::is_source_refresh_mode() {
        if let Err(error) = initialize_source_refresh_adapter() {
            logging!(
                error,
                Type::Window,
                "source refresh adapter initialization failed: {error}"
            );
            return;
        }
        let auth = warp::header::optional::<std::string::String>("authorization");
        let ready = warp::path!("commands" / "source-refresh-ready")
            .and(warp::get())
            .and(auth.clone())
            .map(|header| {
                let authorized = authorize_source_refresh(header);
                let ready = resolve::is_resolve_done();
                let outcome = if !authorized {
                    "FAIL_AUTH"
                } else if ready {
                    "READY"
                } else {
                    "STARTING"
                };
                let status = if authorized && ready {
                    warp::http::StatusCode::OK
                } else if authorized {
                    warp::http::StatusCode::SERVICE_UNAVAILABLE
                } else {
                    warp::http::StatusCode::UNAUTHORIZED
                };
                warp::reply::with_status(
                    warp::reply::json(&AdapterStatusResponse {
                        outcome,
                        request_nonce: None,
                    }),
                    status,
                )
            });
        let update = warp::path!("commands" / "update-profile-source")
            .and(warp::post())
            .and(auth.clone())
            .and(warp::body::json::<SourceRefreshRequest>())
            .and_then(|header, request: SourceRefreshRequest| async move {
                if !authorize_source_refresh(header) {
                    return Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&AdapterStatusResponse {
                            outcome: "FAIL_AUTH",
                            request_nonce: Some(request.request_nonce),
                        }),
                        warp::http::StatusCode::UNAUTHORIZED,
                    ));
                }
                if !accept_nonce(&request.request_nonce) {
                    return Ok(warp::reply::with_status(
                        warp::reply::json(&AdapterStatusResponse {
                            outcome: "FAIL_NONCE_REPLAY",
                            request_nonce: Some(request.request_nonce),
                        }),
                        warp::http::StatusCode::CONFLICT,
                    ));
                }
                let response = crate::feat::refresh_profile_source_only(
                    &request.profile_uid,
                    &request.expected_profile_identity,
                    request.request_nonce,
                )
                .await;
                let success = response.outcome.starts_with("SUCCESS_");
                Ok(warp::reply::with_status(
                    warp::reply::json(&response),
                    if success {
                        warp::http::StatusCode::OK
                    } else {
                        warp::http::StatusCode::BAD_REQUEST
                    },
                ))
            });
        let shutdown = warp::path!("commands" / "source-refresh-shutdown")
            .and(warp::post())
            .and(auth)
            .and(warp::body::json::<SourceRefreshControlRequest>())
            .and_then(|header, request: SourceRefreshControlRequest| async move {
                if !authorize_source_refresh(header) {
                    return Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&AdapterStatusResponse {
                            outcome: "FAIL_AUTH",
                            request_nonce: Some(request.request_nonce),
                        }),
                        warp::http::StatusCode::UNAUTHORIZED,
                    ));
                }
                if !accept_nonce(&request.request_nonce) {
                    return Ok(warp::reply::with_status(
                        warp::reply::json(&AdapterStatusResponse {
                            outcome: "FAIL_NONCE_REPLAY",
                            request_nonce: Some(request.request_nonce),
                        }),
                        warp::http::StatusCode::CONFLICT,
                    ));
                }
                remove_source_refresh_token();
                let nonce = request.request_nonce;
                crate::process::AsyncHandler::spawn(|| async move {
                    tokio::task::yield_now().await;
                    crate::core::handle::Handle::app_handle().exit(0);
                });
                Ok(warp::reply::with_status(
                    warp::reply::json(&AdapterStatusResponse {
                        outcome: "SHUTTING_DOWN",
                        request_nonce: Some(nonce),
                    }),
                    warp::http::StatusCode::OK,
                ))
            });
        let commands = ready.or(update).or(shutdown);
        AsyncHandler::spawn(move || async move {
            warp::serve(commands)
                .bind(([127, 0, 0, 1], port))
                .await
                .graceful(async {
                    shutdown_rx.await.ok();
                })
                .run()
                .await;
        });
        return;
    }

    AsyncHandler::spawn(move || async move {
        warp::serve(commands)
            .bind(([127, 0, 0, 1], port))
            .await
            .graceful(async {
                shutdown_rx.await.ok();
            })
            .run()
            .await;
    });
}

pub fn shutdown_embedded_server() {
    logging!(info, Type::Window, "shutting down embedded server");
    if let Some(sender) = SHUTDOWN_SENDER.get()
        && let Some(sender) = sender.lock().take()
    {
        sender.send(()).ok();
    }
}
