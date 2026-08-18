use crate::{
    cmd,
    config::{Config, PrfItem, PrfOption, profiles::profiles_draft_update_item_safe},
    core::{CoreManager, handle, tray, validate::ValidationOutcome},
    utils::help::{mask_err, mask_url},
};
use anyhow::{Result, bail};
use clash_verge_logging::{Type, logging, logging_error};
use serde::Serialize;
use serde_yaml_ng::{Mapping, Value};
use sha2::{Digest as _, Sha256};
use smartstring::alias::String;
use tauri::Emitter as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SourceDownloadPath {
    Direct,
    ClashProxy,
    SystemProxy,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceRefreshResponse {
    pub outcome: &'static str,
    pub profile_identity: Option<std::string::String>,
    pub source_identity_verified: bool,
    pub content_hash_before: Option<std::string::String>,
    pub content_hash_after: Option<std::string::String>,
    pub parsed_node_count_before: Option<usize>,
    pub parsed_node_count_after: Option<usize>,
    pub download_path_used: Option<SourceDownloadPath>,
    pub enhanced_snapshot_path: Option<std::path::PathBuf>,
    pub enhanced_snapshot_hash: Option<std::string::String>,
    pub enhanced_snapshot_node_count: Option<usize>,
    pub started_at: std::string::String,
    pub completed_at: std::string::String,
    pub request_nonce: std::string::String,
}

fn hex_digest(parts: &[&[u8]]) -> std::string::String {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part);
    }
    digest.finalize().iter().map(|byte| format!("{byte:02x}")).collect()
}

fn source_identity(uid: &str, url: &str) -> std::string::String {
    hex_digest(&[uid.as_bytes(), b"\0", url.as_bytes()])
}

fn profile_node_count(data: &str) -> Result<usize> {
    let mapping = serde_yaml_ng::from_str::<Mapping>(data)?;
    let proxies = mapping
        .get(Value::String("proxies".into()))
        .and_then(Value::as_sequence)
        .map_or(0, Vec::len);
    if proxies == 0 {
        bail!("empty profile node set");
    }
    Ok(proxies)
}

fn is_parse_error(message: &str) -> bool {
    message.contains("invalid yaml") || message.contains("does not contain `proxies`")
}

fn is_timeout_error(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("timeout") || message.contains("timed out") || message.contains("longer than")
}

fn source_refresh_failure(
    outcome: &'static str,
    identity: Option<std::string::String>,
    verified: bool,
    started_at: &str,
    request_nonce: std::string::String,
) -> SourceRefreshResponse {
    SourceRefreshResponse {
        outcome,
        profile_identity: identity,
        source_identity_verified: verified,
        content_hash_before: None,
        content_hash_after: None,
        parsed_node_count_before: None,
        parsed_node_count_after: None,
        download_path_used: None,
        enhanced_snapshot_path: None,
        enhanced_snapshot_hash: None,
        enhanced_snapshot_node_count: None,
        started_at: started_at.to_owned(),
        completed_at: chrono::Local::now().to_rfc3339(),
        request_nonce,
    }
}

async fn source_files_unchanged(
    profile_path: &std::path::Path,
    profile_data: &[u8],
    profiles_path: &std::path::Path,
    profiles_data: &[u8],
) -> bool {
    let current_profile = tokio::fs::read(profile_path).await;
    let current_profiles = tokio::fs::read(profiles_path).await;
    matches!(current_profile, Ok(data) if data == profile_data)
        && matches!(current_profiles, Ok(data) if data == profiles_data)
}

async fn restore_source_files(
    profile_path: &std::path::Path,
    profile_data: &[u8],
    profiles_path: &std::path::Path,
    profiles_data: &[u8],
) {
    let _ = tokio::fs::write(profile_path, profile_data).await;
    let _ = tokio::fs::write(profiles_path, profiles_data).await;
    Config::profiles().await.discard();
    Config::runtime().await.discard();
}

async fn create_enhanced_source_snapshot(
    request_nonce: &str,
) -> Result<(std::path::PathBuf, std::string::String, usize)> {
    Config::generate().await?;
    let runtime = Config::runtime().await;
    let config = runtime
        .latest_arc()
        .config
        .clone()
        .ok_or_else(|| anyhow::anyhow!("enhanced source snapshot is unavailable"))?;
    let node_count = config.get("proxies").and_then(Value::as_sequence).map_or(0, Vec::len);
    if node_count == 0 {
        bail!("enhanced source snapshot contains no proxies");
    }
    let data = serde_yaml_ng::to_string(&config)?;
    let hash = hex_digest(&[data.as_bytes()]);
    let path = crate::utils::dirs::app_home_dir()?.join(format!(".source-refresh-snapshot-{request_nonce}.yaml"));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    use std::io::Write as _;
    file.write_all(data.as_bytes())?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok((path, hash, node_count))
}

async fn download_profile_source(
    url: &String,
    option: Option<&PrfOption>,
) -> std::result::Result<(PrfItem, SourceDownloadPath), &'static str> {
    let attempts = source_download_attempts();
    let mut all_timeouts = true;
    for (path, self_proxy, with_proxy) in attempts {
        let override_option = PrfOption {
            self_proxy: Some(self_proxy),
            with_proxy: Some(with_proxy),
            ..PrfOption::default()
        };
        let merged = PrfOption::merge(option, Some(&override_option));
        match PrfItem::from_url(url, None, None, merged.as_ref()).await {
            Ok(item) => return Ok((item, path)),
            Err(error) => {
                let message = error.to_string();
                if is_parse_error(&message) {
                    return Err("FAIL_PARSE");
                }
                all_timeouts &= is_timeout_error(&message);
            }
        }
    }
    Err(if all_timeouts {
        "FAIL_TIMEOUT"
    } else {
        "FAIL_DOWNLOAD_ALL_PATHS"
    })
}

fn source_download_attempts() -> [(SourceDownloadPath, bool, bool); 3] {
    [
        (SourceDownloadPath::Direct, false, false),
        (SourceDownloadPath::ClashProxy, true, false),
        (SourceDownloadPath::SystemProxy, false, true),
    ]
}

/// Refresh one existing remote profile without changing the active profile or core runtime.
pub async fn refresh_profile_source_only(
    uid: &str,
    expected_profile_identity: &str,
    request_nonce: std::string::String,
) -> SourceRefreshResponse {
    let started_at = chrono::Local::now().to_rfc3339();
    let uid = String::from(uid);
    let (url, option, file) = {
        let profiles = Config::profiles().await;
        let profiles = profiles.latest_arc();
        let item = match profiles.get_item(&uid) {
            Ok(item) => item,
            Err(_) => {
                return source_refresh_failure("FAIL_PROFILE_NOT_FOUND", None, false, &started_at, request_nonce);
            }
        };
        if item.itype.as_deref() != Some("remote") || item.url.is_none() || item.file.is_none() {
            return source_refresh_failure("FAIL_SOURCE_IDENTITY", None, false, &started_at, request_nonce);
        }
        (
            item.url.clone().unwrap_or_default(),
            item.option.clone(),
            item.file.clone().unwrap_or_default(),
        )
    };
    let identity = source_identity(uid.as_str(), url.as_str());
    let masked_identity = Some(identity[..16].to_owned());
    if expected_profile_identity != identity {
        return source_refresh_failure(
            "FAIL_SOURCE_IDENTITY",
            masked_identity,
            false,
            &started_at,
            request_nonce,
        );
    }

    let profile_path = match crate::utils::dirs::app_profiles_dir() {
        Ok(path) => path.join(file.as_str()),
        Err(_) => {
            return source_refresh_failure("FAIL_SAVE", masked_identity, true, &started_at, request_nonce);
        }
    };
    let before_data = match tokio::fs::read_to_string(&profile_path).await {
        Ok(data) => data,
        Err(_) => {
            return source_refresh_failure("FAIL_SAVE", masked_identity, true, &started_at, request_nonce);
        }
    };
    let profiles_path = match crate::utils::dirs::profiles_path() {
        Ok(path) => path,
        Err(_) => {
            return source_refresh_failure("FAIL_SAVE", masked_identity, true, &started_at, request_nonce);
        }
    };
    let profiles_before = match tokio::fs::read(&profiles_path).await {
        Ok(data) => data,
        Err(_) => {
            return source_refresh_failure("FAIL_SAVE", masked_identity, true, &started_at, request_nonce);
        }
    };
    let before_count = match profile_node_count(&before_data) {
        Ok(count) => count,
        Err(_) => {
            return source_refresh_failure("FAIL_PARSE", masked_identity, true, &started_at, request_nonce);
        }
    };
    let before_hash = hex_digest(&[before_data.as_bytes()]);

    let (mut downloaded, download_path) = match download_profile_source(&url, option.as_ref()).await {
        Ok(result) => result,
        Err(outcome) => {
            return source_refresh_failure(outcome, masked_identity, true, &started_at, request_nonce);
        }
    };
    let downloaded_data = match downloaded.file_data.as_deref() {
        Some(data) => data,
        None => {
            return source_refresh_failure("FAIL_PARSE", masked_identity, true, &started_at, request_nonce);
        }
    };
    let after_count = match profile_node_count(downloaded_data) {
        Ok(count) => count,
        Err(_) => {
            return source_refresh_failure("FAIL_EMPTY_RESULT", masked_identity, true, &started_at, request_nonce);
        }
    };
    let expected_after_hash = hex_digest(&[downloaded_data.as_bytes()]);
    if !source_files_unchanged(&profile_path, before_data.as_bytes(), &profiles_path, &profiles_before).await {
        return source_refresh_failure(
            "FAIL_CONCURRENT_SOURCE_CHANGE",
            masked_identity,
            true,
            &started_at,
            request_nonce,
        );
    }
    if profiles_draft_update_item_safe(&uid, &mut downloaded).await.is_err() {
        restore_source_files(&profile_path, before_data.as_bytes(), &profiles_path, &profiles_before).await;
        return source_refresh_failure("FAIL_SAVE", masked_identity, true, &started_at, request_nonce);
    }
    let saved_data = match tokio::fs::read_to_string(&profile_path).await {
        Ok(data) => data,
        Err(_) => {
            restore_source_files(&profile_path, before_data.as_bytes(), &profiles_path, &profiles_before).await;
            return source_refresh_failure("FAIL_SAVE", masked_identity, true, &started_at, request_nonce);
        }
    };
    let after_hash = hex_digest(&[saved_data.as_bytes()]);
    if after_hash != expected_after_hash {
        restore_source_files(&profile_path, before_data.as_bytes(), &profiles_path, &profiles_before).await;
        return source_refresh_failure("FAIL_SAVE", masked_identity, true, &started_at, request_nonce);
    }
    let (snapshot_path, snapshot_hash, snapshot_node_count) =
        match create_enhanced_source_snapshot(&request_nonce).await {
            Ok(snapshot) => snapshot,
            Err(_) => {
                restore_source_files(&profile_path, before_data.as_bytes(), &profiles_path, &profiles_before).await;
                return source_refresh_failure("FAIL_PARSE", masked_identity, true, &started_at, request_nonce);
            }
        };
    SourceRefreshResponse {
        outcome: if before_hash == after_hash {
            "SUCCESS_NOT_MODIFIED"
        } else {
            "SUCCESS_CHANGED"
        },
        profile_identity: masked_identity,
        source_identity_verified: true,
        content_hash_before: Some(before_hash),
        content_hash_after: Some(after_hash),
        parsed_node_count_before: Some(before_count),
        parsed_node_count_after: Some(after_count),
        download_path_used: Some(download_path),
        enhanced_snapshot_path: Some(snapshot_path),
        enhanced_snapshot_hash: Some(snapshot_hash),
        enhanced_snapshot_node_count: Some(snapshot_node_count),
        started_at,
        completed_at: chrono::Local::now().to_rfc3339(),
        request_nonce,
    }
}

/// Toggle proxy profile
pub async fn toggle_proxy_profile(profile_index: String) {
    logging_error!(
        Type::Config,
        cmd::patch_profiles_config_by_profile_index(profile_index).await
    );
}

pub async fn switch_proxy_node(group_name: &str, proxy_name: &str) {
    match handle::Handle::mihomo()
        .await
        .select_node_for_group(group_name, proxy_name)
        .await
    {
        Ok(_) => {
            logging!(info, Type::Tray, "切换代理成功: {} -> {}", group_name, proxy_name);
            let _ = handle::Handle::app_handle().emit("verge://refresh-proxy-config", ());
            let _ = tray::Tray::global().update_menu().await;
            return;
        }
        Err(err) => {
            logging!(
                error,
                Type::Tray,
                "切换代理失败: {} -> {}, 错误: {:?}",
                group_name,
                proxy_name,
                err
            );
        }
    }

    match handle::Handle::mihomo()
        .await
        .select_node_for_group(group_name, proxy_name)
        .await
    {
        Ok(_) => {
            logging!(info, Type::Tray, "代理切换回退成功: {} -> {}", group_name, proxy_name);
            let _ = tray::Tray::global().update_menu().await;
        }
        Err(err) => {
            logging!(
                error,
                Type::Tray,
                "代理切换最终失败: {} -> {}, 错误: {:?}",
                group_name,
                proxy_name,
                err
            );
        }
    }
}

async fn should_update_profile(uid: &String, ignore_auto_update: bool) -> Result<Option<(String, Option<PrfOption>)>> {
    let profiles = Config::profiles().await;
    let profiles = profiles.latest_arc();
    let item = profiles.get_item(uid)?;
    let is_remote = item.itype.as_ref().is_some_and(|s| s == "remote");

    if !is_remote {
        logging!(info, Type::Config, "[订阅更新] {uid} 不是远程订阅，跳过更新");
        Ok(None)
    } else if item.url.is_none() {
        logging!(warn, Type::Config, "Warning: [订阅更新] {uid} 缺少URL，无法更新");
        bail!("failed to get the profile item url");
    } else if !ignore_auto_update && !item.option.as_ref().and_then(|o| o.allow_auto_update).unwrap_or(true) {
        logging!(info, Type::Config, "[订阅更新] {} 禁止自动更新，跳过更新", uid);
        Ok(None)
    } else {
        logging!(
            info,
            Type::Config,
            "[订阅更新] {} 是远程订阅，URL: {}",
            uid,
            mask_url(
                item.url
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("Profile URL is None"))?
            )
        );
        Ok(Some((
            item.url.clone().ok_or_else(|| anyhow::anyhow!("Profile URL is None"))?,
            item.option.clone(),
        )))
    }
}

async fn perform_profile_update(
    uid: &String,
    url: &String,
    opt: Option<&PrfOption>,
    option: Option<&PrfOption>,
    is_mannual_trigger: bool,
) -> Result<bool> {
    logging!(info, Type::Config, "[订阅更新] 开始下载新的订阅内容");
    let mut merged_opt = PrfOption::merge(opt, option);
    let is_current = {
        let profiles = Config::profiles().await;
        profiles.latest_arc().is_current_profile_index(uid)
    };
    let profiles = Config::profiles().await;
    let profiles_arc = profiles.latest_arc();
    let profile_name = profiles_arc
        .get_name_by_uid(uid)
        .cloned()
        .unwrap_or_else(|| String::from("UnKnown Profile"));

    let mut last_err;

    match PrfItem::from_url(url, None, None, merged_opt.as_ref()).await {
        Ok(mut item) => {
            logging!(info, Type::Config, "[订阅更新] 更新订阅配置成功");
            profiles_draft_update_item_safe(uid, &mut item).await?;
            return Ok(is_current);
        }
        Err(err) => {
            logging!(
                warn,
                Type::Config,
                "Warning: [订阅更新] 正常更新失败: {}，尝试使用Clash代理更新",
                mask_err(&err.to_string())
            );
            last_err = err;
        }
    }

    merged_opt.get_or_insert_with(PrfOption::default).self_proxy = Some(true);
    merged_opt.get_or_insert_with(PrfOption::default).with_proxy = Some(false);

    match PrfItem::from_url(url, None, None, merged_opt.as_ref()).await {
        Ok(mut item) => {
            logging!(info, Type::Config, "[订阅更新] 使用 Clash代理 更新订阅配置成功");
            profiles_draft_update_item_safe(uid, &mut item).await?;
            handle::Handle::notice_message("update_with_clash_proxy", profile_name);
            drop(last_err);
            return Ok(is_current);
        }
        Err(err) => {
            logging!(
                warn,
                Type::Config,
                "Warning: [订阅更新] Clash代理更新失败: {}，尝试使用系统代理更新",
                mask_err(&err.to_string())
            );
            last_err = err;
        }
    }

    merged_opt.get_or_insert_with(PrfOption::default).self_proxy = Some(false);
    merged_opt.get_or_insert_with(PrfOption::default).with_proxy = Some(true);

    match PrfItem::from_url(url, None, None, merged_opt.as_ref()).await {
        Ok(mut item) => {
            logging!(info, Type::Config, "[订阅更新] 使用 系统代理 更新订阅配置成功");
            profiles_draft_update_item_safe(uid, &mut item).await?;
            handle::Handle::notice_message("update_with_clash_proxy", profile_name);
            drop(last_err);
            return Ok(is_current);
        }
        Err(err) => {
            logging!(
                warn,
                Type::Config,
                "Warning: [订阅更新] 系统代理更新失败: {}，所有重试均已失败",
                mask_err(&err.to_string())
            );
            last_err = err;
        }
    }

    if is_mannual_trigger {
        handle::Handle::notice_message("update_failed_even_with_clash", format!("{profile_name} - {last_err}"));
    }
    Err(last_err)
}

pub async fn update_profile(
    uid: &String,
    option: Option<&PrfOption>,
    auto_refresh: bool,
    ignore_auto_update: bool,
    is_mannual_trigger: bool,
) -> Result<()> {
    logging!(info, Type::Config, "[订阅更新] 开始更新订阅 {}", uid);
    let url_opt = should_update_profile(uid, ignore_auto_update).await?;

    let should_refresh = match url_opt {
        Some((url, opt)) => {
            perform_profile_update(uid, &url, opt.as_ref(), option, is_mannual_trigger).await? && auto_refresh
        }
        None => auto_refresh,
    };

    if should_refresh {
        logging!(info, Type::Config, "[订阅更新] 更新内核配置");
        match CoreManager::global().update_config_with_force(is_mannual_trigger).await {
            Ok(outcome) if outcome.is_valid() => {
                logging!(info, Type::Config, "[订阅更新] 更新成功");
                handle::Handle::refresh_clash();
            }
            Ok(outcome @ (ValidationOutcome::Skipped { .. } | ValidationOutcome::Busy)) if !is_mannual_trigger => {
                logging!(info, Type::Config, "[订阅更新] 本次配置刷新已跳过: {}", outcome);
            }
            Ok(outcome) => {
                let message = outcome.to_string();
                logging!(error, Type::Config, "[订阅更新] 更新失败: {}", message);
                handle::Handle::notice_message("update_failed", message);
            }
            Err(err) => {
                logging!(error, Type::Config, "[订阅更新] 更新失败: {}", err);
                handle::Handle::notice_message("update_failed", format!("{err}"));
                logging!(error, Type::Config, "{err}");
            }
        }
    }

    Ok(())
}

/// 增强配置
pub async fn enhance_profiles() -> Result<ValidationOutcome> {
    CoreManager::global().update_config_forced().await
}

#[cfg(test)]
mod source_refresh_tests {
    use super::*;

    #[test]
    fn source_identity_binds_uid_and_url() {
        assert_eq!(
            source_identity("uid", "https://one"),
            source_identity("uid", "https://one")
        );
        assert_ne!(
            source_identity("uid", "https://one"),
            source_identity("uid2", "https://one")
        );
        assert_ne!(
            source_identity("uid", "https://one"),
            source_identity("uid", "https://two")
        );
    }

    #[test]
    fn node_count_requires_non_empty_proxies() {
        assert_eq!(
            profile_node_count("proxies:\n  - name: one\n    type: ss\n").unwrap(),
            1
        );
        assert!(profile_node_count("proxies: []\n").is_err());
        assert!(profile_node_count("rules: []\n").is_err());
    }

    #[test]
    fn download_error_classification_is_explicit() {
        assert!(is_parse_error("invalid yaml response"));
        assert!(is_parse_error("does not contain `proxies`"));
        assert!(is_timeout_error("operation timed out"));
        assert!(!is_timeout_error("connection refused"));
    }

    #[test]
    fn download_attempt_order_matches_upstream_fallback_semantics() {
        assert_eq!(
            source_download_attempts(),
            [
                (SourceDownloadPath::Direct, false, false),
                (SourceDownloadPath::ClashProxy, true, false),
                (SourceDownloadPath::SystemProxy, false, true),
            ]
        );
    }

    #[tokio::test]
    async fn concurrent_source_change_is_detected_before_commit() {
        let root = std::env::temp_dir().join(format!(
            "clash-verge-source-refresh-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        tokio::fs::create_dir_all(&root).await.unwrap();
        let profile = root.join("profile.yaml");
        let profiles = root.join("profiles.yaml");
        tokio::fs::write(&profile, b"old-profile").await.unwrap();
        tokio::fs::write(&profiles, b"old-index").await.unwrap();

        assert!(source_files_unchanged(&profile, b"old-profile", &profiles, b"old-index").await);
        tokio::fs::write(&profiles, b"concurrent-change").await.unwrap();
        assert!(!source_files_unchanged(&profile, b"old-profile", &profiles, b"old-index").await);

        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[test]
    fn failure_response_contains_no_source_or_credentials() {
        let response = source_refresh_failure(
            "FAIL_TIMEOUT",
            Some("0123456789abcdef".into()),
            true,
            "2026-07-22T00:00:00+08:00",
            "0123456789abcdef".into(),
        );
        let serialized = serde_json::to_string(&response).unwrap();
        assert!(!serialized.contains("https://"));
        assert!(!serialized.contains("password"));
        assert!(!serialized.contains("token"));
    }
}
