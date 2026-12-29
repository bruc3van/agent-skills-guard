//! 精选配置 YAML 的远程拉取、原子写盘与回退加载通用辅助

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;
use tauri::Manager;

pub const FEATURED_REMOTE_URL: &str =
    "https://raw.githubusercontent.com/bruc3van/agent-skills-guard/main/featured-marketplace.yaml";
pub const DEFAULT_FEATURED_YAML: &str = include_str!("../../../featured-marketplace.yaml");
const MAX_REMOTE_YAML_BYTES: usize = 2 * 1024 * 1024;

static YAML_HTTP_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("agent-skills-guard")
        .build()
        .expect("Failed to create shared featured YAML HTTP client")
});

pub fn cache_path_in_app_data(app: &tauri::AppHandle, filename: &str) -> Result<PathBuf, String> {
    let app_dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("Failed to get app data directory: {e}"))?;
    std::fs::create_dir_all(&app_dir)
        .map_err(|e| format!("Failed to create app data directory: {e}"))?;
    Ok(app_dir.join(filename))
}

pub fn remove_cache_file(cache_path: &Path) {
    match std::fs::remove_file(cache_path) {
        Ok(()) => log::info!("已删除精选配置缓存: {:?}", cache_path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => log::warn!("删除精选配置缓存失败: {:?}, 错误: {}", cache_path, e),
    }
}

pub async fn download_remote_yaml(url: &str) -> Result<String, String> {
    let mut response = YAML_HTTP_CLIENT
        .get(url)
        .send()
        .await
        .map_err(|e| format!("Failed to download: {e}"))?
        .error_for_status()
        .map_err(|e| format!("Failed to download: {e}"))?;

    if response
        .content_length()
        .is_some_and(|length| length > MAX_REMOTE_YAML_BYTES as u64)
    {
        return Err(format!(
            "Remote YAML exceeds {} byte limit",
            MAX_REMOTE_YAML_BYTES
        ));
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("Failed to read content: {e}"))?
    {
        let next_len = body
            .len()
            .checked_add(chunk.len())
            .ok_or_else(|| "Remote YAML size overflow".to_string())?;
        if next_len > MAX_REMOTE_YAML_BYTES {
            return Err(format!(
                "Remote YAML exceeds {} byte limit",
                MAX_REMOTE_YAML_BYTES
            ));
        }
        body.extend_from_slice(&chunk);
    }

    String::from_utf8(body).map_err(|e| format!("Remote YAML is not valid UTF-8: {e}"))
}

pub fn write_yaml_cache(cache_path: &Path, yaml_content: &str) -> Result<(), String> {
    let cache_dir = cache_path
        .parent()
        .ok_or_else(|| "Failed to get cache directory".to_string())?;
    let mut tmp = tempfile::NamedTempFile::new_in(cache_dir)
        .map_err(|e| format!("Failed to create temp file: {e}"))?;
    tmp.write_all(yaml_content.as_bytes())
        .map_err(|e| format!("Failed to write temp file: {e}"))?;
    tmp.flush()
        .map_err(|e| format!("Failed to flush temp file: {e}"))?;
    tmp.persist(cache_path)
        .map_err(|e| format!("Failed to persist cache: {e}"))?;
    Ok(())
}

pub fn load_cached_or_default<T, F>(
    app: &tauri::AppHandle,
    cache_filename: &str,
    default_yaml: &str,
    label: &str,
    parse: F,
) -> Result<T, String>
where
    F: Fn(&str) -> Result<T, String>,
{
    let cache_path = cache_path_in_app_data(app, cache_filename)?;
    if let Ok(cached_yaml) = std::fs::read_to_string(&cache_path) {
        match parse(&cached_yaml) {
            Ok(config) => return Ok(config),
            Err(e) => {
                log::warn!(
                    "{label}缓存文件解析失败，将回退到内置默认配置: {:?}, 错误: {}",
                    cache_path,
                    e
                );
                remove_cache_file(&cache_path);
            }
        }
    }
    parse(default_yaml)
}

pub async fn refresh_and_cache<T, F>(
    app: &tauri::AppHandle,
    cache_filename: &str,
    remote_url: &str,
    parse: F,
) -> Result<T, String>
where
    F: Fn(&str) -> Result<T, String>,
{
    let cache_path = cache_path_in_app_data(app, cache_filename)?;
    let yaml_content = download_remote_yaml(remote_url).await?;
    let config =
        parse(&yaml_content).map_err(|e| format!("Failed to parse downloaded YAML: {e}"))?;
    write_yaml_cache(&cache_path, &yaml_content)?;
    Ok(config)
}
