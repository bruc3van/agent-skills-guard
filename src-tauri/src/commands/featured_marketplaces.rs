use crate::models::FeaturedMarketplacesConfig;
use crate::services::featured_yaml::{
    load_cached_or_default, refresh_and_cache, DEFAULT_FEATURED_YAML, FEATURED_REMOTE_URL,
};

fn parse_featured_marketplaces(yaml: &str) -> Result<FeaturedMarketplacesConfig, String> {
    serde_yaml::from_str::<FeaturedMarketplacesConfig>(yaml)
        .map_err(|e| format!("Failed to parse featured marketplaces: {e}"))
}

/// 获取精选插件市场列表
#[tauri::command]
pub async fn get_featured_marketplaces(
    app: tauri::AppHandle,
) -> Result<FeaturedMarketplacesConfig, String> {
    load_cached_or_default(
        &app,
        "featured-marketplace.yaml",
        DEFAULT_FEATURED_YAML,
        "精选插件市场",
        parse_featured_marketplaces,
    )
}

/// 刷新精选插件市场列表（从 GitHub 下载最新 YAML 并写入 app_data_dir 缓存）
#[tauri::command]
pub async fn refresh_featured_marketplaces(
    app: tauri::AppHandle,
) -> Result<FeaturedMarketplacesConfig, String> {
    refresh_and_cache(
        &app,
        "featured-marketplace.yaml",
        FEATURED_REMOTE_URL,
        parse_featured_marketplaces,
    )
    .await
}
