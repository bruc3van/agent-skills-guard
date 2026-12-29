import { Suspense, lazy, useState, useEffect, useCallback, useRef } from "react";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { Sidebar } from "./components/Sidebar";
import { WindowControls } from "./components/WindowControls";
import { UpdateBadge } from "./components/UpdateBadge";
import { Toaster } from "sonner";
import { getPlatform, type Platform } from "./lib/platform";
import { api } from "./lib/api";
import { appToast } from "./lib/toast";
import { reconcileSkillStateOnAppStartup } from "./lib/app-update-refresh";
import appIconUrl from "../app-icon.svg";
import { useTranslation } from "react-i18next";
import { Loader2 } from "lucide-react";
import {
  AlertDialog,
  AlertDialogContent,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogCancel,
} from "./components/ui/alert-dialog";
import type { TabType } from "./types";
import { pluginsCachedQueryKey } from "./hooks/usePlugins";
import {
  INSTALLED_SKILLS_QUERY_KEY,
  SCAN_RESULTS_QUERY_KEY,
  SKILLS_CATALOG_QUERY_KEY,
} from "./hooks/useSkills";
import { TaskQueueProvider } from "./contexts/TaskQueueContext";
import { useBackendEvents } from "./hooks/useBackendEvents";
import { useGlobalShortcuts } from "./hooks/useGlobalShortcuts";

const reactQueryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 60_000,
      gcTime: 10 * 60_000,
      refetchOnWindowFocus: false,
      retry: 1,
    },
  },
});

declare const __APP_VERSION__: string;

const OverviewPage = lazy(() =>
  import("./components/OverviewPage").then((module) => ({ default: module.OverviewPage }))
);
const MarketplacePage = lazy(() =>
  import("./components/MarketplacePage").then((module) => ({ default: module.MarketplacePage }))
);
const InstalledSkillsPage = lazy(() =>
  import("./components/InstalledSkillsPage").then((module) => ({
    default: module.InstalledSkillsPage,
  }))
);
const SettingsPage = lazy(() =>
  import("./components/SettingsPage").then((module) => ({ default: module.SettingsPage }))
);
const LocalCliPage = lazy(() =>
  import("./components/LocalCliPage").then((module) => ({ default: module.LocalCliPage }))
);

const ONBOARDING_IMPORT_FEATURED_KEY = "asguard.onboarding.importFeatured.v1";
import { isThrottleDue, markThrottleCompleted } from "./lib/rateLimit";

const FEATURED_REPOSITORIES_REFRESHED_AT_KEY = "asguard.featuredRepositories.refreshedAt.v1";
const FEATURED_MARKETPLACES_REFRESHED_AT_KEY = "asguard.featuredMarketplaces.refreshedAt.v1";
const FEATURED_RESOURCES_REFRESH_INTERVAL_MS = 6 * 60 * 60 * 1000;

function PageFallback() {
  const { t } = useTranslation();

  return (
    <div className="h-full flex items-center justify-center gap-3 text-sm text-muted-foreground">
      <Loader2 className="w-4 h-4 animate-spin" />
      <span>{t("common.pageLoading")}</span>
    </div>
  );
}

function AppContent() {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();
  useBackendEvents();
  const [currentTab, setCurrentTab] = useState<TabType>("overview");
  // 所有主页面首次访问后常驻挂载，切页零重新挂载、保留筛选和滚动位置。
  const [visitedTabs, setVisitedTabs] = useState<Set<TabType>>(() => new Set(["overview"]));
  const [marketplaceViewRequest, setMarketplaceViewRequest] = useState<{
    view: "browse" | "sources";
    nonce: number;
  } | null>(null);
  const [platform, setPlatform] = useState<Platform | null>(null);
  const [importDialogOpen, setImportDialogOpen] = useState(false);
  const [isImportingFeatured, setIsImportingFeatured] = useState(false);
  const didRunStartupTasksRef = useRef(false);
  const didRunOnboardingCheckRef = useRef(false);
  const didRunVersionSkillRefreshRef = useRef(false);
  const langRef = useRef(i18n.language);
  langRef.current = i18n.language;

  const clearMarketplaceViewRequest = useCallback(() => {
    setMarketplaceViewRequest(null);
  }, []);

  const requestTabChange = useCallback((tab: TabType) => {
    const resolvedTab: TabType = tab === "repositories" ? "marketplace" : tab;
    if (tab === "repositories") {
      setMarketplaceViewRequest({ view: "sources", nonce: Date.now() });
    }
    setVisitedTabs((prev) => {
      if (prev.has(resolvedTab)) return prev;
      const next = new Set(prev);
      next.add(resolvedTab);
      return next;
    });
    setCurrentTab(resolvedTab);
    return true;
  }, []);

  // 全局效率快捷键：Cmd/Ctrl+K 聚焦当前页搜索框，Esc 清空或失焦
  useGlobalShortcuts(currentTab);

  useEffect(() => {
    getPlatform().then(setPlatform);
  }, []);

  useEffect(() => {
    if (didRunVersionSkillRefreshRef.current) return;
    didRunVersionSkillRefreshRef.current = true;

    void reconcileSkillStateOnAppStartup(queryClient, __APP_VERSION__).catch((error) => {
      console.debug("Failed to reconcile local skills on app startup:", error);
    });
  }, [queryClient]);

  useEffect(() => {
    if (platform === null) return;
    const className = "macos-window";
    if (platform === "macos") {
      document.body.classList.add(className);
    } else {
      document.body.classList.remove(className);
    }
    return () => {
      document.body.classList.remove(className);
    };
  }, [platform]);

  // 启动时任务（防止 StrictMode 下重复触发）
  useEffect(() => {
    if (didRunStartupTasksRef.current) return;
    didRunStartupTasksRef.current = true;

    let cancelled = false;
    let started = false;

    const refreshFeaturedResources = async () => {
      started = true;
      const tasks: Promise<void>[] = [];

      if (
        isThrottleDue(
          FEATURED_REPOSITORIES_REFRESHED_AT_KEY,
          FEATURED_RESOURCES_REFRESH_INTERVAL_MS
        )
      ) {
        tasks.push(
          api
            .refreshFeaturedRepositories()
            .then((data) => {
              if (cancelled) return;
              queryClient.setQueryData(["featured-repositories"], data);
              markThrottleCompleted(FEATURED_REPOSITORIES_REFRESHED_AT_KEY);
            })
            .catch((error) => {
              console.debug("Failed to auto-update featured repositories:", error);
            })
        );
      }

      if (
        isThrottleDue(
          FEATURED_MARKETPLACES_REFRESHED_AT_KEY,
          FEATURED_RESOURCES_REFRESH_INTERVAL_MS
        )
      ) {
        tasks.push(
          api
            .refreshFeaturedMarketplaces()
            .then(async (data) => {
              if (cancelled) return;
              queryClient.setQueryData(["featured-marketplaces"], data);
              markThrottleCompleted(FEATURED_MARKETPLACES_REFRESHED_AT_KEY);

              try {
                const lang = langRef.current;
                const plugins = await api.syncFeaturedMarketplacePlugins(lang);
                if (!cancelled) {
                  queryClient.setQueryData(pluginsCachedQueryKey(lang), plugins);
                }
              } catch (error) {
                console.debug(
                  "Failed to sync featured marketplace plugins after auto-refresh:",
                  error
                );
              }
            })
            .catch((error) => {
              console.debug("Failed to auto-update featured marketplaces:", error);
            })
        );
      }

      await Promise.allSettled(tasks);
    };

    const refreshTimer = setTimeout(() => {
      void refreshFeaturedResources();
    }, 1500);

    // 首次启动时自动扫描未扫描的仓库，稍微延后到启动高峰之后
    const autoScanRepositories = async () => {
      try {
        const scannedRepos = await api.autoScanUnscannedRepositories();
        if (scannedRepos.length > 0) {
          queryClient.invalidateQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true });
          queryClient.invalidateQueries({ queryKey: ["plugins"] });
          queryClient.invalidateQueries({ queryKey: ["repositories"], exact: true });
        }
      } catch (error) {
        console.debug("自动扫描仓库失败:", error);
      }
    };
    const autoScanTimer = setTimeout(autoScanRepositories, 2500);
    return () => {
      cancelled = true;
      clearTimeout(refreshTimer);
      clearTimeout(autoScanTimer);
      if (!started) {
        didRunStartupTasksRef.current = false;
      }
    };
  }, [queryClient]);

  // 首次进入程序时提示是否导入精选仓库（官方推荐 + 社区精选）
  useEffect(() => {
    if (didRunOnboardingCheckRef.current) return;
    didRunOnboardingCheckRef.current = true;

    let cancelled = false;
    let completed = false;

    const hasDecision = () => {
      try {
        return localStorage.getItem(ONBOARDING_IMPORT_FEATURED_KEY) !== null;
      } catch {
        return false;
      }
    };

    if (hasDecision()) return;

    (async () => {
      try {
        const repos = await api.getRepositories();
        if (cancelled) return;
        if (repos.length > 0) {
          completed = true;
          return;
        }

        try {
          const localSkills = await api.scanLocalSkills();
          if (cancelled) return;
          if (localSkills.length > 0) {
            completed = true;
            queryClient.invalidateQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true });
            queryClient.invalidateQueries({ queryKey: INSTALLED_SKILLS_QUERY_KEY, exact: true });
            queryClient.invalidateQueries({ queryKey: SCAN_RESULTS_QUERY_KEY, exact: true });
            return;
          }
        } catch (error) {
          console.debug("Failed to auto-detect local skills for onboarding:", error);
        }

        try {
          const plugins = await api.getPluginsCached();
          if (cancelled) return;
          if (plugins.some((plugin) => plugin.installed)) {
            completed = true;
            return;
          }
        } catch (error) {
          console.debug("Failed to inspect cached plugins for onboarding:", error);
        }

        completed = true;
        setImportDialogOpen(true);
      } catch (error) {
        completed = true;
        console.debug("Failed to check repositories for onboarding:", error);
      }
    })();

    return () => {
      cancelled = true;
      if (!completed) {
        didRunOnboardingCheckRef.current = false;
      }
    };
  }, [queryClient]);

  const dismissImportDialog = () => {
    if (isImportingFeatured) return;
    try {
      localStorage.setItem(ONBOARDING_IMPORT_FEATURED_KEY, "skipped");
    } catch {
      // ignore
    }
    setImportDialogOpen(false);
  };

  const confirmImportFeatured = async () => {
    if (isImportingFeatured) return;
    setIsImportingFeatured(true);

    try {
      const result = await api.importFeaturedRepositories(["official", "community"]);

      try {
        localStorage.setItem(ONBOARDING_IMPORT_FEATURED_KEY, "imported");
      } catch {
        // ignore
      }

      setImportDialogOpen(false);
      requestTabChange("marketplace");
      queryClient.invalidateQueries({ queryKey: ["repositories"], exact: true });

      if (result.added_count > 0) {
        appToast.success(
          t("onboarding.importFeatured.toast.added", {
            added: result.added_count,
            total: result.total_count,
            skipped: result.skipped_count,
          })
        );
      } else {
        appToast.info(t("onboarding.importFeatured.toast.nothingToAdd"));
      }

      try {
        appToast.info(t("onboarding.importFeatured.toast.scanning"));
        const scannedRepos = await api.autoScanUnscannedRepositories();
        if (scannedRepos.length > 0) {
          queryClient.invalidateQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true });
          queryClient.invalidateQueries({ queryKey: ["plugins"] });
          queryClient.invalidateQueries({ queryKey: ["repositories"], exact: true });
        }
      } catch (error) {
        console.debug("Auto scan after importing featured repositories failed:", error);
      }
    } catch (error: any) {
      appToast.error(
        t("onboarding.importFeatured.toast.failed", {
          error: error?.message || String(error),
        })
      );
    } finally {
      setIsImportingFeatured(false);
    }
  };

  return (
    <div
      className={`h-screen flex flex-col overflow-hidden bg-background ${
        platform === "macos" ? "macos-window-frame" : ""
      }`}
    >
      <AlertDialog
        open={importDialogOpen}
        onOpenChange={(open) => {
          if (!open) dismissImportDialog();
        }}
      >
        <AlertDialogContent className="max-w-xl">
          <AlertDialogHeader>
            <AlertDialogTitle>{t("onboarding.importFeatured.title")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("onboarding.importFeatured.description")}
            </AlertDialogDescription>
          </AlertDialogHeader>

          <AlertDialogFooter>
            <AlertDialogCancel disabled={isImportingFeatured} onClick={dismissImportDialog}>
              {t("onboarding.importFeatured.cancel")}
            </AlertDialogCancel>
            <button
              onClick={confirmImportFeatured}
              disabled={isImportingFeatured}
              className="apple-button-primary h-10 px-4 flex items-center gap-2 disabled:opacity-50"
            >
              {isImportingFeatured ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  {t("onboarding.importFeatured.importing")}
                </>
              ) : (
                t("onboarding.importFeatured.confirm")
              )}
            </button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Title Bar - Apple 风格：极简、透明感 */}
      <header
        data-tauri-drag-region
        className="h-12 flex-shrink-0 flex items-center justify-between px-4 bg-sidebar/80 backdrop-blur-xl border-b border-border/50"
      >
        {/* macOS: 左侧窗口控件 */}
        {platform === "macos" && (
          <div className="w-[70px]">
            <WindowControls />
          </div>
        )}

        {/* Windows: 左侧应用图标 + 标题 */}
        {platform === "windows" && (
          <div className="flex items-center gap-2 select-none">
            <img src={appIconUrl} alt="" className="w-5 h-5" draggable={false} />
            <div className="text-[13px] font-medium text-foreground/80">Agent Skills Guard</div>
          </div>
        )}

        {/* 中间占位 */}
        <div className="flex-1" />

        {/* 右侧：更新徽章 */}
        <div className="flex items-center gap-3">
          <UpdateBadge onOpenSettings={() => requestTabChange("settings")} />
          {/* Windows/Linux: 右侧窗口控件 */}
          {platform !== "macos" && platform !== null && <WindowControls />}
        </div>
      </header>

      {/* Main Area: Sidebar + Content */}
      <div className="flex-1 flex overflow-hidden">
        {/* Sidebar */}
        <Sidebar currentTab={currentTab} onTabChange={requestTabChange} />

        {/* Content Area - 所有页面首次访问后常驻挂载，各自独立 Suspense 避免切页闪烁 */}
        <main className="flex-1 overflow-hidden">
          {visitedTabs.has("overview") && (
            <div
              data-tab-pane="overview"
              style={{ display: currentTab === "overview" ? "block" : "none" }}
              className="h-full overflow-y-auto"
            >
              <ErrorBoundary>
                <Suspense fallback={<PageFallback />}>
                  <div className="p-8 animate-fade-in">
                    <div className="max-w-6xl mx-auto">
                      <OverviewPage />
                    </div>
                  </div>
                </Suspense>
              </ErrorBoundary>
            </div>
          )}
          {visitedTabs.has("installed") && (
            <div
              data-tab-pane="installed"
              style={{ display: currentTab === "installed" ? "block" : "none" }}
              className="h-full overflow-hidden"
            >
              <ErrorBoundary>
                <Suspense fallback={<PageFallback />}>
                  <InstalledSkillsPage isActive={currentTab === "installed"} />
                </Suspense>
              </ErrorBoundary>
            </div>
          )}
          {visitedTabs.has("marketplace") && (
            <div
              data-tab-pane="marketplace"
              style={{ display: currentTab === "marketplace" ? "block" : "none" }}
              className="h-full overflow-hidden"
            >
              <ErrorBoundary>
                <Suspense fallback={<PageFallback />}>
                  <MarketplacePage
                    isActive={currentTab === "marketplace"}
                    onNavigateToRepositories={() =>
                      setMarketplaceViewRequest({ view: "sources", nonce: Date.now() })
                    }
                    onNavigateToOverview={() => requestTabChange("overview")}
                    viewRequest={marketplaceViewRequest ?? undefined}
                    onViewRequestHandled={clearMarketplaceViewRequest}
                  />
                </Suspense>
              </ErrorBoundary>
            </div>
          )}
          {visitedTabs.has("settings") && (
            <div
              data-tab-pane="settings"
              style={{ display: currentTab === "settings" ? "block" : "none" }}
              className="h-full overflow-y-auto"
            >
              <ErrorBoundary>
                <Suspense fallback={<PageFallback />}>
                  <div className="p-8 animate-fade-in">
                    <div className="max-w-6xl mx-auto">
                      <SettingsPage />
                    </div>
                  </div>
                </Suspense>
              </ErrorBoundary>
            </div>
          )}
          {visitedTabs.has("local-cli") && (
            <div
              data-tab-pane="local-cli"
              style={{ display: currentTab === "local-cli" ? "block" : "none" }}
              className="h-full overflow-hidden"
            >
              <ErrorBoundary>
                <Suspense fallback={<PageFallback />}>
                  <LocalCliPage />
                </Suspense>
              </ErrorBoundary>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}

function App() {
  return (
    <QueryClientProvider client={reactQueryClient}>
      <TaskQueueProvider>
        <AppContent />
      </TaskQueueProvider>
      <Toaster
        position="top-right"
        expand
        gap={12}
        offset={{ top: 64, right: 16 }}
        mobileOffset={{ top: 12, right: 12 }}
        toastOptions={{
          duration: 3000,
          style: { fontFamily: "inherit", fontSize: "14px" },
          classNames: {
            toast:
              "!rounded-2xl !border !border-border/70 !bg-card/70 !shadow-[0_6px_16px_rgba(0,0,0,0.12)] !backdrop-blur-md",
            default: "!text-foreground",
            success: "!text-success",
            info: "!text-primary",
            warning: "!text-warning",
            error: "!text-destructive",
          },
        }}
      />
    </QueryClientProvider>
  );
}

export default App;
