import {
  Suspense,
  lazy,
  useCallback,
  useDeferredValue,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { SKILLS_CATALOG_QUERY_KEY, useSkills } from "../hooks/useSkills";
import { usePlugins } from "../hooks/usePlugins";
import type { Plugin, PluginInstallResult, Skill } from "../types";
import { SecurityReport } from "../types/security";
import {
  Database,
  Loader2,
  Search,
  SearchX,
  RefreshCw,
  ShieldCheck,
  ShoppingCart,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { parseRepositoryOwner } from "../lib/utils";
import { api } from "@/lib/api";
import { getPluginScanPromptEnabled } from "@/lib/storage";
import { CyberSelect, type CyberSelectOption } from "./ui/CyberSelect";
import { appToast } from "@/lib/toast";
import { PageBusyNotice } from "./ui/PageBusyNotice";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "./ui/alert-dialog";
import { SkillSecurityDialog, SkillSecurityDialogConfirmButton } from "./ui/SkillSecurityDialog";
import { MARKETPLACE_INSTALL_STATUS_KEY } from "@/hooks/useNavigationProtection";
import { SegmentedTabBar } from "./ui/SegmentedTabBar";
import { SkillInstallConfirmDialog } from "./SkillInstallConfirmDialog";
import { useSkillInstallFlow } from "@/hooks/useSkillInstallFlow";
import { MarketplacePluginCard, MarketplaceSkillCard } from "./marketplace/MarketplaceCards";
import { CardGridSkeleton } from "./ui/CardGridSkeleton";
import { VirtualizedCardGrid } from "./ui/VirtualizedCardGrid";
import { nextHeaderCollapsedState } from "@/lib/scroll";

const LazyRepositoriesPage = lazy(() =>
  import("./RepositoriesPage").then((module) => ({ default: module.RepositoriesPage }))
);

interface MarketplacePageProps {
  isActive?: boolean;
  onNavigateToRepositories?: () => void;
  onNavigateToOverview?: () => void;
  viewRequest?: {
    view: "browse" | "sources";
    nonce: number;
  };
  onViewRequestHandled?: () => void;
}

type MarketplaceItem = { kind: "skill"; item: Skill } | { kind: "plugin"; item: Plugin };
type MarketplaceInstallStatus = {
  pendingInstall: { skill: Skill; report: SecurityReport } | null;
  preparingSkillId: string | null;
  installingSkillId: string | null;
  installingPluginId: string | null;
  scanPromptPlugin: Plugin | null;
};

const ANSI_ESCAPE_REGEX =
  /[\u001B\u009B][[\]()#;?]*(?:[0-9]{1,4}(?:;[0-9]{0,4})*)?[0-9A-ORZcf-nqry=><]/g;
const OSC_ESCAPE_REGEX = /\u001b\][^\u0007]*(?:\u0007|\u001b\\)/g;
const INSTALL_ERROR_HINT_REGEX =
  /error|failed|failure|unable to|could not|not found|denied|permission|refused|timeout|timed out/i;

function stripAnsi(input: string): string {
  return input.replace(OSC_ESCAPE_REGEX, "").replace(ANSI_ESCAPE_REGEX, "");
}

function summarizePluginInstallFailure(result: PluginInstallResult): string | null {
  const candidates: string[] = [];
  if (result.marketplace_status === "failed" && result.raw_log) {
    candidates.push(result.raw_log);
  }
  result.plugin_statuses.forEach((status) => {
    if (status.status === "failed" && status.output) {
      candidates.push(status.output);
    }
  });
  for (const text of candidates) {
    const lines = stripAnsi(text)
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    if (lines.length === 0) continue;
    const hint = lines.find((line) => INSTALL_ERROR_HINT_REGEX.test(line)) ?? lines[0];
    return hint.length > 180 ? `${hint.slice(0, 177)}...` : hint;
  }
  return null;
}

const DEFAULT_INSTALL_STATUS: MarketplaceInstallStatus = {
  pendingInstall: null,
  preparingSkillId: null,
  installingSkillId: null,
  installingPluginId: null,
  scanPromptPlugin: null,
};

export function MarketplacePage({
  isActive = true,
  onNavigateToRepositories,
  onNavigateToOverview,
  viewRequest,
  onViewRequestHandled,
}: MarketplacePageProps = {}) {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();
  const { confirmSkillInstall } = useSkillInstallFlow();
  const { data: allSkills = [], isLoading: isSkillsLoading } = useSkills();
  const { data: plugins = [], isLoading: isPluginsLoading } = usePlugins();
  const [workspaceView, setWorkspaceView] = useState<"browse" | "sources">("browse");
  const [hasVisitedSources, setHasVisitedSources] = useState(false);

  const switchWorkspaceView = useCallback((next: "browse" | "sources") => {
    setWorkspaceView(next);
    if (next === "sources") {
      setHasVisitedSources(true);
      setIsHeaderCollapsed(false);
    }
  }, []);

  useEffect(() => {
    if (!viewRequest) return;
    switchWorkspaceView(viewRequest.view);
    onViewRequestHandled?.();
  }, [viewRequest, onViewRequestHandled, switchWorkspaceView]);

  const { data: installStatus = DEFAULT_INSTALL_STATUS } = useQuery<MarketplaceInstallStatus>({
    queryKey: MARKETPLACE_INSTALL_STATUS_KEY,
    queryFn: () => DEFAULT_INSTALL_STATUS,
    initialData: DEFAULT_INSTALL_STATUS,
    staleTime: Infinity,
    gcTime: Infinity,
  });

  const setInstallStatus = useCallback(
    (updater: (prev: MarketplaceInstallStatus) => MarketplaceInstallStatus) => {
      queryClient.setQueryData(MARKETPLACE_INSTALL_STATUS_KEY, (prev?: MarketplaceInstallStatus) =>
        updater(prev ?? DEFAULT_INSTALL_STATUS)
      );
    },
    [queryClient]
  );

  const [searchQuery, setSearchQuery] = useState("");
  const deferredSearchQuery = useDeferredValue(searchQuery);
  const [selectedRepository, setSelectedRepository] = useState("all");
  const [activeTypeTab, setActiveTypeTab] = useState<"all" | "skills" | "plugins">("all");
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [pendingPluginInstall, setPendingPluginInstall] = useState<{
    plugin: Plugin;
    report: SecurityReport;
  } | null>(null);
  const [logPlugin, setLogPlugin] = useState<Plugin | null>(null);
  const [isHeaderCollapsed, setIsHeaderCollapsed] = useState(false);
  const listContainerRef = useRef<HTMLDivElement | null>(null);
  const prepareGenerationRef = useRef(0);
  const cancelledSkillPrepareRef = useRef<number | null>(null);
  const isBrowseActive = isActive && workspaceView === "browse";
  const isBrowseActiveRef = useRef(isBrowseActive);
  isBrowseActiveRef.current = isBrowseActive;

  const {
    pendingInstall,
    preparingSkillId,
    installingSkillId,
    installingPluginId,
    scanPromptPlugin,
  } = installStatus;

  const isInstallInProgress =
    preparingSkillId !== null || installingSkillId !== null || installingPluginId !== null;
  const isLoading = isSkillsLoading || isPluginsLoading;

  const completePluginInstallation = useCallback(
    async (plugin: Plugin) => {
      setPendingPluginInstall(null);
      try {
        setInstallStatus((prev) => ({ ...prev, installingPluginId: plugin.id }));
        const result = await api.confirmPluginInstallation(plugin.id, undefined, i18n.language);
        await queryClient.refetchQueries({ queryKey: ["plugins"] });
        const hasFailed =
          result.marketplace_status === "failed" ||
          result.plugin_statuses.some((status) => status.status === "failed");
        if (hasFailed) {
          const detail = summarizePluginInstallFailure(result);
          appToast.error(
            detail
              ? `${t("plugins.toast.installFailed")}: ${detail}`
              : t("plugins.toast.installFailed")
          );
        } else if (getPluginScanPromptEnabled()) {
          setInstallStatus((prev) => ({ ...prev, scanPromptPlugin: plugin }));
          if (!isBrowseActiveRef.current) {
            appToast.info(t("plugins.scanPrompt.title"));
          }
        } else {
          appToast.success(t("plugins.toast.installed"));
        }
      } catch (error: unknown) {
        const msg = error instanceof Error ? error.message : String(error);
        appToast.error(`${t("plugins.toast.installFailed")}: ${msg}`);
        await queryClient.invalidateQueries({ queryKey: ["plugins"] });
      } finally {
        setInstallStatus((prev) => ({ ...prev, installingPluginId: null }));
      }
    },
    [i18n.language, queryClient, setInstallStatus, t]
  );

  const handleInstallSkill = useCallback(
    async (skill: Skill) => {
      const requestId = ++prepareGenerationRef.current;
      try {
        setInstallStatus((prev) => ({ ...prev, preparingSkillId: skill.id }));
        const report = await api.prepareSkillInstallation(skill.id, i18n.language);
        if (prepareGenerationRef.current !== requestId) {
          void api.cancelSkillInstallation(skill.id).catch(console.error);
          return;
        }
        setInstallStatus((prev) => ({
          ...prev,
          preparingSkillId: null,
          pendingInstall: { skill, report },
        }));
        if (!isBrowseActiveRef.current) {
          appToast.info(t("skills.marketplace.install.scanResult"));
        }
      } catch (error: unknown) {
        if (prepareGenerationRef.current !== requestId) return;
        const msg = error instanceof Error ? error.message : String(error);
        setInstallStatus((prev) => ({ ...prev, preparingSkillId: null }));
        appToast.error(`${t("skills.toast.installFailed")}: ${msg}`);
      }
    },
    [i18n.language, setInstallStatus, t]
  );

  const handleInstallPlugin = useCallback(
    async (plugin: Plugin) => {
      if (plugin.install_status === "unsupported") return;
      setInstallStatus((prev) => ({ ...prev, installingPluginId: plugin.id }));
      try {
        const report = await api.preparePluginInstallation(plugin.id, i18n.language);
        setPendingPluginInstall({ plugin, report });
        if (!isBrowseActiveRef.current) {
          appToast.info(t("skills.marketplace.install.scanResult"));
        }
      } catch (error: unknown) {
        const msg = error instanceof Error ? error.message : String(error);
        appToast.error(`${t("plugins.toast.installFailed")}: ${msg}`);
      } finally {
        await queryClient.invalidateQueries({ queryKey: ["plugins"] });
        setInstallStatus((prev) => ({ ...prev, installingPluginId: null }));
      }
    },
    [i18n.language, queryClient, setInstallStatus, t]
  );

  const pageBusyMessage = useMemo(() => {
    if (isRefreshing) return t("market.busy.refreshing");
    if (preparingSkillId) {
      const skill = allSkills.find((item) => item.id === preparingSkillId);
      return t("market.busy.preparingSkill", { name: skill?.name ?? "" });
    }
    if (installingSkillId) {
      const skill = allSkills.find((item) => item.id === installingSkillId);
      return t("market.busy.installingSkill", { name: skill?.name ?? "" });
    }
    if (installingPluginId) {
      const plugin = plugins.find((item) => item.id === installingPluginId);
      return t("market.busy.installingPlugin", { name: plugin?.name ?? "" });
    }
    return null;
  }, [
    allSkills,
    installingPluginId,
    installingSkillId,
    isRefreshing,
    plugins,
    preparingSkillId,
    t,
  ]);

  useEffect(() => {
    return () => {
      prepareGenerationRef.current += 1;
      const status = queryClient.getQueryData<MarketplaceInstallStatus>(
        MARKETPLACE_INSTALL_STATUS_KEY
      );
      const pendingSkillId = status?.pendingInstall?.skill.id;
      if (pendingSkillId && status?.installingSkillId !== pendingSkillId) {
        void api.cancelSkillInstallation(pendingSkillId).catch(console.error);
      }
      queryClient.setQueryData(MARKETPLACE_INSTALL_STATUS_KEY, (prev?: MarketplaceInstallStatus) =>
        prev && (prev.pendingInstall !== null || prev.preparingSkillId !== null)
          ? { ...prev, pendingInstall: null, preparingSkillId: null }
          : prev
      );
    };
  }, [queryClient]);

  const marketplaceItems = useMemo<MarketplaceItem[]>(() => {
    const skillItems = allSkills
      .filter((skill) => skill.repository_owner !== "local")
      .map((skill) => ({ kind: "skill", item: skill }) as MarketplaceItem);
    const pluginItems = plugins
      .filter((plugin) => plugin.discovery_source === "featured_marketplace")
      .map((plugin) => ({ kind: "plugin", item: plugin }) as MarketplaceItem);
    return [...skillItems, ...pluginItems];
  }, [allSkills, plugins]);

  const repositoryItems = useMemo(() => {
    if (activeTypeTab === "skills") return marketplaceItems.filter((e) => e.kind === "skill");
    if (activeTypeTab === "plugins") return marketplaceItems.filter((e) => e.kind === "plugin");
    return marketplaceItems;
  }, [activeTypeTab, marketplaceItems]);

  const repositoryOptions: CyberSelectOption[] = useMemo(() => {
    if (!repositoryItems.length) {
      return [{ value: "all", label: `${t("skills.marketplace.allSources")} (0)` }];
    }
    const ownerMap = new Map<string, number>();
    for (const entry of repositoryItems) {
      const owner = entry.item.repository_owner || parseRepositoryOwner(entry.item.repository_url);
      ownerMap.set(owner, (ownerMap.get(owner) || 0) + 1);
    }
    const repos = Array.from(ownerMap.entries())
      .map(([owner, count]) => ({ value: owner, label: `@${owner} (${count})` }))
      .sort((a, b) => a.label.localeCompare(b.label));
    return [
      { value: "all", label: `${t("skills.marketplace.allSources")} (${repositoryItems.length})` },
      ...repos,
    ];
  }, [repositoryItems, t]);

  useEffect(() => {
    if (
      selectedRepository !== "all" &&
      !repositoryOptions.some((o) => o.value === selectedRepository)
    ) {
      setSelectedRepository("all");
    }
  }, [repositoryOptions, selectedRepository]);

  const baseFilteredItems = useMemo(() => {
    if (!marketplaceItems.length) return [];
    const query = deferredSearchQuery.trim().toLowerCase();
    const filtered = marketplaceItems.filter((entry) => {
      const owner = entry.item.repository_owner || parseRepositoryOwner(entry.item.repository_url);
      if (selectedRepository !== "all" && owner !== selectedRepository) return false;
      if (!query) return true;
      return (
        entry.item.name.toLowerCase().includes(query) ||
        entry.item.description?.toLowerCase().includes(query) ||
        (entry.kind === "plugin" && entry.item.marketplace_name.toLowerCase().includes(query))
      );
    });
    if (query) {
      const nameMatches: MarketplaceItem[] = [];
      const descMatches: MarketplaceItem[] = [];
      for (const entry of filtered) {
        (entry.item.name.toLowerCase().includes(query) ? nameMatches : descMatches).push(entry);
      }
      return [...nameMatches, ...descMatches];
    }
    return [...filtered].sort((a, b) => a.item.name.localeCompare(b.item.name));
  }, [marketplaceItems, deferredSearchQuery, selectedRepository]);

  const typeTabCounts = useMemo(() => {
    let skills = 0;
    let pluginsCount = 0;
    for (const entry of baseFilteredItems) {
      if (entry.kind === "skill") skills++;
      else pluginsCount++;
    }
    return { all: baseFilteredItems.length, skills, plugins: pluginsCount };
  }, [baseFilteredItems]);

  const filteredItems = useMemo(() => {
    if (activeTypeTab === "skills") return baseFilteredItems.filter((e) => e.kind === "skill");
    if (activeTypeTab === "plugins") return baseFilteredItems.filter((e) => e.kind === "plugin");
    return baseFilteredItems;
  }, [activeTypeTab, baseFilteredItems]);

  useEffect(() => {
    if (listContainerRef.current) {
      listContainerRef.current.scrollTop = 0;
    }
  }, [activeTypeTab, selectedRepository, deferredSearchQuery]);

  const refreshMarketplace = async () => {
    if (isRefreshing) return;
    setIsRefreshing(true);
    try {
      await Promise.all([
        queryClient.refetchQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true }),
        queryClient.refetchQueries({ queryKey: ["plugins"] }),
      ]);
    } finally {
      setIsRefreshing(false);
    }
  };

  const tabItems = useMemo(
    () =>
      [
        { value: "all", label: t("market.tabs.all", { count: typeTabCounts.all }) },
        { value: "skills", label: t("market.tabs.skills", { count: typeTabCounts.skills }) },
        { value: "plugins", label: t("market.tabs.plugins", { count: typeTabCounts.plugins }) },
      ] as const,
    [t, typeTabCounts]
  );

  return (
    <div className="flex flex-col h-full">
      <div className="flex-shrink-0 border-b border-border/50">
        <div className="px-8 pt-8 pb-4" style={{ animation: "fadeIn 0.4s ease-out" }}>
          <div className="max-w-6xl mx-auto">
            <div className="flex items-center justify-between gap-4 mb-4">
              <div className="flex items-center gap-3 flex-wrap">
                {!(workspaceView === "browse" && isHeaderCollapsed) && (
                  <h1 className="text-headline text-foreground">{t("nav.marketplace")}</h1>
                )}
                <div className="inline-flex rounded-xl bg-secondary p-1 border border-border/60">
                  <button
                    type="button"
                    onClick={() => switchWorkspaceView("browse")}
                    className={`h-7 px-3 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors ${
                      workspaceView === "browse"
                        ? "bg-card text-foreground shadow-sm"
                        : "text-muted-foreground hover:text-foreground"
                    }`}
                  >
                    <ShoppingCart className="w-3.5 h-3.5" />
                    {t("market.views.browse")}
                  </button>
                  <button
                    type="button"
                    onClick={() => switchWorkspaceView("sources")}
                    className={`h-7 px-3 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors ${
                      workspaceView === "sources"
                        ? "bg-card text-foreground shadow-sm"
                        : "text-muted-foreground hover:text-foreground"
                    }`}
                  >
                    <Database className="w-3.5 h-3.5" />
                    {t("market.views.sources")}
                  </button>
                </div>
              </div>
              {workspaceView === "browse" && !isHeaderCollapsed && (
                <button
                  onClick={refreshMarketplace}
                  disabled={isLoading || isRefreshing || isInstallInProgress}
                  className="apple-button-primary h-10 px-4 flex items-center gap-2 disabled:opacity-50"
                >
                  {isRefreshing ? (
                    <>
                      <Loader2 className="w-4 h-4 animate-spin" />
                      {t("market.refreshing")}
                    </>
                  ) : (
                    <>
                      <RefreshCw className="w-4 h-4" />
                      {t("market.refresh")}
                    </>
                  )}
                </button>
              )}
            </div>

            {workspaceView === "browse" && (
              <>
                <SegmentedTabBar
                  items={tabItems}
                  value={activeTypeTab}
                  onChange={setActiveTypeTab}
                  className="mb-4 flex items-center gap-2"
                />

                <div className="flex gap-3 items-center flex-wrap">
                  <div className="relative flex-1 min-w-[300px]">
                    <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
                    <input
                      type="text"
                      data-global-search="true"
                      placeholder={
                        activeTypeTab === "plugins"
                          ? t("plugins.search")
                          : activeTypeTab === "skills"
                            ? t("skills.marketplace.search")
                            : t("market.search")
                      }
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      className="apple-input w-full h-10 pl-10 pr-4"
                    />
                  </div>

                  <CyberSelect
                    value={selectedRepository}
                    onChange={setSelectedRepository}
                    options={repositoryOptions}
                    className="min-w-[200px]"
                  />
                </div>

                {pageBusyMessage && (
                  <div className="mt-4">
                    <PageBusyNotice message={pageBusyMessage} />
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      </div>

      {hasVisitedSources && (
        <div
          style={{ display: workspaceView === "sources" ? "block" : "none" }}
          className="flex-1 overflow-y-auto overscroll-contain px-8 py-6"
        >
          <div className="max-w-6xl mx-auto">
            <Suspense fallback={<CardGridSkeleton count={4} />}>
              <LazyRepositoriesPage
                embedded
                isActive={isActive && workspaceView === "sources"}
                onNavigateToMarket={(options) => {
                  switchWorkspaceView("browse");
                  if (options?.marketplaceName) {
                    setActiveTypeTab("plugins");
                    setSearchQuery(options.marketplaceName);
                    setSelectedRepository("all");
                  }
                }}
              />
            </Suspense>
          </div>
        </div>
      )}
      <div
        ref={listContainerRef}
        style={{ display: workspaceView === "browse" ? "block" : "none" }}
        aria-busy={pageBusyMessage ? "true" : "false"}
        className="flex-1 overflow-y-auto overscroll-contain px-8 pb-8"
        onScroll={(e) => {
          const el = e.currentTarget as HTMLDivElement;
          setIsHeaderCollapsed((prev) => nextHeaderCollapsedState(el, prev));
        }}
      >
        <div className={`max-w-6xl mx-auto ${isHeaderCollapsed ? "pt-4" : "pt-6"}`}>
          {isLoading ? (
            <CardGridSkeleton count={6} />
          ) : filteredItems.length > 0 ? (
            <VirtualizedCardGrid
              items={filteredItems}
              scrollContainerRef={listContainerRef}
              getKey={(entry) => `${entry.kind}-${entry.item.id}`}
              renderItem={(entry) =>
                entry.kind === "skill" ? (
                  <MarketplaceSkillCard
                    skill={entry.item}
                    onInstall={handleInstallSkill}
                    isInstalling={installingSkillId === entry.item.id}
                    isPreparing={preparingSkillId === entry.item.id}
                    isAnyOperationPending={isInstallInProgress}
                  />
                ) : (
                  <MarketplacePluginCard
                    plugin={entry.item}
                    isInstalling={installingPluginId === entry.item.id}
                    isAnyOperationPending={isInstallInProgress}
                    onViewLog={setLogPlugin}
                    onInstall={handleInstallPlugin}
                  />
                )
              }
            />
          ) : (
            <div className="apple-card p-12 text-center">
              <div className="w-20 h-20 rounded-full bg-secondary flex items-center justify-center mb-5 mx-auto">
                <SearchX className="w-10 h-10 text-muted-foreground" />
              </div>
              {searchQuery ? (
                <>
                  <p className="text-sm text-muted-foreground mb-4">
                    {t("market.noResults", { query: searchQuery })}
                  </p>
                  <button
                    onClick={() => {
                      setSearchQuery("");
                      setSelectedRepository("all");
                      setActiveTypeTab("all");
                    }}
                    className="apple-button-secondary"
                  >
                    {t("market.clearFilters")}
                  </button>
                </>
              ) : marketplaceItems.length === 0 ? (
                <div className="max-w-md mx-auto">
                  <p className="text-sm text-muted-foreground mb-2">{t("market.empty")}</p>
                  <p className="text-xs text-muted-foreground mb-6">
                    {t("market.scanningRepositories")}
                  </p>
                  <button
                    onClick={() => {
                      switchWorkspaceView("sources");
                      onNavigateToRepositories?.();
                    }}
                    className="apple-button-primary disabled:opacity-50"
                  >
                    {t("market.goToRepositories")}
                  </button>
                </div>
              ) : (
                <>
                  <p className="text-sm text-muted-foreground mb-4">
                    {t("market.noItemsInFilter")}
                  </p>
                  <button
                    onClick={() => {
                      setSearchQuery("");
                      setSelectedRepository("all");
                      setActiveTypeTab("all");
                    }}
                    className="apple-button-secondary"
                  >
                    {t("market.clearFilters")}
                  </button>
                </>
              )}
            </div>
          )}
        </div>
      </div>

      <SkillInstallConfirmDialog
        open={isBrowseActive && pendingInstall !== null}
        onClose={() => {
          const currentGen = prepareGenerationRef.current;
          if (cancelledSkillPrepareRef.current === currentGen) return;
          cancelledSkillPrepareRef.current = currentGen;
          prepareGenerationRef.current += 1;
          const skillId = pendingInstall?.skill.id;
          const shouldCancel = skillId && installingSkillId === null;
          setInstallStatus((prev) => ({ ...prev, pendingInstall: null }));
          if (shouldCancel) {
            void api.cancelSkillInstallation(skillId).catch((error: unknown) => {
              console.error("[ERROR] 取消安装失败:", error);
            });
          }
        }}
        onConfirm={async (selectedPath, targetTools) => {
          if (!pendingInstall) return;
          const { skill, report } = pendingInstall;
          prepareGenerationRef.current += 1;
          setInstallStatus((prev) => ({
            ...prev,
            installingSkillId: skill.id,
            pendingInstall: null,
          }));
          try {
            await confirmSkillInstall({
              skillId: skill.id,
              report,
              selectedPath,
              targetTools,
            });
          } finally {
            setInstallStatus((prev) => ({ ...prev, installingSkillId: null }));
          }
        }}
        report={pendingInstall?.report || null}
        skillName={pendingInstall?.skill.name || ""}
      />

      <SkillSecurityDialog
        open={isBrowseActive && pendingPluginInstall !== null}
        onOpenChange={(open) => {
          if (!open && pendingPluginInstall) {
            void api.cancelPluginInstallation(pendingPluginInstall.plugin.id).catch(console.error);
            setPendingPluginInstall(null);
          }
        }}
        title={t("skills.marketplace.install.scanResult")}
        skillName={pendingPluginInstall?.plugin.name ?? ""}
        preparingLabel={t("skills.marketplace.install.preparingInstall")}
        report={pendingPluginInstall?.report ?? null}
        footer={
          <>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <SkillSecurityDialogConfirmButton
              label={t("plugins.install")}
              loadingLabel={t("plugins.installing")}
              disabled={
                !pendingPluginInstall ||
                pendingPluginInstall.report.blocked ||
                pendingPluginInstall.report.partial_scan ||
                (pendingPluginInstall.report.skipped_files?.length ?? 0) > 0
              }
              onClick={() => {
                if (pendingPluginInstall) {
                  void completePluginInstallation(pendingPluginInstall.plugin);
                }
              }}
            />
          </>
        }
      />

      <AlertDialog
        open={isBrowseActive && logPlugin !== null}
        onOpenChange={(open) => !open && setLogPlugin(null)}
      >
        <AlertDialogContent className="max-w-3xl">
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("plugins.logTitle", { name: logPlugin?.name ?? "" })}
            </AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-3">
                <div className="text-sm text-muted-foreground">
                  <span className="text-blue-500 font-medium">{t("plugins.status.label")}</span>{" "}
                  {getPluginStatusLabel(logPlugin?.install_status, t) ||
                    t("plugins.status.unknown")}
                </div>
                <pre className="text-xs bg-muted/40 rounded-lg p-4 max-h-[420px] overflow-y-auto whitespace-pre-wrap">
                  {logPlugin?.install_log ? stripAnsi(logPlugin.install_log) : t("plugins.noLog")}
                </pre>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel onClick={() => setLogPlugin(null)}>
              {t("plugins.close")}
            </AlertDialogCancel>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={isBrowseActive && scanPromptPlugin !== null}
        onOpenChange={(nextOpen) => {
          if (!nextOpen) {
            setInstallStatus((prev) => ({ ...prev, scanPromptPlugin: null }));
          }
        }}
      >
        <AlertDialogContent className="max-w-md">
          <AlertDialogHeader>
            <AlertDialogTitle className="flex items-center gap-2">
              <ShieldCheck className="w-5 h-5 text-success" />
              {t("plugins.scanPrompt.title")}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("plugins.scanPrompt.description", { name: scanPromptPlugin?.name ?? "" })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("plugins.scanPrompt.cancel")}</AlertDialogCancel>
            <button
              onClick={() => {
                setInstallStatus((prev) => ({ ...prev, scanPromptPlugin: null }));
                onNavigateToOverview?.();
              }}
              className="apple-button-primary h-10 px-4"
            >
              {t("plugins.scanPrompt.confirm")}
            </button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

function getPluginStatusLabel(status: Plugin["install_status"], t: (key: string) => string) {
  switch (status) {
    case "installed":
      return t("plugins.status.installed");
    case "already_installed":
      return t("plugins.status.alreadyInstalled");
    case "failed":
      return t("plugins.status.failed");
    case "unsupported":
      return t("plugins.status.unsupported");
    case "blocked":
      return t("plugins.status.blocked");
    case "uninstalled":
      return t("plugins.status.uninstalled");
    case "uninstall_failed":
      return t("plugins.status.uninstallFailed");
    default:
      return "";
  }
}
