import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import {
  INSTALLED_SKILLS_QUERY_KEY,
  SCAN_RESULTS_QUERY_KEY,
  SKILLS_CATALOG_QUERY_KEY,
  useInstalledSkills,
  useUninstallSkillPath,
} from "../hooks/useSkills";
import {
  useClaudeMarketplaces,
  usePlugins,
  useRemoveMarketplace,
  useUninstallPlugin,
} from "../hooks/usePlugins";
import { Plugin, Skill, SkillPluginUpgradeCandidate } from "../types";
import { SecurityReport } from "../types/security";
import { Loader2, Package, Search, SearchX, RefreshCw, CheckSquare, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";

import { formatFailurePreview } from "../lib/utils";
import { CyberSelect, type CyberSelectOption } from "./ui/CyberSelect";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";
import { appToast } from "../lib/toast";
import {
  getDisplayedPluginToolIds,
  getDisplayedToolIds,
  getOperationSkillIds,
  groupSkillsByName,
  normalizeInstalledSkills,
} from "@/lib/installed-skills";
import { PageBusyNotice } from "./ui/PageBusyNotice";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogDescription,
  AlertDialogFooter,
} from "./ui/alert-dialog";
import { SkillUninstallConfirmDialog } from "./SkillUninstallConfirmDialog";
import { ToolSyncDialog } from "./ui/ToolSyncDialog";
import { buildToolPathMap } from "./ui/ToolIcons";
import { SegmentedTabBar } from "./ui/SegmentedTabBar";
import { InstalledSkillCard } from "./installed/InstalledSkillCard";
import { InstalledPluginCard } from "./installed/InstalledPluginCard";
import { InstalledMarketplaceCard } from "./installed/InstalledMarketplaceCard";
import { SkillUpdateConfirmDialog } from "./installed/SkillUpdateConfirmDialog";
import { CardGridSkeleton } from "./ui/CardGridSkeleton";
import { VirtualizedCardGrid } from "./ui/VirtualizedCardGrid";
import { useTaskQueue } from "@/contexts/TaskQueueContext";
import { nextHeaderCollapsedState } from "@/lib/scroll";
import { AGENT_TOOLS_KEY, useAgentTools, useSyncAllSkillsToTools } from "@/lib/agent-tools";

const AVAILABLE_UPDATES_KEY = "available_updates";
const AVAILABLE_PLUGIN_UPDATES_KEY = "available_plugin_updates";
const AVAILABLE_MARKETPLACE_UPDATES_KEY = "available_marketplace_updates";

type InstalledMarketplace = {
  name: string;
  repoUrl: string;
  plugins: Plugin[];
  installedCount: number;
  totalCount: number;
};

type InstalledEntry =
  | { kind: "skill"; item: Skill }
  | { kind: "plugin"; item: Plugin }
  | { kind: "marketplace"; item: InstalledMarketplace };

type InstalledOpsStatus = {
  uninstallingSkillId: string | null;
  uninstallingPluginId: string | null;
  pendingMarketplaceRemove: {
    marketplaceName: string;
    marketplaceRepo: string;
    installedPluginNames: string[];
  } | null;
  removingMarketplaceName: string | null;
};

const MARKETPLACE_OWNER_REGEX = /github\.com\/([^/]+)/;

const getMarketplaceOwner = (repoUrl: string) => {
  if (!repoUrl) return "unknown";
  if (repoUrl === "local") return "local";
  const match = repoUrl.match(MARKETPLACE_OWNER_REGEX);
  return match ? match[1] : "unknown";
};

export function InstalledSkillsPage({ isActive = true }: { isActive?: boolean } = {}) {
  const { t, i18n } = useTranslation();
  const isActiveRef = useRef(isActive);
  isActiveRef.current = isActive;
  const uninstallingSkillIdsRef = useRef<Set<string>>(new Set());
  const activeSyncOpsRef = useRef(0);
  const cancelledUpdateRef = useRef<string | null>(null);
  const { data: installedSkills, isLoading: isSkillsLoading } = useInstalledSkills();
  const [shouldSyncPlugins, setShouldSyncPlugins] = useState(false);
  const [shouldLoadUpgradeCandidates, setShouldLoadUpgradeCandidates] = useState(false);
  const cachedPluginsQuery = usePlugins({ mode: "cached" });
  const runtimePluginsQuery = usePlugins({ enabled: shouldSyncPlugins });
  const allPlugins = runtimePluginsQuery.data ?? cachedPluginsQuery.data ?? [];
  const isPluginsLoading =
    (cachedPluginsQuery.isLoading && cachedPluginsQuery.data === undefined) ||
    (shouldSyncPlugins &&
      runtimePluginsQuery.isLoading &&
      runtimePluginsQuery.data === undefined &&
      cachedPluginsQuery.data === undefined);
  // Claude marketplace discovery is optional data backed by a CLI subprocess.
  // Render the installed skills/plugins immediately instead of blocking the
  // entire page when that subprocess is slow or waiting for the plugin lock.
  const { data: claudeMarketplaces = [] } = useClaudeMarketplaces();
  const { data: featuredMarketplaces } = useQuery({
    queryKey: ["featured-marketplaces"],
    queryFn: api.getFeaturedMarketplaces,
    staleTime: 5 * 60 * 1000,
    retry: false,
  });
  const uninstallPathMutation = useUninstallSkillPath();
  const uninstallPluginMutation = useUninstallPlugin();
  const removeMarketplaceMutation = useRemoveMarketplace();
  const queryClient = useQueryClient();
  const listContainerRef = useRef<HTMLDivElement | null>(null);
  const [isHeaderCollapsed, setIsHeaderCollapsed] = useState(false);

  const installedOpsQueryKey = ["installed", "ops-status"];
  const defaultInstalledOps: InstalledOpsStatus = {
    uninstallingSkillId: null,
    uninstallingPluginId: null,
    pendingMarketplaceRemove: null,
    removingMarketplaceName: null,
  };
  const { data: installedOps = defaultInstalledOps } = useQuery<InstalledOpsStatus>({
    queryKey: installedOpsQueryKey,
    queryFn: () => defaultInstalledOps,
    initialData: defaultInstalledOps,
    staleTime: Infinity,
    gcTime: Infinity,
  });
  const setInstalledOps = (updater: (prev: InstalledOpsStatus) => InstalledOpsStatus) => {
    queryClient.setQueryData(installedOpsQueryKey, (prev?: InstalledOpsStatus) =>
      updater(prev ?? defaultInstalledOps)
    );
  };

  const syncAllMutation = useSyncAllSkillsToTools();
  const [batchSyncOpen, setBatchSyncOpen] = useState(false);
  const [pendingToggleTools, setPendingToggleTools] = useState<Record<string, string>>({});
  const [uninstallingSkillIds, setUninstallingSkillIds] = useState<Set<string>>(() => new Set());

  const [activeTab, setActiveTab] = useState<"all" | "skills" | "plugins" | "marketplaces">("all");
  const [searchQuery, setSearchQuery] = useState("");
  const deferredSearchQuery = useDeferredValue(searchQuery);
  const { startTask, updateTask, finishTask, failTask } = useTaskQueue();
  const [pendingSkillIds, setPendingSkillIds] = useState<Set<string>>(() => new Set());
  const [selectMode, setSelectMode] = useState(false);
  const [selectedSkillIds, setSelectedSkillIds] = useState<Set<string>>(() => new Set());
  const [bulkSyncSelectedOpen, setBulkSyncSelectedOpen] = useState(false);
  const [bulkUninstallConfirmOpen, setBulkUninstallConfirmOpen] = useState(false);
  const [isBulkOperating, setIsBulkOperating] = useState(false);
  const [pendingCancelSync, setPendingCancelSync] = useState<{
    skillId: string;
    toolId: string;
    toolLabel: string;
  } | null>(null);

  const markSkillPending = useCallback((skillId: string, pending: boolean) => {
    setPendingSkillIds((prev) => {
      const next = new Set(prev);
      if (pending) next.add(skillId);
      else next.delete(skillId);
      return next;
    });
  }, []);
  const [selectedRepository, setSelectedRepository] = useState("all");
  const [selectedTool, setSelectedTool] = useState("all");
  const [showUpdatesOnly, setShowUpdatesOnly] = useState(false);
  const { data: agentTools = [] } = useAgentTools();
  const [isScanning, setIsScanning] = useState(false);
  const {
    uninstallingSkillId,
    uninstallingPluginId,
    pendingMarketplaceRemove,
    removingMarketplaceName,
  } = installedOps;

  const [availableUpdates, setAvailableUpdates] = useState<Map<string, string>>(() => {
    try {
      const stored = localStorage.getItem(AVAILABLE_UPDATES_KEY);
      if (stored) {
        const parsed = JSON.parse(stored);
        return new Map(Object.entries(parsed));
      }
    } catch (error) {
      console.error("[ERROR] 恢复更新状态失败:", error);
    }
    return new Map();
  });
  const [isCheckingUpdates, setIsCheckingUpdates] = useState(false);
  const [preparingUpdateSkillId, setPreparingUpdateSkillId] = useState<string | null>(null);
  const [confirmingUpdateSkillId, setConfirmingUpdateSkillId] = useState<string | null>(null);
  const [pendingUpdate, setPendingUpdate] = useState<{
    skill: Skill;
    report: SecurityReport;
    conflicts: string[];
  } | null>(null);
  const [pendingSkillPluginUpgrade, setPendingSkillPluginUpgrade] =
    useState<SkillPluginUpgradeCandidate | null>(null);
  const [pendingSkillUninstall, setPendingSkillUninstall] = useState<Skill | null>(null);

  const [availablePluginUpdates, setAvailablePluginUpdates] = useState<Map<string, string>>(() => {
    try {
      const stored = localStorage.getItem(AVAILABLE_PLUGIN_UPDATES_KEY);
      if (stored) {
        const parsed = JSON.parse(stored);
        return new Map(Object.entries(parsed));
      }
    } catch (error) {
      console.error("[ERROR] 恢复插件更新状态失败:", error);
    }
    return new Map();
  });
  const [isCheckingPluginUpdates, setIsCheckingPluginUpdates] = useState(false);
  const [updatingPluginId, setUpdatingPluginId] = useState<string | null>(null);

  const [availableMarketplaceUpdates, setAvailableMarketplaceUpdates] = useState<
    Map<string, string>
  >(() => {
    try {
      const stored = localStorage.getItem(AVAILABLE_MARKETPLACE_UPDATES_KEY);
      if (stored) {
        const parsed = JSON.parse(stored);
        return new Map(Object.entries(parsed));
      }
    } catch (error) {
      console.error("[ERROR] 恢复 Marketplace 更新状态失败:", error);
    }
    return new Map();
  });
  const [isCheckingMarketplaceUpdates, setIsCheckingMarketplaceUpdates] = useState(false);
  const [updatingMarketplaceName, setUpdatingMarketplaceName] = useState<string | null>(null);
  const [isCheckingAllUpdates, setIsCheckingAllUpdates] = useState(false);
  const [bulkUpdateProgress, setBulkUpdateProgress] = useState<{
    done: number;
    total: number;
  } | null>(null);

  const getLocalizedText = (text?: { en: string; zh: string }) => {
    if (!text) return "";
    return i18n.language === "zh" ? text.zh : text.en;
  };

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setShouldSyncPlugins(true);
    }, 250);
    return () => window.clearTimeout(timer);
  }, []);

  useEffect(() => {
    if (activeTab !== "all" && activeTab !== "skills") {
      setShouldLoadUpgradeCandidates(false);
      return;
    }

    const timer = window.setTimeout(
      () => {
        setShouldLoadUpgradeCandidates(true);
      },
      activeTab === "all" ? 1200 : 300
    );

    return () => window.clearTimeout(timer);
  }, [activeTab]);

  const marketplaceDescriptions = useMemo(() => {
    const map = new Map<string, string>();
    if (!featuredMarketplaces?.marketplace) return map;
    featuredMarketplaces.marketplace.forEach((category) => {
      category.marketplaces.forEach((marketplace) => {
        const description = getLocalizedText(marketplace.description);
        if (description) {
          map.set(marketplace.marketplace_name, description);
        }
      });
    });
    return map;
  }, [featuredMarketplaces, i18n.language]);

  useEffect(() => {
    try {
      if (availableUpdates.size > 0) {
        const obj = Object.fromEntries(availableUpdates);
        localStorage.setItem(AVAILABLE_UPDATES_KEY, JSON.stringify(obj));
      } else {
        localStorage.removeItem(AVAILABLE_UPDATES_KEY);
      }
    } catch (error) {
      console.error("[ERROR] 保存更新状态失败:", error);
    }
  }, [availableUpdates]);

  useEffect(() => {
    try {
      if (availablePluginUpdates.size > 0) {
        const obj = Object.fromEntries(availablePluginUpdates);
        localStorage.setItem(AVAILABLE_PLUGIN_UPDATES_KEY, JSON.stringify(obj));
      } else {
        localStorage.removeItem(AVAILABLE_PLUGIN_UPDATES_KEY);
      }
    } catch (error) {
      console.error("[ERROR] 保存插件更新状态失败:", error);
    }
  }, [availablePluginUpdates]);

  useEffect(() => {
    try {
      if (availableMarketplaceUpdates.size > 0) {
        const obj = Object.fromEntries(availableMarketplaceUpdates);
        localStorage.setItem(AVAILABLE_MARKETPLACE_UPDATES_KEY, JSON.stringify(obj));
      } else {
        localStorage.removeItem(AVAILABLE_MARKETPLACE_UPDATES_KEY);
      }
    } catch (error) {
      console.error("[ERROR] 保存 Marketplace 更新状态失败:", error);
    }
  }, [availableMarketplaceUpdates]);

  useEffect(() => {
    if (!installedSkills || availableUpdates.size === 0) return;
    const installedSkillIds = new Set(installedSkills.map((skill) => skill.id));
    const needsCleanup = Array.from(availableUpdates.keys()).some(
      (skillId) => !installedSkillIds.has(skillId)
    );
    if (needsCleanup) {
      setAvailableUpdates((prev) => {
        const newMap = new Map(prev);
        for (const skillId of newMap.keys()) {
          if (!installedSkillIds.has(skillId)) {
            newMap.delete(skillId);
          }
        }
        return newMap;
      });
    }
  }, [installedSkills, availableUpdates]);

  useEffect(() => {
    if (!allPlugins || availablePluginUpdates.size === 0) return;
    const installedPluginIds = new Set(allPlugins.filter((p) => p.installed).map((p) => p.id));
    const needsCleanup = Array.from(availablePluginUpdates.keys()).some(
      (pluginId) => !installedPluginIds.has(pluginId)
    );
    if (needsCleanup) {
      setAvailablePluginUpdates((prev) => {
        const newMap = new Map(prev);
        for (const pluginId of newMap.keys()) {
          if (!installedPluginIds.has(pluginId)) {
            newMap.delete(pluginId);
          }
        }
        return newMap;
      });
    }
  }, [allPlugins, availablePluginUpdates]);

  useEffect(() => {
    if (!claudeMarketplaces || availableMarketplaceUpdates.size === 0) return;
    const marketplaceNames = new Set(claudeMarketplaces.map((m) => m.name));
    const needsCleanup = Array.from(availableMarketplaceUpdates.keys()).some(
      (name) => !marketplaceNames.has(name)
    );
    if (needsCleanup) {
      setAvailableMarketplaceUpdates((prev) => {
        const newMap = new Map(prev);
        for (const name of newMap.keys()) {
          if (!marketplaceNames.has(name)) {
            newMap.delete(name);
          }
        }
        return newMap;
      });
    }
  }, [claudeMarketplaces, availableMarketplaceUpdates]);

  const checkUpdatesWithRefresh = async (options?: {
    silent?: boolean;
  }): Promise<{ count: number; error?: string }> => {
    let phase: "scanning" | "checking" = "scanning";
    try {
      // 第一步：刷新本地技能
      setIsScanning(true);
      // scanLocalSkills 发现并导入未追踪技能；随后强制按磁盘状态重建 linked_tools，
      // 确保 Claude Code / Codex 等软链图标即使在不重启的情况下也能正确点亮。
      const localSkills = await api.scanLocalSkills();
      await api.refreshSkillLinks();
      await Promise.all([
        queryClient.refetchQueries({ queryKey: INSTALLED_SKILLS_QUERY_KEY, exact: true }),
        queryClient.refetchQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true }),
        queryClient.refetchQueries({ queryKey: AGENT_TOOLS_KEY, exact: true }),
        queryClient.refetchQueries({ queryKey: SCAN_RESULTS_QUERY_KEY, exact: true }),
      ]);
      if (!options?.silent) {
        appToast.success(t("skills.installedPage.scanCompleted", { count: localSkills.length }));
      }
      setIsScanning(false);

      // 第二步：检查更新
      phase = "checking";
      setIsCheckingUpdates(true);
      const updates = await api.checkSkillsUpdates();
      const updateMap = new Map(updates.map(([skillId, latestSha]) => [skillId, latestSha]));
      setAvailableUpdates(updateMap);
      if (!options?.silent) {
        if (updates.length > 0) {
          appToast.success(t("skills.installedPage.updatesFound", { count: updates.length }));
        } else {
          appToast.success(t("skills.installedPage.noUpdates"));
        }
      }
      return { count: updates.length };
    } catch (error: any) {
      const message = error?.message || String(error);
      if (!options?.silent) {
        if (phase === "scanning") {
          appToast.error(t("skills.installedPage.scanFailed", { error: message }));
        } else {
          appToast.error(t("skills.installedPage.checkUpdatesFailed", { error: message }));
        }
      }
      return { count: 0, error: message };
    } finally {
      setIsScanning(false);
      setIsCheckingUpdates(false);
    }
  };

  const checkPluginUpdates = async (options?: {
    silent?: boolean;
  }): Promise<{ count: number; error?: string }> => {
    if (isCheckingPluginUpdates) return { count: 0 };
    setIsCheckingPluginUpdates(true);
    try {
      const updates = await api.checkPluginsUpdates();
      setAvailablePluginUpdates(new Map(updates));
      await queryClient.invalidateQueries({ queryKey: ["plugins"] });
      if (!options?.silent) {
        appToast.success(t("plugins.updates.checked", { count: updates.length }));
      }
      return { count: updates.length };
    } catch (error: any) {
      const message = error?.message || String(error);
      if (!options?.silent) {
        appToast.error(t("plugins.updates.checkFailed", { error: message }));
      }
      return { count: 0, error: message };
    } finally {
      setIsCheckingPluginUpdates(false);
    }
  };

  const checkMarketplaceUpdates = async (options?: {
    silent?: boolean;
  }): Promise<{ count: number; error?: string }> => {
    if (isCheckingMarketplaceUpdates) return { count: 0 };
    setIsCheckingMarketplaceUpdates(true);
    try {
      const updates = await api.checkMarketplacesUpdates();
      setAvailableMarketplaceUpdates(new Map(updates));
      await queryClient.invalidateQueries({ queryKey: ["claudeMarketplaces"] });
      if (!options?.silent) {
        appToast.success(t("plugins.marketplaces.updates.checked", { count: updates.length }));
      }
      return { count: updates.length };
    } catch (error: any) {
      const message = error?.message || String(error);
      if (!options?.silent) {
        appToast.error(t("plugins.marketplaces.updates.checkFailed", { error: message }));
      }
      return { count: 0, error: message };
    } finally {
      setIsCheckingMarketplaceUpdates(false);
    }
  };

  const checkAllUpdates = async () => {
    if (
      isCheckingAllUpdates ||
      isScanning ||
      isCheckingUpdates ||
      isCheckingPluginUpdates ||
      isCheckingMarketplaceUpdates
    ) {
      return;
    }
    setIsCheckingAllUpdates(true);
    try {
      const skillsResult = await checkUpdatesWithRefresh({ silent: true });
      const pluginsResult = await checkPluginUpdates({ silent: true });
      const marketplacesResult = await checkMarketplaceUpdates({ silent: true });
      const skillsCount = skillsResult?.count ?? 0;
      const pluginsCount = pluginsResult?.count ?? 0;
      const marketplacesCount = marketplacesResult?.count ?? 0;
      const total = skillsCount + pluginsCount + marketplacesCount;
      const failures: string[] = [];
      if (skillsResult?.error) failures.push(t("installed.checkUpdatesTargets.skills"));
      if (pluginsResult?.error) failures.push(t("installed.checkUpdatesTargets.plugins"));
      if (marketplacesResult?.error) failures.push(t("installed.checkUpdatesTargets.marketplaces"));
      if (failures.length > 0) {
        const separator = i18n.language === "zh" ? "、" : ", ";
        appToast.error(t("installed.checkUpdatesFailed", { targets: failures.join(separator) }));
        return;
      }
      if (total > 0) {
        setActiveTab("all");
        setSelectedRepository("all");
        setSearchQuery("");
        setShowUpdatesOnly(true);
        appToast.success(
          t("installed.checkUpdatesSummary", {
            skills: skillsCount,
            plugins: pluginsCount,
            marketplaces: marketplacesCount,
          })
        );
      } else {
        setShowUpdatesOnly(false);
        appToast.success(t("installed.checkUpdatesAllUpToDate"));
      }
    } finally {
      setIsCheckingAllUpdates(false);
    }
  };

  const updatePlugin = async (pluginId: string) => {
    if (updatingPluginId) return;
    setUpdatingPluginId(pluginId);
    try {
      const result = await api.updatePlugin(pluginId);
      const isUpdated = result.status === "updated";
      const isAlreadyLatest = result.status === "already_latest";

      if (isUpdated) {
        appToast.success(t("plugins.updates.updated"));
      } else if (isAlreadyLatest) {
        appToast.info(t("plugins.updates.alreadyLatest"));
      } else {
        appToast.error(t("plugins.updates.updateFailed"));
      }

      if (isUpdated || isAlreadyLatest) {
        setAvailablePluginUpdates((prev) => {
          const newMap = new Map(prev);
          newMap.delete(pluginId);
          return newMap;
        });
        await queryClient.invalidateQueries({ queryKey: ["plugins"] });
      }
    } catch (error: any) {
      appToast.error(
        t("plugins.updates.updateFailedWithError", { error: error.message || String(error) })
      );
    } finally {
      setUpdatingPluginId(null);
    }
  };

  const updateMarketplace = async (marketplaceName: string) => {
    if (updatingMarketplaceName) return;
    setUpdatingMarketplaceName(marketplaceName);
    try {
      const result = await api.updateMarketplace(marketplaceName);
      if (result.success) {
        appToast.success(t("plugins.marketplaces.updates.updated"));
        setAvailableMarketplaceUpdates((prev) => {
          const newMap = new Map(prev);
          newMap.delete(marketplaceName);
          return newMap;
        });
        await queryClient.invalidateQueries({ queryKey: ["claudeMarketplaces"] });
        await queryClient.invalidateQueries({ queryKey: ["plugins"] });
      } else {
        appToast.error(t("plugins.marketplaces.updates.updateFailed"));
      }
    } catch (error: any) {
      appToast.error(
        t("plugins.marketplaces.updates.updateFailedWithError", {
          error: error.message || String(error),
        })
      );
    } finally {
      setUpdatingMarketplaceName(null);
    }
  };

  const bulkUpdateAll = async () => {
    if (bulkUpdateProgress) return;

    const marketplaceTargets = Array.from(availableMarketplaceUpdates.keys());
    const pluginTargets = Array.from(availablePluginUpdates.keys());
    const skillTargets = Array.from(availableUpdates.keys());
    const total = marketplaceTargets.length + pluginTargets.length + skillTargets.length;
    if (total === 0) return;

    let done = 0;
    let success = 0;
    let skipped = 0;
    const failures: string[] = [];

    setBulkUpdateProgress({ done, total });
    const bulkTaskId = startTask(t("installed.updatesFocus.bulkUpdate"), { done: 0, total });

    const advance = () => {
      done += 1;
      setBulkUpdateProgress({ done, total });
      updateTask(bulkTaskId, { progress: { done, total } });
    };

    const pluginById = new Map(allPlugins.map((p) => [p.id, p]));
    const skillById = new Map(normalizedInstalledSkills.map((s) => [s.id, s]));

    for (const name of marketplaceTargets) {
      try {
        const result = await api.updateMarketplace(name);
        if (result.success) {
          success += 1;
          setAvailableMarketplaceUpdates((prev) => {
            const next = new Map(prev);
            next.delete(name);
            return next;
          });
        } else {
          failures.push(name);
        }
      } catch {
        failures.push(name);
      }
      advance();
    }

    for (const pluginId of pluginTargets) {
      const displayName = pluginById.get(pluginId)?.name ?? pluginId;
      try {
        const result = await api.updatePlugin(pluginId);
        if (result.status === "updated" || result.status === "already_latest") {
          success += 1;
          setAvailablePluginUpdates((prev) => {
            const next = new Map(prev);
            next.delete(pluginId);
            return next;
          });
        } else {
          failures.push(displayName);
        }
      } catch {
        failures.push(displayName);
      }
      advance();
    }

    // Skills: only auto-update items with no security risk and no conflicts; the rest stay marked for manual review.
    for (const skillId of skillTargets) {
      const displayName = skillById.get(skillId)?.name ?? skillId;
      try {
        const [report, conflicts] = await api.prepareSkillUpdate(skillId, i18n.language);
        const isClean =
          report.level === "Safe" &&
          !report.blocked &&
          (report.hard_trigger_issues?.length ?? 0) === 0 &&
          !report.partial_scan &&
          conflicts.length === 0;
        if (isClean) {
          try {
            await api.confirmSkillUpdate(skillId, false, false);
            success += 1;
            setAvailableUpdates((prev) => {
              const next = new Map(prev);
              next.delete(skillId);
              return next;
            });
          } catch {
            failures.push(displayName);
          }
        } else {
          // Release backend state held by prepareSkillUpdate; the update marker stays so the user can handle it manually.
          await api.cancelSkillUpdate(skillId).catch(() => {});
          skipped += 1;
        }
      } catch {
        failures.push(displayName);
      }
      advance();
    }

    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["plugins"] }),
      queryClient.invalidateQueries({ queryKey: ["claudeMarketplaces"], exact: true }),
      queryClient.refetchQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true }),
      queryClient.refetchQueries({ queryKey: INSTALLED_SKILLS_QUERY_KEY, exact: true }),
      queryClient.refetchQueries({ queryKey: SCAN_RESULTS_QUERY_KEY, exact: true }),
    ]);

    setBulkUpdateProgress(null);

    const failed = failures.length;
    if (failed === 0 && skipped === 0) {
      finishTask(bulkTaskId, t("installed.updatesFocus.bulkAllSuccess", { success }));
      appToast.success(t("installed.updatesFocus.bulkAllSuccess", { success }));
    } else if (failed === 0) {
      finishTask(bulkTaskId, t("installed.updatesFocus.bulkSummary", { success, skipped, failed }));
      appToast.success(t("installed.updatesFocus.bulkSummary", { success, skipped, failed }));
      appToast.info(t("installed.updatesFocus.bulkSkippedHint", { count: skipped }));
    } else {
      const summary =
        skipped > 0
          ? t("installed.updatesFocus.bulkSummary", { success, skipped, failed })
          : t("installed.updatesFocus.bulkSummaryNoSkip", { success, failed });
      const names = formatFailurePreview(failures, i18n.language);
      failTask(bulkTaskId, summary);
      appToast.error(`${summary} · ${t("installed.updatesFocus.bulkFailedItems", { names })}`);
      if (skipped > 0) {
        appToast.info(t("installed.updatesFocus.bulkSkippedHint", { count: skipped }));
      }
    }
  };

  const normalizedInstalledSkills = useMemo(
    () => normalizeInstalledSkills(installedSkills ?? []),
    [installedSkills]
  );

  // 只去重同一 DB 记录，避免把不同来源的同名 skill 合并到同一个操作目标。
  const mergedInstalledSkills = useMemo(
    () => groupSkillsByName(normalizedInstalledSkills),
    [normalizedInstalledSkills]
  );

  const { data: skillPluginUpgradeCandidates = [] } = useQuery<SkillPluginUpgradeCandidate[]>({
    queryKey: ["skillPluginUpgradeCandidates"],
    queryFn: () => api.getSkillPluginUpgradeCandidates(),
    enabled: shouldLoadUpgradeCandidates,
    staleTime: 60_000,
  });

  const skillPluginUpgradeByName = useMemo(() => {
    const map = new Map<string, SkillPluginUpgradeCandidate>();
    for (const candidate of skillPluginUpgradeCandidates) {
      if (!candidate.skill_name) continue;
      map.set(candidate.skill_name.toLowerCase(), candidate);
    }
    return map;
  }, [skillPluginUpgradeCandidates]);

  const installedPlugins = useMemo(() => {
    return allPlugins.filter((plugin) => plugin.installed);
  }, [allPlugins]);

  const isLoading = isSkillsLoading || isPluginsLoading;
  const updateCounts = useMemo(
    () => ({
      skills: availableUpdates.size,
      plugins: availablePluginUpdates.size,
      marketplaces: availableMarketplaceUpdates.size,
      total: availableUpdates.size + availablePluginUpdates.size + availableMarketplaceUpdates.size,
    }),
    [availableMarketplaceUpdates, availablePluginUpdates, availableUpdates]
  );

  const installedMarketplaces = useMemo<InstalledMarketplace[]>(() => {
    const byMarketplace = new Map<string, { name: string; repoUrl: string; plugins: Plugin[] }>();

    const upsertMarketplace = (name: string, repoUrl: string) => {
      const existing = byMarketplace.get(name);
      if (existing) {
        if (!existing.repoUrl && repoUrl) existing.repoUrl = repoUrl;
        return;
      }
      byMarketplace.set(name, { name, repoUrl, plugins: [] });
    };

    // 只展示“已安装/已配置”的 marketplaces：
    // 1) Claude CLI 已配置的 marketplaces（包含非本程序添加的）
    claudeMarketplaces.forEach((m) => {
      const repoUrl =
        m.repository_url ||
        (m.repo ? (m.repo.startsWith("http") ? m.repo : `https://github.com/${m.repo}`) : "");
      upsertMarketplace(m.name, repoUrl);
    });

    // 2) 回退：若 CLI 列表缺失，也至少展示已安装插件所属的 marketplace
    installedPlugins.forEach((plugin) => {
      if (!plugin.marketplace_name) return;
      upsertMarketplace(plugin.marketplace_name, plugin.repository_url || "");
    });

    // 再合并 DB 里的插件信息与安装数量
    allPlugins.forEach((plugin) => {
      if (!plugin.marketplace_name) return;
      const key = plugin.marketplace_name;
      const existing = byMarketplace.get(key);
      if (!existing) return;
      existing.plugins.push(plugin);
      if (!existing.repoUrl && plugin.repository_url) existing.repoUrl = plugin.repository_url;
    });

    return Array.from(byMarketplace.values())
      .map((marketplace) => {
        const installedCount = marketplace.plugins.filter((p) => p.installed).length;
        return {
          ...marketplace,
          installedCount,
          totalCount: marketplace.plugins.length,
        };
      })
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [allPlugins, claudeMarketplaces, installedPlugins]);
  const pageBusyMessage = useMemo(() => {
    if (
      isCheckingAllUpdates ||
      isScanning ||
      isCheckingUpdates ||
      isCheckingPluginUpdates ||
      isCheckingMarketplaceUpdates
    ) {
      return t("installed.busy.checkUpdates");
    }
    if (preparingUpdateSkillId) {
      const skill = normalizedInstalledSkills.find((item) => item.id === preparingUpdateSkillId);
      return t("installed.busy.prepareSkillUpdate", { name: skill?.name ?? "" });
    }
    if (confirmingUpdateSkillId) {
      const skill = normalizedInstalledSkills.find((item) => item.id === confirmingUpdateSkillId);
      return t("installed.busy.applySkillUpdate", { name: skill?.name ?? "" });
    }
    if (uninstallingSkillId) {
      const skill = normalizedInstalledSkills.find((item) => item.id === uninstallingSkillId);
      return t("installed.busy.uninstallSkill", { name: skill?.name ?? "" });
    }
    if (uninstallingPluginId) {
      const plugin = installedPlugins.find((item) => item.id === uninstallingPluginId);
      return t("installed.busy.uninstallPlugin", { name: plugin?.name ?? "" });
    }
    if (updatingPluginId) {
      const plugin = installedPlugins.find((item) => item.id === updatingPluginId);
      return t("installed.busy.updatePlugin", { name: plugin?.name ?? "" });
    }
    if (updatingMarketplaceName) {
      return t("installed.busy.updateMarketplace", { name: updatingMarketplaceName });
    }
    if (removingMarketplaceName) {
      return t("installed.busy.removeMarketplace", { name: removingMarketplaceName });
    }
    return null;
  }, [
    confirmingUpdateSkillId,
    installedPlugins,
    isCheckingAllUpdates,
    isCheckingMarketplaceUpdates,
    isCheckingPluginUpdates,
    isCheckingUpdates,
    isScanning,
    normalizedInstalledSkills,
    preparingUpdateSkillId,
    removingMarketplaceName,
    t,
    uninstallingPluginId,
    uninstallingSkillId,
    updatingMarketplaceName,
    updatingPluginId,
  ]);

  useEffect(() => {
    if (updateCounts.total === 0 && showUpdatesOnly) {
      setShowUpdatesOnly(false);
    }
  }, [showUpdatesOnly, updateCounts.total]);

  const tabCounts = useMemo(
    () => ({
      all: mergedInstalledSkills.length + installedPlugins.length + installedMarketplaces.length,
      skills: mergedInstalledSkills.length,
      plugins: installedPlugins.length,
      marketplaces: installedMarketplaces.length,
    }),
    [installedMarketplaces.length, installedPlugins.length, mergedInstalledSkills.length]
  );

  const repositoryOptions: CyberSelectOption[] = useMemo(() => {
    if (activeTab === "marketplaces") return [];

    const items =
      activeTab === "skills"
        ? mergedInstalledSkills.map((skill) => ({ owner: skill.repository_owner || "unknown" }))
        : activeTab === "plugins"
          ? installedPlugins.map((plugin) => ({ owner: plugin.repository_owner || "unknown" }))
          : [
              ...mergedInstalledSkills.map((skill) => ({
                owner: skill.repository_owner || "unknown",
              })),
              ...installedPlugins.map((plugin) => ({
                owner: plugin.repository_owner || "unknown",
              })),
              ...installedMarketplaces.map((marketplace) => ({
                owner: getMarketplaceOwner(marketplace.repoUrl),
              })),
            ];

    if (!items || items.length === 0) {
      return [{ value: "all", label: `${t("skills.marketplace.allSources")} (0)` }];
    }

    const ownerMap = new Map<string, number>();
    items.forEach((item) => {
      ownerMap.set(item.owner, (ownerMap.get(item.owner) || 0) + 1);
    });

    const repos = Array.from(ownerMap.entries())
      .map(([owner, count]) => ({
        owner,
        count,
        displayName: owner === "local" ? t("skills.marketplace.localRepo") : `@${owner}`,
      }))
      .sort((a, b) => a.displayName.localeCompare(b.displayName));

    return [
      { value: "all", label: `${t("skills.marketplace.allSources")} (${items.length})` },
      ...repos.map((repo) => ({
        value: repo.owner,
        label: `${repo.displayName} (${repo.count})`,
      })),
    ];
  }, [activeTab, installedPlugins, installedMarketplaces, mergedInstalledSkills, i18n.language, t]);

  const toolFilterOptions: CyberSelectOption[] = useMemo(() => {
    if (activeTab !== "all" && activeTab !== "skills") return [];
    const options: CyberSelectOption[] = [
      { value: "all", label: t("installed_skills.all_tools", "全部工具") },
    ];
    for (const tool of agentTools) {
      if (tool.present || tool.skill_count > 0) {
        options.push({ value: tool.id, label: tool.label });
      }
    }
    return options;
  }, [activeTab, agentTools, t]);

  const toolPathMap = useMemo(() => buildToolPathMap(agentTools), [agentTools]);

  const filteredSkills = useMemo(() => {
    if (activeTab !== "skills") return [];
    let items = mergedInstalledSkills;
    const query = deferredSearchQuery.trim().toLowerCase();

    if (selectedTool !== "all") {
      items = items.filter((skill) => getDisplayedToolIds(skill).includes(selectedTool));
    }

    if (selectedRepository !== "all") {
      items = items.filter((skill) => (skill.repository_owner || "unknown") === selectedRepository);
    }

    if (showUpdatesOnly) {
      items = items.filter((skill) => availableUpdates.has(skill.id));
    }

    if (query) {
      items = items.filter((skill) => {
        const nameMatch = skill.name.toLowerCase().includes(query);
        const descriptionMatch = skill.description?.toLowerCase().includes(query);
        return nameMatch || descriptionMatch;
      });
    }

    return [...items].sort((a, b) => {
      const updateDelta = Number(availableUpdates.has(b.id)) - Number(availableUpdates.has(a.id));
      if (updateDelta !== 0) return updateDelta;
      if (query) {
        const aRank = a.name.toLowerCase().includes(query) ? 0 : 1;
        const bRank = b.name.toLowerCase().includes(query) ? 0 : 1;
        if (aRank !== bRank) return aRank - bRank;
      }
      const timeA = a.installed_at ? new Date(a.installed_at).getTime() : 0;
      const timeB = b.installed_at ? new Date(b.installed_at).getTime() : 0;
      if (timeA !== timeB) return timeB - timeA;
      return a.name.localeCompare(b.name);
    });
  }, [
    activeTab,
    availableUpdates,
    deferredSearchQuery,
    mergedInstalledSkills,
    selectedRepository,
    selectedTool,
    showUpdatesOnly,
  ]);

  const filteredPlugins = useMemo(() => {
    if (activeTab !== "plugins") return [];
    let items = installedPlugins;
    const query = deferredSearchQuery.trim().toLowerCase();

    if (selectedRepository !== "all") {
      items = items.filter(
        (plugin) => (plugin.repository_owner || "unknown") === selectedRepository
      );
    }

    if (showUpdatesOnly) {
      items = items.filter((plugin) => availablePluginUpdates.has(plugin.id));
    }

    if (query) {
      items = items.filter((plugin) => {
        const nameMatch = plugin.name.toLowerCase().includes(query);
        const descriptionMatch = plugin.description?.toLowerCase().includes(query);
        return nameMatch || descriptionMatch;
      });
    }

    return [...items].sort((a, b) => {
      const updateDelta =
        Number(availablePluginUpdates.has(b.id)) - Number(availablePluginUpdates.has(a.id));
      if (updateDelta !== 0) return updateDelta;
      if (query) {
        const aRank = a.name.toLowerCase().includes(query) ? 0 : 1;
        const bRank = b.name.toLowerCase().includes(query) ? 0 : 1;
        if (aRank !== bRank) return aRank - bRank;
      }
      const timeA = a.installed_at ? new Date(a.installed_at).getTime() : 0;
      const timeB = b.installed_at ? new Date(b.installed_at).getTime() : 0;
      if (timeA !== timeB) return timeB - timeA;
      return a.name.localeCompare(b.name);
    });
  }, [
    activeTab,
    availablePluginUpdates,
    deferredSearchQuery,
    installedPlugins,
    selectedRepository,
    showUpdatesOnly,
  ]);

  const filteredMarketplaces = useMemo(() => {
    if (activeTab !== "marketplaces") return [];
    let items = installedMarketplaces;
    const query = deferredSearchQuery.trim().toLowerCase();

    if (showUpdatesOnly) {
      items = items.filter((marketplace) => availableMarketplaceUpdates.has(marketplace.name));
    }

    if (query) {
      items = items.filter((m) => {
        const description = marketplaceDescriptions.get(m.name);
        return (
          m.name.toLowerCase().includes(query) ||
          (description ? description.toLowerCase().includes(query) : false)
        );
      });
    }

    return [...items].sort((a, b) => {
      const updateDelta =
        Number(availableMarketplaceUpdates.has(b.name)) -
        Number(availableMarketplaceUpdates.has(a.name));
      if (updateDelta !== 0) return updateDelta;
      if (query) {
        const aRank = a.name.toLowerCase().includes(query) ? 0 : 1;
        const bRank = b.name.toLowerCase().includes(query) ? 0 : 1;
        if (aRank !== bRank) return aRank - bRank;
      }
      return a.name.localeCompare(b.name);
    });
  }, [
    activeTab,
    availableMarketplaceUpdates,
    deferredSearchQuery,
    installedMarketplaces,
    marketplaceDescriptions,
    showUpdatesOnly,
  ]);

  const filteredAllItems = useMemo<InstalledEntry[]>(() => {
    if (activeTab !== "all") return [];
    const items: InstalledEntry[] = [
      ...mergedInstalledSkills.map((skill): InstalledEntry => ({ kind: "skill", item: skill })),
      ...installedPlugins.map((plugin): InstalledEntry => ({ kind: "plugin", item: plugin })),
      ...installedMarketplaces.map(
        (marketplace): InstalledEntry => ({
          kind: "marketplace",
          item: marketplace,
        })
      ),
    ];

    if (!items.length) return [];

    const query = deferredSearchQuery.trim().toLowerCase();

    const filtered = items.filter((entry) => {
      const owner =
        entry.kind === "marketplace"
          ? getMarketplaceOwner(entry.item.repoUrl)
          : entry.item.repository_owner || "unknown";
      const matchesRepo = selectedRepository === "all" || owner === selectedRepository;

      const description =
        entry.kind === "marketplace"
          ? marketplaceDescriptions.get(entry.item.name)
          : entry.item.description;
      const marketplaceName =
        entry.kind === "plugin" ? (entry.item.marketplace_name?.toLowerCase() ?? "") : "";

      const matchesSearch =
        !query ||
        entry.item.name.toLowerCase().includes(query) ||
        (description ? description.toLowerCase().includes(query) : false) ||
        (marketplaceName && marketplaceName.includes(query));

      const matchesUpdate =
        !showUpdatesOnly ||
        (entry.kind === "skill" && availableUpdates.has(entry.item.id)) ||
        (entry.kind === "plugin" && availablePluginUpdates.has(entry.item.id)) ||
        (entry.kind === "marketplace" && availableMarketplaceUpdates.has(entry.item.name));

      const matchesTool =
        selectedTool === "all" ||
        (entry.kind === "skill" && getDisplayedToolIds(entry.item).includes(selectedTool)) ||
        (entry.kind === "plugin" && getDisplayedPluginToolIds(entry.item).includes(selectedTool));

      return matchesSearch && matchesRepo && matchesUpdate && matchesTool;
    });

    return [...filtered].sort((a, b) => {
      const aHasUpdate =
        (a.kind === "skill" && availableUpdates.has(a.item.id)) ||
        (a.kind === "plugin" && availablePluginUpdates.has(a.item.id)) ||
        (a.kind === "marketplace" && availableMarketplaceUpdates.has(a.item.name));
      const bHasUpdate =
        (b.kind === "skill" && availableUpdates.has(b.item.id)) ||
        (b.kind === "plugin" && availablePluginUpdates.has(b.item.id)) ||
        (b.kind === "marketplace" && availableMarketplaceUpdates.has(b.item.name));
      const updateDelta = Number(bHasUpdate) - Number(aHasUpdate);
      if (updateDelta !== 0) return updateDelta;
      if (query) {
        const aRank = a.item.name.toLowerCase().includes(query) ? 0 : 1;
        const bRank = b.item.name.toLowerCase().includes(query) ? 0 : 1;
        if (aRank !== bRank) return aRank - bRank;
      }
      return a.item.name.localeCompare(b.item.name);
    });
  }, [
    activeTab,
    availableMarketplaceUpdates,
    availablePluginUpdates,
    availableUpdates,
    deferredSearchQuery,
    installedMarketplaces,
    installedPlugins,
    marketplaceDescriptions,
    mergedInstalledSkills,
    selectedRepository,
    selectedTool,
    showUpdatesOnly,
  ]);

  const focusUpdateItems = (tab: "all" | "skills" | "plugins" | "marketplaces") => {
    setActiveTab(tab);
    setShowUpdatesOnly(true);
    setSelectedRepository("all");
    setSelectedTool("all");
    setSearchQuery("");
  };

  const invalidateSkillCaches = useCallback(
    () =>
      Promise.all([
        queryClient.invalidateQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true }),
        queryClient.invalidateQueries({ queryKey: INSTALLED_SKILLS_QUERY_KEY, exact: true }),
        queryClient.invalidateQueries({ queryKey: SCAN_RESULTS_QUERY_KEY, exact: true }),
      ]),
    [queryClient]
  );

  const executeSkillUninstall = async (skill: Skill) => {
    const operationSkillIds = getOperationSkillIds(skill);
    const idSet = new Set([skill.id, ...operationSkillIds]);
    markSkillPending(skill.id, true);
    uninstallingSkillIdsRef.current.add(skill.id);
    setUninstallingSkillIds(new Set(uninstallingSkillIdsRef.current));
    setInstalledOps((prev) => ({ ...prev, uninstallingSkillId: skill.id }));

    await queryClient.cancelQueries({ queryKey: INSTALLED_SKILLS_QUERY_KEY, exact: true });
    const currentCached = queryClient.getQueryData<Skill[]>(INSTALLED_SKILLS_QUERY_KEY) ?? [];
    const removedItems = currentCached.filter((item) => idSet.has(item.id));
    queryClient.setQueryData<Skill[]>(INSTALLED_SKILLS_QUERY_KEY, (curr) => {
      if (!curr) return curr;
      return curr.filter((item) => !idSet.has(item.id));
    });

    try {
      const results = await Promise.allSettled(
        operationSkillIds.map((id) => api.uninstallSkill(id))
      );
      const errors = results
        .filter((r): r is PromiseRejectedResult => r.status === "rejected")
        .map((r) => r.reason?.message || String(r.reason));
      if (errors.length === 0) {
        setSelectedSkillIds((prev) => {
          if (!prev.has(skill.id)) return prev;
          const next = new Set(prev);
          next.delete(skill.id);
          return next;
        });
        await invalidateSkillCaches();
        appToast.success(t("skills.toast.uninstalled"));
      } else {
        if (removedItems.length > 0) {
          queryClient.setQueryData<Skill[]>(INSTALLED_SKILLS_QUERY_KEY, (curr) => {
            if (!curr) return curr;
            const existingIds = new Set(curr.map((item) => item.id));
            const restored = removedItems.filter((item) => !existingIds.has(item.id));
            return restored.length > 0 ? [...restored, ...curr] : curr;
          });
        }
        await invalidateSkillCaches();
        appToast.error(`${t("skills.toast.uninstallFailed")}: ${errors.join("; ")}`);
      }
    } finally {
      markSkillPending(skill.id, false);
      uninstallingSkillIdsRef.current.delete(skill.id);
      const remaining = Array.from(uninstallingSkillIdsRef.current);
      setUninstallingSkillIds(new Set(remaining));
      setInstalledOps((ops) => ({
        ...ops,
        uninstallingSkillId: remaining.length > 0 ? remaining[0] : null,
      }));
    }
  };

  const baseOperationPending =
    bulkUpdateProgress !== null || isBulkOperating || syncAllMutation.isPending;

  const executeToggleSkillTool = useCallback(
    async (skill: Skill, toolId: string, active: boolean) => {
      const current = skill.is_local_only
        ? getDisplayedToolIds(skill).filter((id) => id !== "agents")
        : (skill.linked_tools ?? []);
      const allSkillIds = getOperationSkillIds(skill);
      const idSet = new Set([skill.id, ...allSkillIds]);
      const targetTools =
        toolId === "agents"
          ? current
          : active
            ? current.filter((id) => id !== toolId)
            : [...new Set([...current, toolId])];
      const promoteToUniversal = toolId === "agents" || (!active && targetTools.length > 0);

      activeSyncOpsRef.current += 1;
      markSkillPending(skill.id, true);
      setPendingToggleTools((prev) => ({ ...prev, [skill.id]: toolId }));
      await queryClient.cancelQueries({ queryKey: INSTALLED_SKILLS_QUERY_KEY, exact: true });

      const cachedSkills = queryClient.getQueryData<Skill[]>(INSTALLED_SKILLS_QUERY_KEY) ?? [];
      const previousById = new Map<string, Skill>();
      for (const item of cachedSkills) {
        if (idSet.has(item.id)) {
          previousById.set(item.id, item);
        }
      }
      queryClient.setQueryData<Skill[]>(INSTALLED_SKILLS_QUERY_KEY, (curr) => {
        if (!curr) return curr;
        return curr.map((item) => {
          if (!idSet.has(item.id)) return item;
          return {
            ...item,
            linked_tools: targetTools,
            is_local_only: promoteToUniversal ? false : item.is_local_only,
          };
        });
      });

      try {
        for (const sid of allSkillIds) {
          await api.syncSkillToTools(sid, targetTools);
        }
        appToast.success(
          toolId === "agents"
            ? t("installed_skills.promoted_to_universal", "已提升到通用目录")
            : active
              ? t("installed_skills.sync_removed", "已移除同步")
              : t("installed_skills.sync_success", "同步成功")
        );
      } catch (e: unknown) {
        if (previousById.size > 0) {
          queryClient.setQueryData<Skill[]>(INSTALLED_SKILLS_QUERY_KEY, (curr) =>
            curr ? curr.map((item) => previousById.get(item.id) ?? item) : curr
          );
        }
        const msg = e instanceof Error ? e.message : String(e);
        appToast.error(t("installed_skills.operation_failed", { error: msg }));
      } finally {
        activeSyncOpsRef.current = Math.max(0, activeSyncOpsRef.current - 1);
        if (activeSyncOpsRef.current === 0) {
          void Promise.all([
            invalidateSkillCaches(),
            queryClient.invalidateQueries({ queryKey: AGENT_TOOLS_KEY, exact: true }),
          ]);
        }
        markSkillPending(skill.id, false);
        setPendingToggleTools((prev) => {
          if (!(skill.id in prev)) return prev;
          const next = { ...prev };
          delete next[skill.id];
          return next;
        });
      }
    },
    [invalidateSkillCaches, markSkillPending, queryClient, t]
  );

  const visibleSelectableSkills = useMemo(() => {
    if (activeTab === "skills") return filteredSkills;
    if (activeTab === "all") {
      return filteredAllItems
        .filter((entry): entry is { kind: "skill"; item: Skill } => entry.kind === "skill")
        .map((entry) => entry.item);
    }
    return [];
  }, [activeTab, filteredAllItems, filteredSkills]);

  const effectiveSelectedSkills = useMemo(
    () => visibleSelectableSkills.filter((skill) => selectedSkillIds.has(skill.id)),
    [selectedSkillIds, visibleSelectableSkills]
  );

  useEffect(() => {
    if (activeTab !== "all" && activeTab !== "skills") {
      setSelectMode((prev) => (prev ? false : prev));
      setSelectedSkillIds((prev) => (prev.size === 0 ? prev : new Set()));
      return;
    }
    const visibleIds = new Set(visibleSelectableSkills.map((skill) => skill.id));
    setSelectedSkillIds((prev) => {
      if (prev.size === 0) return prev;
      let changed = false;
      const next = new Set<string>();
      for (const id of prev) {
        if (visibleIds.has(id)) next.add(id);
        else changed = true;
      }
      return changed ? next : prev;
    });
  }, [activeTab, visibleSelectableSkills]);

  useEffect(() => {
    if (listContainerRef.current) {
      listContainerRef.current.scrollTop = 0;
    }
  }, [activeTab, selectedRepository, selectedTool, showUpdatesOnly, deferredSearchQuery]);

  const toggleSkillSelection = useCallback((skillId: string) => {
    setSelectedSkillIds((prev) => {
      const next = new Set(prev);
      if (next.has(skillId)) next.delete(skillId);
      else next.add(skillId);
      return next;
    });
  }, []);

  const executeBulkSyncSelected = async (tools: string[]) => {
    const targets = effectiveSelectedSkills;
    if (targets.length === 0) return;
    setIsBulkOperating(true);
    const taskId = startTask(t("installed_skills.bulk_sync_selected", { count: targets.length }), {
      done: 0,
      total: targets.length,
    });
    let done = 0;
    const errors: string[] = [];
    try {
      for (const skill of targets) {
        try {
          for (const sid of getOperationSkillIds(skill)) {
            await api.syncSkillToTools(sid, tools);
          }
        } catch (err: unknown) {
          errors.push(`${skill.name}: ${err instanceof Error ? err.message : String(err)}`);
        }
        done += 1;
        updateTask(taskId, { progress: { done, total: targets.length } });
      }
      await Promise.all([
        invalidateSkillCaches(),
        queryClient.invalidateQueries({ queryKey: AGENT_TOOLS_KEY, exact: true }),
      ]);
      if (errors.length === 0) {
        finishTask(taskId);
        appToast.success(t("installed_skills.batch_sync_complete", "批量同步完成"));
      } else {
        failTask(taskId, `${errors.length}/${targets.length}: ${errors.join("; ")}`);
        appToast.error(t("installed_skills.batch_sync_failed", { error: errors.join("; ") }));
      }
      setBulkSyncSelectedOpen(false);
      setSelectedSkillIds(new Set());
      setSelectMode(false);
    } finally {
      setIsBulkOperating(false);
    }
  };

  const executeBulkUninstallSelected = async () => {
    const targets = effectiveSelectedSkills;
    if (targets.length === 0) return;
    setIsBulkOperating(true);
    const taskId = startTask(
      t("installed_skills.bulk_uninstall_selected", { count: targets.length }),
      { done: 0, total: targets.length }
    );
    let done = 0;
    const errors: string[] = [];
    try {
      for (const skill of targets) {
        try {
          for (const sid of getOperationSkillIds(skill)) {
            await api.uninstallSkill(sid);
          }
        } catch (err: unknown) {
          errors.push(`${skill.name}: ${err instanceof Error ? err.message : String(err)}`);
        }
        done += 1;
        updateTask(taskId, { progress: { done, total: targets.length } });
      }
      await invalidateSkillCaches();
      if (errors.length === 0) {
        finishTask(taskId);
        appToast.success(t("skills.toast.uninstalled"));
      } else {
        failTask(taskId, `${errors.length}/${targets.length}: ${errors.join("; ")}`);
        appToast.error(`${t("skills.toast.uninstallFailed")}: ${errors.join("; ")}`);
      }
      setBulkUninstallConfirmOpen(false);
      setSelectedSkillIds(new Set());
      setSelectMode(false);
    } finally {
      setIsBulkOperating(false);
    }
  };

  const renderSkillCard = (skill: Skill, _index: number) => {
    const upgradeCandidate = skillPluginUpgradeByName.get(skill.name.toLowerCase());
    const cardBusy =
      baseOperationPending ||
      pendingSkillIds.has(skill.id) ||
      preparingUpdateSkillId === skill.id ||
      confirmingUpdateSkillId === skill.id;
    return (
      <InstalledSkillCard
        key={`skill-${skill.id}`}
        skill={skill}
        pluginUpgradeCandidate={upgradeCandidate}
        onShowPluginUpgrade={() => {
          if (upgradeCandidate) setPendingSkillPluginUpgrade(upgradeCandidate);
        }}
        onUninstall={() => setPendingSkillUninstall(skill)}
        onUninstallPath={(path: string) => {
          uninstallPathMutation.mutate(
            { skillId: skill.id, path },
            {
              onSuccess: () => appToast.success(t("skills.toast.uninstalled")),
              onError: (error: unknown) => {
                const msg = error instanceof Error ? error.message : String(error);
                appToast.error(`${t("skills.toast.uninstallFailed")}: ${msg}`);
              },
            }
          );
        }}
        onUpdate={async () => {
          try {
            setPreparingUpdateSkillId(skill.id);
            const [report, conflicts] = await api.prepareSkillUpdate(skill.id, i18n.language);
            setPreparingUpdateSkillId(null);
            cancelledUpdateRef.current = null;
            setPendingUpdate({ skill, report, conflicts });
            if (!isActiveRef.current) {
              appToast.info(t("skills.installedPage.updateScanResult"));
            }
          } catch (error: unknown) {
            setPreparingUpdateSkillId(null);
            const msg = error instanceof Error ? error.message : String(error);
            appToast.error(`${t("skills.toast.updateFailed")}: ${msg}`);
          }
        }}
        onToggleTool={(toolId, active) => void executeToggleSkillTool(skill, toolId, active)}
        onRequestCancelSync={(toolId, toolLabel) =>
          setPendingCancelSync({ skillId: skill.id, toolId, toolLabel })
        }
        toolPathMap={toolPathMap}
        pendingToolId={pendingToggleTools[skill.id] ?? null}
        hasUpdate={availableUpdates.has(skill.id)}
        isUninstalling={uninstallingSkillIds.has(skill.id)}
        isPreparingUpdate={preparingUpdateSkillId === skill.id}
        isApplyingUpdate={confirmingUpdateSkillId === skill.id}
        isAnyOperationPending={cardBusy}
        selectable={selectMode}
        selected={selectedSkillIds.has(skill.id)}
        onToggleSelect={() => toggleSkillSelection(skill.id)}
      />
    );
  };

  const renderPluginCard = (plugin: Plugin) => (
    <InstalledPluginCard
      key={`plugin-${plugin.id}`}
      plugin={plugin}
      hasUpdate={availablePluginUpdates.has(plugin.id)}
      latestVersion={availablePluginUpdates.get(plugin.id)}
      isUpdating={updatingPluginId === plugin.id}
      isUninstalling={uninstallingPluginId === plugin.id}
      isAnyOperationPending={
        baseOperationPending ||
        preparingUpdateSkillId !== null ||
        confirmingUpdateSkillId !== null ||
        removingMarketplaceName !== null
      }
      onUpdate={() => updatePlugin(plugin.id)}
      onUninstall={async () => {
        try {
          setInstalledOps((prev) => ({ ...prev, uninstallingPluginId: plugin.id }));
          const result = await uninstallPluginMutation.mutateAsync(plugin.id);
          if (result.success) {
            appToast.success(t("plugins.toast.uninstalled"));
          } else {
            appToast.error(t("plugins.toast.uninstallFailed"));
          }
        } catch (error: any) {
          appToast.error(
            `${t("plugins.toast.uninstallFailed")}: ${error?.message || String(error)}`
          );
        } finally {
          setInstalledOps((prev) => ({ ...prev, uninstallingPluginId: null }));
        }
      }}
    />
  );

  const renderMarketplaceCard = (marketplace: InstalledMarketplace) => (
    <InstalledMarketplaceCard
      key={`marketplace-${marketplace.name}`}
      marketplaceName={marketplace.name}
      marketplaceRepo={marketplace.repoUrl}
      description={marketplaceDescriptions.get(marketplace.name)}
      installedCount={marketplace.installedCount}
      totalCount={marketplace.totalCount}
      hasUpdate={availableMarketplaceUpdates.has(marketplace.name)}
      latestHead={availableMarketplaceUpdates.get(marketplace.name)}
      isUpdating={updatingMarketplaceName === marketplace.name}
      isRemoving={removingMarketplaceName === marketplace.name}
      isAnyOperationPending={baseOperationPending || removingMarketplaceName !== null}
      onUpdate={() => updateMarketplace(marketplace.name)}
      onRemove={() => {
        const installedPluginNames = marketplace.plugins
          .filter((p) => p.installed)
          .map((p) => p.name)
          .sort((a, b) => a.localeCompare(b));
        setInstalledOps((prev) => ({
          ...prev,
          pendingMarketplaceRemove: {
            marketplaceName: marketplace.name,
            marketplaceRepo: marketplace.repoUrl,
            installedPluginNames,
          },
        }));
      }}
    />
  );

  const pluginUpgradeCommands = useMemo(() => {
    if (!pendingSkillPluginUpgrade) return "";
    const lines: string[] = [];
    if (pendingSkillPluginUpgrade.marketplace_add_command) {
      lines.push(pendingSkillPluginUpgrade.marketplace_add_command);
    } else {
      const repoArg =
        pendingSkillPluginUpgrade.marketplace_repo ||
        pendingSkillPluginUpgrade.marketplace_repository_url ||
        "";
      if (repoArg) lines.push(`claude plugin marketplace add ${repoArg}`);
    }
    lines.push(`claude plugin install ${pendingSkillPluginUpgrade.plugin_id}`);
    return lines.join("\n");
  }, [pendingSkillPluginUpgrade]);

  const pendingSkillUninstallOperationCount = pendingSkillUninstall
    ? getOperationSkillIds(pendingSkillUninstall).length
    : 0;
  const pendingSkillUninstallPathCount = pendingSkillUninstall
    ? (pendingSkillUninstall.local_paths?.length ?? (pendingSkillUninstall.local_path ? 1 : 0))
    : 0;
  const pendingSkillUninstallName = pendingSkillUninstall?.name ?? "";

  return (
    <div className="flex flex-col h-full">
      <div className="flex-shrink-0 border-b border-border/50">
        <div className="px-8 pt-8 pb-4" style={{ animation: "fadeIn 0.4s ease-out" }}>
          <div className="max-w-6xl mx-auto">
            <div
              className={`overflow-hidden transition-all duration-200 ${
                isHeaderCollapsed ? "max-h-0 opacity-0" : "max-h-24 opacity-100"
              }`}
            >
              <div className="flex items-center justify-between gap-4 mb-4">
                <h1 className="text-headline text-foreground">{t("nav.installed")}</h1>
                <div className="flex items-center gap-2">
                  {(activeTab === "all" || activeTab === "skills") &&
                    mergedInstalledSkills.length > 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          setSelectMode((prev) => {
                            if (prev) setSelectedSkillIds(new Set());
                            return !prev;
                          });
                        }}
                        className={`h-10 px-4 flex items-center gap-2 text-sm ${
                          selectMode ? "apple-button-primary" : "apple-button-secondary"
                        }`}
                      >
                        <CheckSquare className="w-4 h-4" />
                        {selectMode
                          ? t("installed_skills.exit_select_mode")
                          : t("installed_skills.select_mode")}
                      </button>
                    )}
                  <button
                    onClick={() => setBatchSyncOpen(true)}
                    disabled={syncAllMutation.isPending}
                    className="apple-button-secondary h-10 px-4 flex items-center gap-2 disabled:opacity-50 text-sm"
                    title={t(
                      "installed_skills.batch_sync_title_attr",
                      "批量同步所有受管 skill 到工具"
                    )}
                  >
                    {syncAllMutation.isPending ? (
                      <Loader2 className="w-4 h-4 animate-spin" />
                    ) : (
                      <RefreshCw className="w-4 h-4" />
                    )}
                    {t("installed_skills.batch_sync", "批量同步")}
                  </button>
                  <button
                    onClick={checkAllUpdates}
                    disabled={
                      isCheckingAllUpdates ||
                      isScanning ||
                      isCheckingUpdates ||
                      isCheckingPluginUpdates ||
                      isCheckingMarketplaceUpdates
                    }
                    className="apple-button-primary h-10 px-5 flex items-center gap-2 disabled:opacity-50"
                  >
                    {isCheckingAllUpdates ||
                    isScanning ||
                    isCheckingUpdates ||
                    isCheckingPluginUpdates ||
                    isCheckingMarketplaceUpdates ? (
                      <>
                        <Loader2 className="w-4 h-4 animate-spin" />
                        {t("skills.installedPage.checkingUpdates")}
                      </>
                    ) : (
                      <>
                        <RefreshCw className="w-4 h-4" />
                        {t("skills.installedPage.checkUpdates")}
                      </>
                    )}
                  </button>
                </div>
              </div>
            </div>

            <SegmentedTabBar
              value={activeTab}
              onChange={(next) => {
                setActiveTab(next);
                setSelectedRepository("all");
                setSelectedTool("all");
                setSearchQuery("");
              }}
              items={[
                { value: "all", label: t("installed.tabs.all", { count: tabCounts.all }) },
                { value: "skills", label: t("installed.tabs.skills", { count: tabCounts.skills }) },
                {
                  value: "plugins",
                  label: t("installed.tabs.plugins", { count: tabCounts.plugins }),
                },
                {
                  value: "marketplaces",
                  label: t("installed.tabs.marketplaces", { count: tabCounts.marketplaces }),
                },
              ]}
              className="flex items-center gap-2 mb-4"
            />

            <div className="flex gap-3 items-center flex-wrap">
              <div className="relative flex-1 min-w-[300px]">
                <Search className="absolute left-4 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
                <input
                  type="text"
                  data-global-search="true"
                  placeholder={
                    activeTab === "skills"
                      ? t("skills.installedPage.search")
                      : activeTab === "plugins"
                        ? t("plugins.search")
                        : activeTab === "marketplaces"
                          ? t("installed.marketplaces.search")
                          : t("installed.search")
                  }
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="apple-input w-full h-10 pl-11 pr-4"
                />
              </div>

              {(activeTab === "all" || activeTab === "skills") && toolFilterOptions.length > 1 && (
                <CyberSelect
                  value={selectedTool}
                  onChange={setSelectedTool}
                  options={toolFilterOptions}
                  className="min-w-[160px]"
                />
              )}

              {activeTab !== "marketplaces" && (
                <CyberSelect
                  value={selectedRepository}
                  onChange={setSelectedRepository}
                  options={repositoryOptions}
                  className="min-w-[200px]"
                />
              )}
            </div>

            {updateCounts.total > 0 && (
              <div className="mt-4 flex flex-wrap items-center gap-2 rounded-2xl border border-primary/15 bg-primary/5 px-4 py-3">
                <span className="text-sm font-medium text-foreground">
                  {t("installed.updatesFocus.title", { count: updateCounts.total })}
                </span>
                <button
                  type="button"
                  onClick={() => focusUpdateItems("all")}
                  className={`h-8 rounded-full px-3 text-xs transition-colors ${
                    activeTab === "all" && showUpdatesOnly
                      ? "bg-primary text-primary-foreground"
                      : "bg-card text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {t("installed.updatesFocus.all", { count: updateCounts.total })}
                </button>
                <button
                  type="button"
                  onClick={() => focusUpdateItems("skills")}
                  className={`h-8 rounded-full px-3 text-xs transition-colors ${
                    activeTab === "skills" && showUpdatesOnly
                      ? "bg-primary text-primary-foreground"
                      : "bg-card text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {t("installed.updatesFocus.skills", { count: updateCounts.skills })}
                </button>
                <button
                  type="button"
                  onClick={() => focusUpdateItems("plugins")}
                  className={`h-8 rounded-full px-3 text-xs transition-colors ${
                    activeTab === "plugins" && showUpdatesOnly
                      ? "bg-primary text-primary-foreground"
                      : "bg-card text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {t("installed.updatesFocus.plugins", { count: updateCounts.plugins })}
                </button>
                <button
                  type="button"
                  onClick={() => focusUpdateItems("marketplaces")}
                  className={`h-8 rounded-full px-3 text-xs transition-colors ${
                    activeTab === "marketplaces" && showUpdatesOnly
                      ? "bg-primary text-primary-foreground"
                      : "bg-card text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {t("installed.updatesFocus.marketplaces", {
                    count: updateCounts.marketplaces,
                  })}
                </button>
                <div className="ml-auto flex items-center gap-2">
                  <button
                    type="button"
                    onClick={bulkUpdateAll}
                    disabled={
                      bulkUpdateProgress !== null ||
                      isCheckingAllUpdates ||
                      isCheckingUpdates ||
                      isCheckingPluginUpdates ||
                      isCheckingMarketplaceUpdates ||
                      preparingUpdateSkillId !== null ||
                      confirmingUpdateSkillId !== null ||
                      updatingPluginId !== null ||
                      updatingMarketplaceName !== null
                    }
                    className="h-8 rounded-full bg-primary px-3 text-xs font-medium text-primary-foreground transition-colors hover:bg-primary/90 disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-1.5"
                  >
                    {bulkUpdateProgress ? (
                      <>
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        {t("installed.updatesFocus.bulkUpdating", {
                          done: bulkUpdateProgress.done,
                          total: bulkUpdateProgress.total,
                        })}
                      </>
                    ) : (
                      t("installed.updatesFocus.bulkUpdate")
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowUpdatesOnly((value) => !value)}
                    className="h-8 rounded-full border border-border bg-card px-3 text-xs text-muted-foreground transition-colors hover:text-foreground"
                  >
                    {showUpdatesOnly
                      ? t("installed.updatesFocus.showAll")
                      : t("installed.updatesFocus.showOnly")}
                  </button>
                </div>
              </div>
            )}

            {selectMode && (activeTab === "all" || activeTab === "skills") && (
              <div className="mt-4 flex flex-wrap items-center gap-2 rounded-2xl border border-primary/20 bg-primary/5 px-4 py-2.5 text-xs">
                <span className="font-medium text-foreground">
                  {t("installed_skills.selected_count", { count: effectiveSelectedSkills.length })}
                </span>
                <button
                  type="button"
                  onClick={() =>
                    setSelectedSkillIds(new Set(visibleSelectableSkills.map((s) => s.id)))
                  }
                  className="h-8 rounded-full border border-border bg-card px-3 text-muted-foreground hover:text-foreground transition-colors"
                >
                  {t("installed_skills.select_all")}
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedSkillIds(new Set())}
                  className="h-8 rounded-full border border-border bg-card px-3 text-muted-foreground hover:text-foreground transition-colors"
                >
                  {t("installed_skills.clear_selection")}
                </button>
                <div className="ml-auto flex items-center gap-2">
                  <button
                    type="button"
                    disabled={effectiveSelectedSkills.length === 0 || isBulkOperating}
                    onClick={() => setBulkSyncSelectedOpen(true)}
                    className="apple-button-secondary h-8 px-3 text-xs flex items-center gap-1.5 disabled:opacity-50"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    {t("installed_skills.batch_sync")}
                  </button>
                  <button
                    type="button"
                    disabled={effectiveSelectedSkills.length === 0 || isBulkOperating}
                    onClick={() => setBulkUninstallConfirmOpen(true)}
                    className="apple-button-destructive h-8 px-3 text-xs flex items-center gap-1.5 disabled:opacity-50"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    {t("installed_skills.bulk_uninstall")}
                  </button>
                </div>
              </div>
            )}

            {pageBusyMessage && (
              <div className="mt-4">
                <PageBusyNotice message={pageBusyMessage} />
              </div>
            )}
          </div>
        </div>
      </div>

      <div
        ref={listContainerRef}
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
          ) : activeTab === "all" && filteredAllItems.length > 0 ? (
            <VirtualizedCardGrid
              items={filteredAllItems}
              scrollContainerRef={listContainerRef}
              getKey={(entry) =>
                entry.kind === "marketplace"
                  ? `marketplace-${entry.item.name}`
                  : `${entry.kind}-${entry.item.id}`
              }
              estimatedRowHeight={320}
              gridClassName="gap-5 auto-rows-fr"
              renderItem={(entry, index) => {
                if (entry.kind === "skill") return renderSkillCard(entry.item, index);
                if (entry.kind === "plugin") return renderPluginCard(entry.item);
                return renderMarketplaceCard(entry.item);
              }}
            />
          ) : activeTab === "skills" && filteredSkills.length > 0 ? (
            <VirtualizedCardGrid
              items={filteredSkills}
              scrollContainerRef={listContainerRef}
              getKey={(skill) => `skill-${skill.id}`}
              estimatedRowHeight={320}
              gridClassName="gap-5 auto-rows-fr"
              renderItem={(skill, index) => renderSkillCard(skill, index)}
            />
          ) : activeTab === "plugins" && filteredPlugins.length > 0 ? (
            <VirtualizedCardGrid
              items={filteredPlugins}
              scrollContainerRef={listContainerRef}
              getKey={(plugin) => `plugin-${plugin.id}`}
              estimatedRowHeight={300}
              gridClassName="gap-5 auto-rows-fr"
              renderItem={(plugin) => renderPluginCard(plugin)}
            />
          ) : activeTab === "marketplaces" && filteredMarketplaces.length > 0 ? (
            <VirtualizedCardGrid
              items={filteredMarketplaces}
              scrollContainerRef={listContainerRef}
              getKey={(marketplace) => `marketplace-${marketplace.name}`}
              estimatedRowHeight={240}
              gridClassName="gap-5 auto-rows-fr"
              renderItem={(marketplace) => renderMarketplaceCard(marketplace)}
            />
          ) : (
            <div className="flex flex-col items-center justify-center py-20 apple-card">
              <div className="w-20 h-20 rounded-full bg-secondary flex items-center justify-center mb-5">
                {searchQuery ||
                (activeTab !== "marketplaces" && selectedRepository !== "all") ||
                selectedTool !== "all" ? (
                  <SearchX className="w-10 h-10 text-muted-foreground" />
                ) : (
                  <Package className="w-10 h-10 text-muted-foreground" />
                )}
              </div>
              <p className="text-sm text-muted-foreground">
                {searchQuery.trim()
                  ? t("installed.empty.noResults", { query: searchQuery })
                  : (activeTab !== "marketplaces" && selectedRepository !== "all") ||
                      selectedTool !== "all"
                    ? t("installed.empty.noItemsInFilter")
                    : showUpdatesOnly
                      ? t("installed.empty.noUpdates")
                      : activeTab === "all"
                        ? t("installed.empty.all")
                        : activeTab === "skills"
                          ? t("skills.installedPage.empty")
                          : activeTab === "plugins"
                            ? t("installed.plugins.empty")
                            : t("installed.marketplaces.empty")}
              </p>
              {(searchQuery ||
                (activeTab !== "marketplaces" && selectedRepository !== "all") ||
                selectedTool !== "all") && (
                <button
                  onClick={() => {
                    setSearchQuery("");
                    setSelectedRepository("all");
                    setSelectedTool("all");
                  }}
                  className="mt-5 apple-button-secondary"
                >
                  {t("installed.empty.clearFilters")}
                </button>
              )}
              {!searchQuery &&
                (activeTab === "marketplaces" || selectedRepository === "all") &&
                selectedTool === "all" &&
                showUpdatesOnly && (
                  <button
                    onClick={() => setShowUpdatesOnly(false)}
                    className="mt-5 apple-button-secondary"
                  >
                    {t("installed.updatesFocus.showAll")}
                  </button>
                )}
            </div>
          )}
        </div>
      </div>

      <SkillUninstallConfirmDialog
        open={pendingSkillUninstall !== null}
        skillName={pendingSkillUninstallName}
        operationCount={pendingSkillUninstallOperationCount}
        pathCount={pendingSkillUninstallPathCount}
        isConfirming={
          pendingSkillUninstall ? uninstallingSkillId === pendingSkillUninstall.id : false
        }
        labels={{
          title: t("skills.installedPage.uninstallDialog.title"),
          description: t("skills.installedPage.uninstallDialog.description", {
            name: pendingSkillUninstallName,
          }),
          impact: t("skills.installedPage.uninstallDialog.impact", {
            records: pendingSkillUninstallOperationCount,
            paths: pendingSkillUninstallPathCount,
          }),
          cancel: t("skills.cancel"),
          confirm: t("skills.installedPage.uninstallDialog.confirm"),
          confirming: t("skills.uninstalling"),
        }}
        onCancel={() => {
          if (!uninstallingSkillId) setPendingSkillUninstall(null);
        }}
        onConfirm={async () => {
          if (!pendingSkillUninstall || uninstallingSkillId) return;
          await executeSkillUninstall(pendingSkillUninstall);
          setPendingSkillUninstall(null);
        }}
      />

      <SkillUpdateConfirmDialog
        open={isActive && pendingUpdate !== null}
        onClose={async () => {
          if (confirmingUpdateSkillId) return;
          if (pendingUpdate) {
            const skillId = pendingUpdate.skill.id;
            if (cancelledUpdateRef.current === skillId) return;
            cancelledUpdateRef.current = skillId;
            try {
              await api.cancelSkillUpdate(skillId);
            } catch (error: any) {
              console.error("[ERROR] 取消更新失败:", error);
            }
          }
          setPendingUpdate(null);
        }}
        onConfirm={async (forceOverwrite: boolean) => {
          if (pendingUpdate) {
            try {
              setConfirmingUpdateSkillId(pendingUpdate.skill.id);
              await api.confirmSkillUpdate(
                pendingUpdate.skill.id,
                forceOverwrite,
                Boolean(
                  pendingUpdate.report.partial_scan || pendingUpdate.report.skipped_files?.length
                )
              );
              await Promise.all([
                queryClient.refetchQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true }),
                queryClient.refetchQueries({ queryKey: INSTALLED_SKILLS_QUERY_KEY, exact: true }),
                queryClient.refetchQueries({ queryKey: SCAN_RESULTS_QUERY_KEY, exact: true }),
              ]);
              setAvailableUpdates((prev) => {
                const newMap = new Map(prev);
                newMap.delete(pendingUpdate.skill.id);
                return newMap;
              });
              appToast.success(t("skills.toast.updateSuccess"));
            } catch (error: any) {
              appToast.error(
                `${t("skills.toast.updateFailed")}: ${error?.message || String(error)}`
              );
            } finally {
              setConfirmingUpdateSkillId(null);
            }
          }
          setPendingUpdate(null);
        }}
        isConfirming={pendingUpdate ? confirmingUpdateSkillId === pendingUpdate.skill.id : false}
        report={pendingUpdate?.report || null}
        conflicts={pendingUpdate?.conflicts || []}
        skillName={pendingUpdate?.skill.name || ""}
      />

      <AlertDialog
        open={isActive && pendingSkillPluginUpgrade !== null}
        onOpenChange={(open) => {
          if (!open) setPendingSkillPluginUpgrade(null);
        }}
      >
        <AlertDialogContent className="max-w-2xl max-h-[80vh] !flex !flex-col !gap-0 !overflow-hidden !p-0">
          <AlertDialogHeader className="flex-shrink-0 px-6 pt-6 pb-4 border-b border-border/60">
            <AlertDialogTitle>{t("skills.installedPage.upgradeDialog.title")}</AlertDialogTitle>
            <AlertDialogDescription className="sr-only">
              {t("skills.installedPage.upgradeDialog.description")}
            </AlertDialogDescription>
          </AlertDialogHeader>

          <div className="flex-1 min-h-0 overflow-y-auto px-6 py-4">
            <div className="space-y-4">
              <div className="text-sm text-muted-foreground">
                {t("skills.installedPage.upgradeDialog.description")}
              </div>

              {pendingSkillPluginUpgrade && (
                <div className="space-y-2 text-sm">
                  <div>
                    <span className="text-blue-500 font-medium">
                      {t("skills.installedPage.upgradeDialog.plugin")}
                    </span>{" "}
                    {pendingSkillPluginUpgrade.plugin_id}
                    {pendingSkillPluginUpgrade.latest_version
                      ? ` (${pendingSkillPluginUpgrade.latest_version})`
                      : ""}
                  </div>

                  {pendingSkillPluginUpgrade.marketplace_repo && (
                    <div>
                      <span className="text-blue-500 font-medium">
                        {t("skills.installedPage.upgradeDialog.marketplaceRepo")}
                      </span>{" "}
                      {pendingSkillPluginUpgrade.marketplace_repo}
                    </div>
                  )}

                  <div className="mt-3">
                    <div className="text-blue-500 font-medium mb-2">
                      {t("skills.installedPage.upgradeDialog.commands")}
                    </div>
                    <div className="font-mono text-xs whitespace-pre-wrap p-3 bg-secondary/50 rounded-xl border border-border/60">
                      {pluginUpgradeCommands}
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>

          <AlertDialogFooter className="flex-shrink-0 border-t border-border/60 px-6 py-4">
            <AlertDialogCancel onClick={() => setPendingSkillPluginUpgrade(null)}>
              {t("skills.marketplace.install.cancel")}
            </AlertDialogCancel>
            <button
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(pluginUpgradeCommands);
                  appToast.success(t("skills.installedPage.upgradeDialog.copied"));
                } catch (error: any) {
                  appToast.error(
                    t("skills.installedPage.upgradeDialog.copyFailed", {
                      error: error?.message || String(error),
                    })
                  );
                }
              }}
              disabled={!pluginUpgradeCommands}
              className="apple-button-primary disabled:opacity-50"
            >
              {t("skills.installedPage.upgradeDialog.copy")}
            </button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={pendingMarketplaceRemove !== null}
        onOpenChange={(open) => {
          if (!open) {
            setInstalledOps((prev) => ({ ...prev, pendingMarketplaceRemove: null }));
          }
        }}
      >
        <AlertDialogContent className="max-w-2xl max-h-[80vh] !flex !flex-col !gap-0 !overflow-hidden !p-0">
          <AlertDialogHeader className="flex-shrink-0 px-6 pt-6 pb-4 border-b border-border/60">
            <AlertDialogTitle>{t("plugins.confirmRemoveTitle")}</AlertDialogTitle>
            <AlertDialogDescription className="sr-only">
              {t("plugins.confirmRemoveMessage", {
                name: pendingMarketplaceRemove?.marketplaceName || "",
                count: pendingMarketplaceRemove?.installedPluginNames.length || 0,
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>

          <div className="flex-1 min-h-0 overflow-y-auto px-6 py-4">
            <div className="space-y-3">
              <div>
                {t("plugins.confirmRemoveMessage", {
                  name: pendingMarketplaceRemove?.marketplaceName || "",
                  count: pendingMarketplaceRemove?.installedPluginNames.length || 0,
                })}
              </div>

              {(pendingMarketplaceRemove?.installedPluginNames.length || 0) > 0 && (
                <div className="p-3 rounded-lg bg-muted/40 border border-border/60">
                  <div className="text-sm font-medium mb-2">
                    {t("installed.marketplaces.dependentPlugins")}
                  </div>
                  <ul className="text-sm text-muted-foreground space-y-1 max-h-52 overflow-y-auto">
                    {pendingMarketplaceRemove?.installedPluginNames.slice(0, 30).map((name) => (
                      <li key={name}>- {name}</li>
                    ))}
                    {(pendingMarketplaceRemove?.installedPluginNames.length || 0) > 30 && (
                      <li className="text-xs">
                        {t("installed.marketplaces.andMore", {
                          count: (pendingMarketplaceRemove?.installedPluginNames.length || 0) - 30,
                        })}
                      </li>
                    )}
                  </ul>
                </div>
              )}
            </div>
          </div>

          <AlertDialogFooter className="flex-shrink-0 border-t border-border/60 px-6 py-4">
            <AlertDialogCancel disabled={removingMarketplaceName !== null}>
              {t("skills.cancel")}
            </AlertDialogCancel>
            <button
              onClick={async () => {
                if (!pendingMarketplaceRemove) return;
                const { marketplaceName, marketplaceRepo, installedPluginNames } =
                  pendingMarketplaceRemove;
                const installedCount = installedPluginNames.length;
                setInstalledOps((prev) => ({
                  ...prev,
                  removingMarketplaceName: marketplaceName,
                  pendingMarketplaceRemove: null,
                }));
                try {
                  const result = await removeMarketplaceMutation.mutateAsync({
                    marketplaceName,
                    marketplaceRepo,
                  });
                  if (result.success) {
                    appToast.success(
                      t("plugins.toast.marketplaceRemoved", { count: installedCount })
                    );
                  } else {
                    appToast.error(t("plugins.toast.marketplaceRemoveFailed"));
                  }
                } catch (error: any) {
                  appToast.error(
                    `${t("plugins.toast.marketplaceRemoveFailed")}: ${error.message || error}`
                  );
                } finally {
                  setInstalledOps((prev) => ({ ...prev, removingMarketplaceName: null }));
                }
              }}
              disabled={removingMarketplaceName !== null}
              className="apple-button-primary bg-red-500 hover:bg-red-600 disabled:opacity-50"
            >
              {removingMarketplaceName
                ? t("plugins.removingMarketplace")
                : t("plugins.removeMarketplace")}
            </button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* 批量同步对话框 */}
      <ToolSyncDialog
        open={batchSyncOpen}
        onOpenChange={(open) => {
          if (!syncAllMutation.isPending) setBatchSyncOpen(open);
        }}
        title={t("installed_skills.batch_sync_all_title", "批量同步所有已安装 Skill")}
        description={t(
          "installed_skills.batch_sync_all_desc",
          "将为所有已安装 skill（含本地 skill）在选中工具的目录下创建/更新链接。本地 skill 会先移至通用目录。"
        )}
        initialSelected={[]}
        loading={syncAllMutation.isPending}
        onConfirm={async (tools) => {
          try {
            await syncAllMutation.mutateAsync(tools);
            setBatchSyncOpen(false);
            appToast.success(t("installed_skills.batch_sync_complete", "批量同步完成"));
          } catch (e: any) {
            appToast.error(
              t("installed_skills.batch_sync_failed", { error: String(e.message || e) })
            );
          }
        }}
      />
      {/* 批量同步已选 Skills 对话框 */}
      <ToolSyncDialog
        open={bulkSyncSelectedOpen}
        onOpenChange={(open) => {
          if (!isBulkOperating) setBulkSyncSelectedOpen(open);
        }}
        title={t("installed_skills.bulk_sync_selected", { count: effectiveSelectedSkills.length })}
        description={t("installed_skills.batch_sync_all_desc")}
        initialSelected={[]}
        loading={isBulkOperating}
        onConfirm={(tools) => void executeBulkSyncSelected(tools)}
      />

      {/* 批量卸载已选 Skills 确认弹窗 */}
      <AlertDialog
        open={bulkUninstallConfirmOpen}
        onOpenChange={(open) => {
          if (!isBulkOperating) setBulkUninstallConfirmOpen(open);
        }}
      >
        <AlertDialogContent className="max-w-md">
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("installed_skills.bulk_uninstall_title", {
                count: effectiveSelectedSkills.length,
              })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("installed_skills.bulk_uninstall_desc", { count: effectiveSelectedSkills.length })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={isBulkOperating}>{t("skills.cancel")}</AlertDialogCancel>
            <button
              type="button"
              disabled={isBulkOperating}
              onClick={() => void executeBulkUninstallSelected()}
              className="apple-button-destructive h-10 px-4 flex items-center gap-2 disabled:opacity-50"
            >
              {isBulkOperating ? <Loader2 className="w-4 h-4 animate-spin" /> : null}
              {t("installed_skills.bulk_uninstall")}
            </button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* 托管的取消工具同步确认弹窗（全页共享单一实例） */}
      <AlertDialog
        open={pendingCancelSync !== null}
        onOpenChange={(open) => {
          if (!open) setPendingCancelSync(null);
        }}
      >
        <AlertDialogContent className="max-w-sm">
          <AlertDialogHeader>
            <AlertDialogTitle>{t("tool_icons.cancel_sync", "取消同步")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("tool_icons.cancel_sync_description", {
                label: pendingCancelSync?.toolLabel ?? "",
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <button
              className="px-4 py-2 text-sm rounded-md border hover:bg-muted/50 transition-colors"
              onClick={() => setPendingCancelSync(null)}
            >
              {t("common.cancel", "取消")}
            </button>
            <button
              className="px-4 py-2 text-sm rounded-md bg-red-500 text-white hover:bg-red-600 transition-colors"
              onClick={() => {
                if (pendingCancelSync) {
                  const { skillId, toolId } = pendingCancelSync;
                  setPendingCancelSync(null);
                  const latestSkill = mergedInstalledSkills.find((item) => item.id === skillId);
                  if (latestSkill) {
                    void executeToggleSkillTool(latestSkill, toolId, true);
                  }
                }
              }}
            >
              {t("tool_icons.remove_sync", "移除同步")}
            </button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
