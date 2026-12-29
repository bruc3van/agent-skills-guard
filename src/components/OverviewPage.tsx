import { scanReviewGroup } from "@/lib/security-utils";
import { useState, useMemo, useCallback, startTransition } from "react";
import { useTranslation } from "react-i18next";
import { useQuery, useQueryClient, useMutation } from "@tanstack/react-query";
import { Loader2, CheckCircle, Shield, X } from "lucide-react";
import type { SkillScanResult } from "@/types/security";
import type { Plugin, Skill } from "@/types";
import { api } from "@/lib/api";
import { StatisticsCards } from "./overview/StatisticsCards";
import { ScanStatusCard } from "./overview/ScanStatusCard";
import { IssuesSummaryCard } from "./overview/IssuesSummaryCard";
import { IssuesList } from "./overview/IssuesList";
import { appToast } from "@/lib/toast";
import { GroupCard, GroupCardItem } from "./ui/GroupCard";
import type { SecurityReport } from "@/types/security";
import {
  pluginsCachedQueryKey,
  pluginsQueryKey,
  useClaudeMarketplaces,
  usePlugins,
} from "@/hooks/usePlugins";
import {
  INSTALLED_SKILLS_QUERY_KEY,
  SCAN_RESULTS_QUERY_KEY,
  SKILLS_CATALOG_QUERY_KEY,
  useInstalledSkills,
  useScanResults,
} from "@/hooks/useSkills";
import { useRepositories } from "@/hooks/useRepositories";
import { getScanConcurrency } from "@/lib/storage";
import { useTaskQueue } from "@/contexts/TaskQueueContext";
import { CardGridSkeleton } from "./ui/CardGridSkeleton";
import { groupSkillsByName, getSkillGroupKey } from "@/lib/installed-skills";

export function OverviewPage() {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();
  const { startTask, updateTask, finishTask, failTask } = useTaskQueue();
  const scanStatusQueryKey = ["overview", "scan-status"];
  const defaultScanStatus = {
    isScanning: false,
    itemProgress: { scanned: 0, total: 0 },
  };
  const { data: scanStatus = defaultScanStatus } = useQuery<{
    isScanning: boolean;
    itemProgress: { scanned: number; total: number };
  }>({
    queryKey: scanStatusQueryKey,
    queryFn: () => defaultScanStatus,
    initialData: defaultScanStatus,
    staleTime: Infinity,
    gcTime: Infinity,
  });
  const [filterLevel, setFilterLevel] = useState<string | null>(null);

  const isScanning = scanStatus.isScanning;
  const itemProgress = scanStatus.itemProgress;
  const setScanStatus = (
    updater: (prev: { isScanning: boolean; itemProgress: { scanned: number; total: number } }) => {
      isScanning: boolean;
      itemProgress: { scanned: number; total: number };
    }
  ) => {
    startTransition(() => {
      queryClient.setQueryData(
        scanStatusQueryKey,
        (prev?: { isScanning: boolean; itemProgress: { scanned: number; total: number } }) =>
          updater(prev ?? defaultScanStatus)
      );
    });
  };

  const { data: installedSkills = [] } = useInstalledSkills();
  const { data: repositories = [] } = useRepositories();
  const { data: plugins = [], isLoading: isPluginsLoading } = usePlugins({ mode: "cached" });
  const { data: marketplaces = [] } = useClaudeMarketplaces();
  const { data: scanResults = [], isLoading: isScanResultsLoading } = useScanResults();

  const uniqueInstalledSkills = useMemo(() => {
    return groupSkillsByName(installedSkills);
  }, [installedSkills]);

  // Build skill_id → group key so scan results can be deduplicated the same way as skills
  const skillIdToGroupKey = useMemo(() => {
    const map = new Map<string, string>();
    installedSkills.forEach((skill) => {
      map.set(skill.id, getSkillGroupKey(skill));
    });
    return map;
  }, [installedSkills]);

  const uniqueScanResults = useMemo(() => {
    const byGroupKey = new Map<string, SkillScanResult>();
    scanResults.forEach((result) => {
      const key = skillIdToGroupKey.get(result.skill_id) ?? `id::${result.skill_id}`;
      const existing = byGroupKey.get(key);
      if (!existing || new Date(result.scanned_at) > new Date(existing.scanned_at)) {
        byGroupKey.set(key, result);
      }
    });
    return Array.from(byGroupKey.values());
  }, [scanResults, skillIdToGroupKey]);

  const pendingSkills = useMemo(() => {
    return uniqueInstalledSkills.filter((skill) => skill.installed && skill.security_score == null);
  }, [uniqueInstalledSkills]);

  const pendingPlugins = useMemo(() => {
    return plugins.filter((plugin) => plugin.installed && plugin.security_score == null);
  }, [plugins]);

  const scanMutation = useMutation({
    mutationFn: async (mode: "full" | "pending") => {
      const taskId = startTask(
        mode === "pending" ? t("overview.scanStatus.scanContinue") : t("overview.rescan")
      );
      setScanStatus(() => ({
        isScanning: true,
        itemProgress: { scanned: 0, total: 0 },
      }));

      let scannedPluginsCount = 0;
      let failedSkillsCount = 0;
      let failedPluginsCount = 0;
      let completedTaskItems = 0;
      let totalTaskItems = 0;

      try {
        const scanConcurrency = getScanConcurrency();

        const runWithConcurrency = async <T,>(
          items: T[],
          limit: number,
          worker: (item: T) => Promise<void>
        ) => {
          const maxWorkers = Math.max(1, Math.min(limit, items.length));
          let nextIndex = 0;

          const workers = Array.from({ length: maxWorkers }, async () => {
            while (true) {
              const currentIndex = nextIndex;
              nextIndex += 1;
              if (currentIndex >= items.length) {
                break;
              }
              await worker(items[currentIndex]);
            }
          });

          await Promise.all(workers);
        };

        const scanPluginItems = async (items: Plugin[]) => {
          try {
            await runWithConcurrency(items, scanConcurrency, async (plugin) => {
              try {
                await api.scanInstalledPlugin(plugin.id, i18n.language, undefined, true);
                scannedPluginsCount += 1;
              } catch (e) {
                failedPluginsCount += 1;
                console.error("扫描插件失败:", plugin.name, e);
              } finally {
                completedTaskItems += 1;
                updateTask(taskId, {
                  progress: { done: completedTaskItems, total: totalTaskItems },
                });
                setScanStatus((prev) => {
                  const next =
                    prev.itemProgress.total > 0
                      ? Math.min(prev.itemProgress.total, prev.itemProgress.scanned + 1)
                      : 0;
                  return {
                    ...prev,
                    itemProgress: { ...prev.itemProgress, scanned: next },
                  };
                });
              }
            });
          } catch (error: any) {
            console.error("扫描插件失败:", error);
          }
        };

        const scanSkillItems = async (items: Skill[]): Promise<SkillScanResult[]> => {
          const results: SkillScanResult[] = [];
          try {
            await runWithConcurrency(items, scanConcurrency, async (skill) => {
              try {
                const result = await api.scanInstalledSkill(skill.id, i18n.language);
                results.push(result);
              } catch (e) {
                failedSkillsCount += 1;
                console.error("扫描技能失败:", skill.name, e);
              } finally {
                completedTaskItems += 1;
                updateTask(taskId, {
                  progress: { done: completedTaskItems, total: totalTaskItems },
                });
                setScanStatus((prev) => {
                  const next =
                    prev.itemProgress.total > 0
                      ? Math.min(prev.itemProgress.total, prev.itemProgress.scanned + 1)
                      : 0;
                  return {
                    ...prev,
                    itemProgress: { ...prev.itemProgress, scanned: next },
                  };
                });
              }
            });
          } catch (error: any) {
            console.error("扫描技能失败:", error);
          }
          return results;
        };

        // Re-fetch current data inside mutation to avoid stale closures
        let currentSkills: Skill[] = [];
        try {
          const rawSkills = await api.getInstalledSkills();
          currentSkills = groupSkillsByName(rawSkills);
        } catch (error: any) {
          console.error("获取已安装技能失败:", error);
        }

        let currentPlugins: Plugin[] = [];
        try {
          const latestPlugins = await api.getPluginsCached();
          currentPlugins = latestPlugins.filter((p) => p.installed);
        } catch (error: any) {
          console.error("获取已安装插件失败:", error);
        }

        const pendingSkillsToScan = currentSkills.filter(
          (skill) => skill.installed && skill.security_score == null
        );
        const pendingPluginsToScan = currentPlugins.filter(
          (plugin) => plugin.installed && plugin.security_score == null
        );

        const scanSkills = mode === "pending" ? pendingSkillsToScan : currentSkills;
        const scanPlugins = mode === "pending" ? pendingPluginsToScan : currentPlugins;

        const totalItems = scanSkills.length + scanPlugins.length;
        totalTaskItems = totalItems;
        updateTask(taskId, { progress: { done: 0, total: totalItems } });
        setScanStatus((prev) => ({
          ...prev,
          itemProgress: { scanned: 0, total: totalItems },
        }));

        await scanPluginItems(scanPlugins);
        const results = await scanSkillItems(scanSkills);

        // Background tasks: discover local skills, sync plugins & marketplaces
        const backgroundLocalSkills = api.scanLocalSkills().catch((error) => {
          console.error("本地技能发现失败:", error);
          if (mode === "full") {
            appToast.error(t("overview.scan.localSkillsFailed", { error: error.message }), {
              duration: 4000,
            });
          }
          return [] as Skill[];
        });

        const backgroundPluginsSync = api.getPlugins(i18n.language).catch((error) => {
          console.error("插件 CLI 同步失败:", error);
          return null;
        });

        const backgroundMarketplaces = api.getClaudeMarketplaces().catch((error) => {
          console.error("Marketplace 同步失败:", error);
          return null;
        });

        const [localSkillsRaw, syncedPlugins, syncedMarketplaces] = await Promise.all([
          backgroundLocalSkills,
          backgroundPluginsSync,
          backgroundMarketplaces,
        ]);
        const localSkills = groupSkillsByName(localSkillsRaw);

        if (syncedPlugins !== null) {
          queryClient.setQueryData(pluginsQueryKey(i18n.language), syncedPlugins);
          queryClient.setQueryData(pluginsCachedQueryKey(i18n.language), syncedPlugins);
        } else {
          await queryClient.refetchQueries({
            queryKey: pluginsCachedQueryKey(i18n.language),
            exact: true,
          });
        }
        if (syncedMarketplaces !== null) {
          queryClient.setQueryData(["claudeMarketplaces"], syncedMarketplaces);
        }

        await Promise.all([
          queryClient.refetchQueries({ queryKey: INSTALLED_SKILLS_QUERY_KEY, exact: true }),
          queryClient.refetchQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true }),
          queryClient.refetchQueries({ queryKey: SCAN_RESULTS_QUERY_KEY, exact: true }),
        ]);

        const localSkillsCount = currentSkills.length;
        const installedPluginsCount =
          syncedPlugins !== null
            ? syncedPlugins.filter((p) => p.installed).length
            : currentPlugins.length;

        // Build a set of group keys already covered by explicit scan results
        const currentSkillIdToKey = new Map(currentSkills.map((s) => [s.id, getSkillGroupKey(s)]));
        const scannedGroupKeys = new Set(
          results.map((r) => currentSkillIdToKey.get(r.skill_id) ?? `id::${r.skill_id}`)
        );
        const extraLocalScannedCount = localSkills.filter(
          (skill) => !scannedGroupKeys.has(getSkillGroupKey(skill))
        ).length;

        return {
          taskId,
          results,
          localSkillsCount,
          installedPluginsCount,
          scannedPluginsCount,
          extraLocalScannedCount,
          failedSkillsCount,
          failedPluginsCount,
        };
      } catch (error: unknown) {
        failTask(taskId, error instanceof Error ? error.message : String(error));
        throw error;
      }
    },
    onSuccess: ({
      taskId,
      results,
      localSkillsCount,
      installedPluginsCount,
      scannedPluginsCount,
      extraLocalScannedCount,
      failedSkillsCount,
      failedPluginsCount,
    }) => {
      const hasFailures = failedSkillsCount > 0 || failedPluginsCount > 0;
      const toastMessage = hasFailures
        ? t("overview.scan.partialCompleted", {
            scannedCount: results.length + extraLocalScannedCount,
            scannedPluginsCount,
            failedSkillsCount,
            failedPluginsCount,
          })
        : t("overview.scan.allCompleted", {
            localCount: localSkillsCount,
            scannedCount: results.length + extraLocalScannedCount,
            pluginCount: installedPluginsCount,
            scannedPluginsCount,
          });
      if (hasFailures) {
        finishTask(taskId, toastMessage);
        appToast.warning(toastMessage, { duration: 5000 });
      } else {
        finishTask(taskId, toastMessage);
        appToast.success(toastMessage, { duration: 4000 });
      }
    },
    onError: (error: any) => {
      appToast.error(t("overview.scan.failed", { error: error.message }), { duration: 4000 });
    },
    onSettled: () => {
      setScanStatus((prev) => ({
        ...prev,
        isScanning: false,
      }));
    },
  });

  const statistics = useMemo(
    () => ({
      installedCount: uniqueInstalledSkills.filter((s) => s.installed).length,
      pluginCount: plugins.filter((p) => p.installed).length,
      marketplaceCount: marketplaces.length,
      repositoryCount: repositories.length,
    }),
    [marketplaces.length, plugins, repositories.length, uniqueInstalledSkills]
  );

  const scannedPluginsCount = useMemo(() => {
    return plugins.filter((p) => p.installed && p.security_score != null).length;
  }, [plugins]);

  const totalItemsCount = useMemo(() => {
    return statistics.installedCount + statistics.pluginCount;
  }, [statistics.installedCount, statistics.pluginCount]);

  const scannedItemsCount = useMemo(() => {
    return uniqueScanResults.length + scannedPluginsCount;
  }, [scannedPluginsCount, uniqueScanResults.length]);

  const pendingItemsCount = pendingSkills.length + pendingPlugins.length;
  const hasPendingItems = pendingItemsCount > 0;
  const scanActionLabel = t("overview.scanStatus.scanning");
  const scanButtonLabel = isScanning
    ? scanActionLabel
    : hasPendingItems
      ? t("overview.scanStatus.scanContinue")
      : t("overview.scanStatus.scanAll");

  const displayScannedCount = isScanning ? itemProgress.scanned : scannedItemsCount;
  const displayTotalCount = isScanning ? itemProgress.total : totalItemsCount;
  const issuesByLevel = useMemo(() => {
    const result: Record<string, number> = { Severe: 0, MidHigh: 0, Safe: 0 };
    uniqueScanResults.forEach((r) => {
      result[scanReviewGroup(r.level, r.report)]++;
    });
    plugins.forEach((p) => {
      if (!p.installed || p.security_level == null) return;
      result[scanReviewGroup(p.security_level, p.security_report)]++;
    });
    return result;
  }, [plugins, uniqueScanResults]);

  const lastScanTime = useMemo(() => {
    const times: number[] = [];
    uniqueScanResults.forEach((r) => times.push(new Date(r.scanned_at).getTime()));
    plugins.forEach((p) => {
      if (p.installed && p.scanned_at) times.push(new Date(p.scanned_at).getTime());
    });
    if (!times.length) return null;
    return new Date(times.reduce((a, b) => (a > b ? a : b)));
  }, [plugins, uniqueScanResults]);

  const issueCount = useMemo(() => {
    const skillIssues = uniqueScanResults.filter(
      (r) => scanReviewGroup(r.level, r.report) !== "Safe"
    ).length;
    const pluginIssues = plugins.filter((p) => {
      if (!p.installed) return false;
      const level = p.security_level;
      if (!level) return false;
      return scanReviewGroup(level, p.security_report) !== "Safe";
    }).length;
    return skillIssues + pluginIssues;
  }, [plugins, uniqueScanResults]);

  const combinedIssues = useMemo(() => {
    const bySkillId = new Map<string, Skill>();
    uniqueInstalledSkills.forEach((s) => bySkillId.set(s.id, s));

    const items: Array<SkillScanResult & { kind: "skill" | "plugin"; local_path?: string }> = [];

    uniqueScanResults.forEach((r) => {
      items.push({
        ...r,
        kind: "skill",
        local_path: bySkillId.get(r.skill_id)?.local_path,
      });
    });

    plugins.forEach((p) => {
      if (!p.installed || p.security_score == null || p.security_level == null) return;
      items.push({
        kind: "plugin",
        local_path: p.claude_install_path,
        skill_id: p.id,
        skill_name: p.name,
        score: p.security_score,
        level: p.security_level,
        scanned_at: p.scanned_at || new Date().toISOString(),
        report: buildReportFromPlugin(p),
      });
    });

    return items;
  }, [plugins, uniqueInstalledSkills, uniqueScanResults]);

  const filteredIssues = useMemo(() => {
    return combinedIssues
      .filter((result) => {
        const group = scanReviewGroup(result.level, result.report);
        if (!filterLevel) return group !== "Safe";
        return group === filterLevel;
      })
      .sort((a, b) => {
        const levelOrder = { Critical: 0, High: 1, Medium: 2, Low: 3, Safe: 4 };
        return (
          (levelOrder[a.level as keyof typeof levelOrder] ?? 999) -
          (levelOrder[b.level as keyof typeof levelOrder] ?? 999)
        );
      });
  }, [combinedIssues, filterLevel]);

  const handleOpenDirectory = useCallback(
    async (item: SkillScanResult & { kind: "skill" | "plugin"; local_path?: string }) => {
      try {
        if (item.kind === "skill") {
          const skill = uniqueInstalledSkills.find((s) => s.id === item.skill_id);
          if (skill?.local_path) {
            await api.openSkillDirectory(skill.local_path);
          } else {
            appToast.error(t("skills.folder.skillPathNotFound"), {
              duration: 4000,
            });
          }
        } else {
          const path = item.local_path;
          if (path) {
            await api.openSkillDirectory(path);
          } else {
            appToast.error(t("skills.folder.pluginPathNotFound"), {
              duration: 4000,
            });
          }
        }
      } catch (error: any) {
        appToast.error(t("skills.folder.openFailed", { error: error.message }), { duration: 4000 });
      }
    },
    [t, uniqueInstalledSkills]
  );

  if (isScanResultsLoading || isPluginsLoading) {
    return (
      <div className="flex flex-col gap-8">
        <div className="h-9 w-48 rounded-lg bg-secondary animate-pulse" />
        <CardGridSkeleton
          count={4}
          columnsClassName="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-5"
        />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-8">
      {/* 页面标题区 */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-headline text-foreground">{t("overview.title")}</h1>
        </div>
        <button
          onClick={() => {
            if (isScanning || scanMutation.isPending) return;
            scanMutation.mutate(hasPendingItems ? "pending" : "full");
          }}
          disabled={isScanning || scanMutation.isPending}
          className="apple-button-primary flex items-center gap-2"
        >
          {isScanning || scanMutation.isPending ? (
            <Loader2 className="w-4 h-4 animate-spin" />
          ) : (
            <Shield className="w-4 h-4" />
          )}
          {scanButtonLabel}
        </button>
      </div>

      {/* 统计卡片 */}
      <StatisticsCards
        installedCount={statistics.installedCount}
        pluginCount={statistics.pluginCount}
        marketplaceCount={statistics.marketplaceCount}
        repositoryCount={statistics.repositoryCount}
      />

      {/* 扫描状态 + 问题概览 */}
      <div className="grid gap-5 lg:grid-cols-12">
        <div className="lg:col-span-7 h-full">
          <ScanStatusCard
            lastScanTime={lastScanTime}
            scannedCount={displayScannedCount}
            totalCount={displayTotalCount}
            issueCount={issueCount}
            isScanning={isScanning}
            scanLabel={scanActionLabel}
            countLabel={t("overview.scanStatus.items")}
          />
        </div>
        <div className="lg:col-span-5 h-full">
          <IssuesSummaryCard
            issuesByLevel={issuesByLevel}
            filterLevel={filterLevel}
            onFilterChange={setFilterLevel}
          />
        </div>
      </div>

      {/* 问题详情列表 */}
      <GroupCard>
        <GroupCardItem noBorder className="p-0">
          <div className="flex items-center justify-between px-5 py-4 border-b border-border/60">
            <div className="flex items-center gap-3 min-w-0">
              <span className="text-sm font-semibold text-foreground">
                {t("overview.section.issueDetails")}
              </span>
              <span className="text-sm text-muted-foreground font-medium truncate">
                {filteredIssues.length > 0
                  ? t("overview.issues.showing", { count: filteredIssues.length })
                  : t("overview.issues.noIssues")}
              </span>
            </div>
            {filterLevel && (
              <button
                onClick={() => setFilterLevel(null)}
                className="apple-button-secondary text-xs flex items-center gap-1.5 h-7 px-3"
              >
                <X className="w-3.5 h-3.5" />
                {t("overview.issues.clearFilters")}
              </button>
            )}
          </div>
          <div className="py-1">
            {filteredIssues.length === 0 ? (
              <div className="text-center py-10">
                <div className="flex flex-col items-center gap-3">
                  <div className="w-12 h-12 rounded-full bg-green-500/10 flex items-center justify-center">
                    {filterLevel === "Safe" ? (
                      <Shield className="w-6 h-6 text-green-600" />
                    ) : (
                      <CheckCircle className="w-6 h-6 text-green-600" />
                    )}
                  </div>
                  <div className="text-sm text-muted-foreground">
                    {filterLevel === "Severe"
                      ? t("overview.issues.noSevereIssues")
                      : filterLevel === "MidHigh"
                        ? t("overview.issues.noMidHighIssues")
                        : filterLevel === "Safe"
                          ? t("overview.issues.noSafeSkills")
                          : t("overview.issues.noIssues")}
                  </div>
                </div>
              </div>
            ) : (
              <IssuesList issues={filteredIssues} onOpenDirectory={handleOpenDirectory} />
            )}
          </div>
        </GroupCardItem>
      </GroupCard>
    </div>
  );
}

function buildReportFromPlugin(plugin: Plugin): SecurityReport {
  if (plugin.security_report) {
    return plugin.security_report;
  }

  const score = plugin.security_score ?? 0;
  const level = plugin.security_level ?? scoreToLevel(score);

  return {
    skill_id: plugin.id,
    score,
    level,
    issues: plugin.security_issues ?? [],
    recommendations: [],
    blocked: false,
    hard_trigger_issues: [],
    scanned_files: [],
    partial_scan: false,
    skipped_files: [],
  };
}

function scoreToLevel(score: number): string {
  if (score >= 90) return "Safe";
  if (score >= 70) return "Low";
  if (score >= 50) return "Medium";
  if (score >= 30) return "High";
  return "Critical";
}
