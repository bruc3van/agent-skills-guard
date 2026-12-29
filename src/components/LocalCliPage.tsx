import React, { useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  RefreshCw,
  Loader2,
  Search,
  SearchX,
  Download,
  Package,
  Trash2,
  FolderOpen,
  AlertCircle,
  X,
} from "lucide-react";
import {
  useLocalCliTools,
  useRescanLocalCliTools,
  useCheckLocalCliUpdates,
  useUpdateLocalCliTool,
  useUninstallLocalCliTool,
  LOCAL_CLI_QUERY_KEY,
} from "../hooks/useLocalCli";
import { canAutoUpdate, canNativeSelfUpdate, managerLabel } from "../lib/local-cli";
import { useTranslation } from "react-i18next";
import { PageBusyNotice } from "./ui/PageBusyNotice";
import type { LocalCliTool } from "../types";
import { api } from "../lib/api";
import { appToast } from "../lib/toast";
import { formatFailurePreview } from "../lib/utils";
import { SkillUninstallConfirmDialog } from "./SkillUninstallConfirmDialog";
import { SegmentedTabBar } from "./ui/SegmentedTabBar";
import { CardGridSkeleton } from "./ui/CardGridSkeleton";
import { VirtualizedCardGrid } from "./ui/VirtualizedCardGrid";
import { useTaskQueue } from "@/contexts/TaskQueueContext";
import { nextHeaderCollapsedState } from "@/lib/scroll";

type ManagerTab = "all" | string;

const VISIBLE_MANAGERS = ["npm", "pnpm", "pip", "brew", "scoop", "choco", "native", "unknown"];

export function LocalCliPage() {
  const { t, i18n } = useTranslation();
  const { data: tools = [], isLoading, refetch } = useLocalCliTools();
  const { mutate: rescanTools, isPending: isRescanning } = useRescanLocalCliTools();
  const { mutate: checkUpdates, isPending: isChecking } = useCheckLocalCliUpdates();
  const {
    mutate: updateTool,
    isPending: isUpdating,
    variables: updatingTool,
  } = useUpdateLocalCliTool();
  const {
    mutateAsync: uninstallTool,
    isPending: isUninstalling,
    variables: uninstallingTool,
  } = useUninstallLocalCliTool();
  const queryClient = useQueryClient();
  const { startTask, updateTask, finishTask, failTask } = useTaskQueue();
  const [search, setSearch] = useState("");
  const deferredSearch = useDeferredValue(search);
  const [activeTab, setActiveTab] = useState<ManagerTab>("all");
  const [showUpdatesOnly, setShowUpdatesOnly] = useState(false);
  const [isHeaderCollapsed, setIsHeaderCollapsed] = useState(false);
  const listContainerRef = useRef<HTMLDivElement | null>(null);
  const [pendingUninstall, setPendingUninstall] = useState<LocalCliTool | null>(null);
  const [bulkUpdateProgress, setBulkUpdateProgress] = useState<{
    done: number;
    total: number;
  } | null>(null);
  const [bulkFailures, setBulkFailures] = useState<
    Array<{ id: string; detectedPath: string; error: string }>
  >([]);

  useEffect(() => {
    if (listContainerRef.current) {
      listContainerRef.current.scrollTop = 0;
    }
  }, [activeTab, showUpdatesOnly, deferredSearch]);

  // Description cache: detected_path -> description
  const [descriptionMap, setDescriptionMap] = useState<Record<string, string>>({});
  const [isFetchingDesc, setIsFetchingDesc] = useState(false);
  // 描述抓取现在是一次批量请求（后端并发处理），没有可报告的逐项进度，
  // 只保留本批工具数量用于提示文案
  const [fetchProgress, setFetchProgress] = useState<{ total: number } | null>(null);
  const [descriptionRetryToken, setDescriptionRetryToken] = useState(0);
  const attemptedDescriptionPathsRef = useRef<Set<string>>(new Set());
  const inFlightDescriptionPathsRef = useRef<Set<string>>(new Set());
  const descriptionBatchEpochRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // 为缺少描述的工具补齐描述。
  // 独立追踪 inFlightDescriptionPathsRef 与 currentMissingPaths：
  // - 同一路径仍在缺失且抓取中时，不重复发起并发 IPC；
  // - 列表变更使在途路径被移除或已带描述时，推进批次世代号并清理进度提示，忽略过期结果。
  useEffect(() => {
    if (isLoading) return;
    if (tools.length === 0) {
      if (inFlightDescriptionPathsRef.current.size > 0) {
        descriptionBatchEpochRef.current += 1;
        inFlightDescriptionPathsRef.current.clear();
      }
      setIsFetchingDesc(false);
      setFetchProgress(null);
      return;
    }

    const currentMissingSet = new Set(
      tools
        .filter((t) => !t.description && !descriptionMap[t.detected_path])
        .map((t) => t.detected_path)
    );
    if (currentMissingSet.size === 0) {
      if (inFlightDescriptionPathsRef.current.size > 0) {
        descriptionBatchEpochRef.current += 1;
        inFlightDescriptionPathsRef.current.clear();
      }
      setIsFetchingDesc(false);
      setFetchProgress(null);
      return;
    }

    const missing = tools.filter(
      (t) =>
        currentMissingSet.has(t.detected_path) &&
        !attemptedDescriptionPathsRef.current.has(t.detected_path) &&
        !inFlightDescriptionPathsRef.current.has(t.detected_path)
    );
    if (missing.length === 0) {
      return;
    }

    const batchPaths = missing.map((t) => t.detected_path);
    const batchEpoch = descriptionBatchEpochRef.current;
    for (const path of batchPaths) {
      attemptedDescriptionPathsRef.current.add(path);
      inFlightDescriptionPathsRef.current.add(path);
    }

    setIsFetchingDesc(true);
    setFetchProgress({ total: batchPaths.length });

    (async () => {
      try {
        const results = await api.fetchLocalCliDescriptions(batchPaths);
        if (!mountedRef.current || descriptionBatchEpochRef.current !== batchEpoch) return;
        if (results.length > 0) {
          setDescriptionMap((prev) => {
            const next = { ...prev };
            for (const [path, desc] of results) next[path] = desc;
            return next;
          });
        }
      } catch {
        // 整批失败时保持已有描述，不阻断页面
      } finally {
        if (descriptionBatchEpochRef.current === batchEpoch) {
          for (const path of batchPaths) {
            inFlightDescriptionPathsRef.current.delete(path);
          }
          if (mountedRef.current && inFlightDescriptionPathsRef.current.size === 0) {
            setIsFetchingDesc(false);
            setFetchProgress(null);
            void refetch();
          }
        }
      }
    })();
  }, [tools, isLoading, refetch, descriptionRetryToken, descriptionMap]);

  const getToolDescription = (tool: LocalCliTool): string | undefined => {
    return tool.description || descriptionMap[tool.detected_path] || undefined;
  };

  const updateCount = tools.filter((tool) => tool.update_available).length;

  const tabCounts = useMemo(() => {
    const counts: Record<string, number> = { all: tools.length };
    for (const tool of tools) {
      counts[tool.manager] = (counts[tool.manager] || 0) + 1;
    }
    return counts;
  }, [tools]);

  const activeManagers = useMemo(() => {
    const managers = new Set(tools.map((t) => t.manager));
    return VISIBLE_MANAGERS.filter((m) => managers.has(m));
  }, [tools]);

  const filtered = useMemo(() => {
    let items = tools;

    if (activeTab !== "all") {
      items = items.filter((t) => t.manager === activeTab);
    }

    if (showUpdatesOnly) {
      items = items.filter((t) => t.update_available);
    }

    const q = deferredSearch.trim().toLowerCase();
    if (q) {
      items = items.filter(
        (t) =>
          t.id.toLowerCase().includes(q) ||
          t.detected_path.toLowerCase().includes(q) ||
          (t.package_name && t.package_name.toLowerCase().includes(q)) ||
          (getToolDescription(t)?.toLowerCase().includes(q) ?? false)
      );
    }

    return [...items].sort((a, b) => {
      const updateDelta = Number(b.update_available) - Number(a.update_available);
      if (updateDelta !== 0) return updateDelta;
      if (q) {
        const aRank = a.id.toLowerCase().includes(q) ? 0 : 1;
        const bRank = b.id.toLowerCase().includes(q) ? 0 : 1;
        if (aRank !== bRank) return aRank - bRank;
      }
      return a.id.localeCompare(b.id);
    });
  }, [tools, activeTab, showUpdatesOnly, deferredSearch, descriptionMap]);

  const busyMessage = useMemo(() => {
    if (isChecking) return t("localCli.checking");
    if (isUpdating && updatingTool) {
      return t("localCli.busy.updating", { name: updatingTool.id });
    }
    if (isUninstalling && uninstallingTool) {
      return t("localCli.busy.uninstalling", { name: uninstallingTool.id });
    }
    if (bulkUpdateProgress) {
      return t("localCli.updatesFocus.bulkUpdating", bulkUpdateProgress);
    }
    if (fetchProgress) {
      return t("localCli.busy.fetchingDesc", { total: fetchProgress.total });
    }
    return null;
  }, [
    isChecking,
    isUpdating,
    isUninstalling,
    bulkUpdateProgress,
    fetchProgress,
    t,
    updatingTool,
    uninstallingTool,
  ]);

  const handleCheckUpdates = () => {
    if (bulkUpdateProgress !== null || isUpdating || isUninstalling || isRescanning) return;
    checkUpdates(undefined, {
      onSuccess: (updatedTools) => {
        void refetch();
        const updates = updatedTools.filter((tool) => tool.update_available).length;
        const failures = updatedTools.filter((tool) => tool.update_check_error);
        if (updates > 0) {
          setActiveTab("all");
          setShowUpdatesOnly(true);
          if (failures.length > 0) {
            appToast.warning(t("localCli.partialCheck", { updates, failed: failures.length }), {
              duration: 5000,
            });
          } else {
            appToast.success(t("localCli.updatesFound", { count: updates }));
          }
        } else if (failures.length > 0) {
          setShowUpdatesOnly(false);
          appToast.warning(t("localCli.partialCheckNoUpdates", { failed: failures.length }), {
            duration: 5000,
          });
        } else {
          setShowUpdatesOnly(false);
          appToast.success(t("localCli.noUpdates"));
        }
      },
      onError: (error) => {
        const message = error instanceof Error ? error.message : String(error);
        appToast.error(t("localCli.checkUpdatesFailed", { error: message }));
      },
    });
  };

  const handleRescan = () => {
    if (isChecking || isUpdating || isUninstalling || bulkUpdateProgress !== null) return;
    setBulkFailures([]);
    setDescriptionMap({});
    attemptedDescriptionPathsRef.current.clear();
    setFetchProgress(null);
    setIsFetchingDesc(false);
    setDescriptionRetryToken((value) => value + 1);
    rescanTools();
  };

  const handleUpdateTool = (tool: LocalCliTool) => {
    if (isChecking || isRescanning || isUninstalling || isUpdating || bulkUpdateProgress !== null)
      return;
    updateTool(tool);
  };

  const handleBulkUpdate = async () => {
    if (bulkUpdateProgress || isChecking || isRescanning || isUpdating || isUninstalling) return;
    const targets = tools.filter((tool) => tool.update_available);
    const total = targets.length;
    if (total === 0) return;

    let done = 0;
    let success = 0;
    const failureDetails: Array<{ id: string; detectedPath: string; error: string }> = [];
    setBulkFailures([]);
    setBulkUpdateProgress({ done, total });
    const taskId = startTask(t("localCli.updatesFocus.bulkUpdate"), { done: 0, total });

    for (const tool of targets) {
      try {
        await api.updateLocalCliTool(tool.detected_path);
        success += 1;
        queryClient.setQueryData(LOCAL_CLI_QUERY_KEY, (old: LocalCliTool[] | undefined) => {
          if (!old) return old;
          return old.map((t) =>
            t.detected_path === tool.detected_path
              ? { ...t, update_available: false, update_status: "success" }
              : t
          );
        });
      } catch (err: unknown) {
        const rawMsg = err instanceof Error ? err.message : String(err);
        const firstLine =
          rawMsg
            .split(/\r?\n/)
            .find((l) => l.trim())
            ?.trim() || rawMsg;
        failureDetails.push({
          id: tool.id,
          detectedPath: tool.detected_path,
          error: firstLine.length > 160 ? `${firstLine.slice(0, 157)}...` : firstLine,
        });
      }
      done += 1;
      setBulkUpdateProgress({ done, total });
      updateTask(taskId, { progress: { done, total } });
    }

    await queryClient.invalidateQueries({ queryKey: LOCAL_CLI_QUERY_KEY });
    setBulkUpdateProgress(null);

    const failed = failureDetails.length;
    if (failed === 0) {
      finishTask(taskId, t("localCli.updatesFocus.bulkAllSuccess", { success }));
      appToast.success(t("localCli.updatesFocus.bulkAllSuccess", { success }));
    } else {
      setBulkFailures(failureDetails);
      const summary = t("localCli.updatesFocus.bulkSummary", { success, failed });
      const names = formatFailurePreview(
        failureDetails.map((item) => item.id),
        i18n?.language
      );
      failTask(taskId, summary);
      appToast.error(`${summary} · ${t("localCli.updatesFocus.bulkFailedItems", { names })}`);
    }
  };

  const handleOpenFolder = async (tool: LocalCliTool) => {
    try {
      await api.openLocalCliFolder(tool.detected_path);
      appToast.success(t("localCli.folder.opened"), { duration: 3000 });
    } catch (error: any) {
      appToast.error(
        t("localCli.folder.openFailed", {
          error: error?.message || String(error),
        }),
        { duration: 5000 }
      );
    }
  };

  const handleConfirmUninstall = async () => {
    if (!pendingUninstall || isUninstalling) return;
    const tool = pendingUninstall;
    try {
      await uninstallTool(tool);
    } catch {
      // 错误提示由 useUninstallLocalCliTool 的 onError 统一处理
    } finally {
      setPendingUninstall(null);
    }
  };

  const handleFocusUpdates = (tab?: string) => {
    setActiveTab(tab ?? "all");
    setShowUpdatesOnly(true);
    setSearch("");
  };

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
                <h1 className="text-headline text-foreground">{t("localCli.title")}</h1>
                <div className="flex items-center gap-2">
                  <button
                    onClick={handleRescan}
                    disabled={
                      isLoading ||
                      isRescanning ||
                      isChecking ||
                      isUpdating ||
                      isUninstalling ||
                      bulkUpdateProgress !== null
                    }
                    className="apple-button-secondary h-10 px-4 flex items-center gap-2 disabled:opacity-50 text-sm"
                  >
                    {isLoading || isRescanning ? (
                      <Loader2 className="w-4 h-4 animate-spin" />
                    ) : (
                      <RefreshCw className="w-4 h-4" />
                    )}
                    {t("localCli.rescan")}
                  </button>
                  <button
                    onClick={handleCheckUpdates}
                    disabled={
                      isChecking ||
                      isRescanning ||
                      isUpdating ||
                      isUninstalling ||
                      bulkUpdateProgress !== null
                    }
                    className="apple-button-primary h-10 px-5 flex items-center gap-2 disabled:opacity-50"
                  >
                    {isChecking ? (
                      <>
                        <Loader2 className="w-4 h-4 animate-spin" />
                        {t("localCli.checking")}
                      </>
                    ) : (
                      <>
                        <RefreshCw className="w-4 h-4" />
                        {t("localCli.checkUpdates")}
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
                setSearch("");
              }}
              items={[
                { value: "all", label: t("localCli.tabs.all", { count: tabCounts.all }) },
                ...activeManagers.map((manager) => ({
                  value: manager,
                  label: t(`localCli.tabs.${manager}`, { count: tabCounts[manager] || 0 }),
                })),
              ]}
              className="flex items-center gap-2 mb-4 flex-wrap"
            />

            <div className="flex gap-3 items-center flex-wrap">
              <div className="relative flex-1 min-w-[300px]">
                <Search className="absolute left-4 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
                <input
                  type="text"
                  data-global-search="true"
                  placeholder={t("localCli.search")}
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  className="apple-input w-full h-10 pl-11 pr-4"
                />
              </div>
            </div>

            {bulkFailures.length > 0 && (
              <div className="mt-4 rounded-2xl border border-destructive/30 bg-destructive/5 px-4 py-3 text-xs space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-destructive flex items-center gap-1.5">
                    <AlertCircle className="w-3.5 h-3.5" />
                    {t("localCli.updatesFocus.bulkErrorSummary", { count: bulkFailures.length })}
                  </span>
                  <button
                    type="button"
                    onClick={() => setBulkFailures([])}
                    className="text-muted-foreground hover:text-foreground"
                    aria-label={t("common.close", "Close")}
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
                <ul className="space-y-1 text-muted-foreground max-h-28 overflow-y-auto">
                  {bulkFailures.map((item) => (
                    <li
                      key={item.detectedPath}
                      className="truncate"
                      title={`${item.id} (${item.detectedPath}): ${item.error}`}
                    >
                      <span className="font-mono font-medium text-foreground">{item.id}</span>:{" "}
                      {item.error}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {updateCount > 0 && (
              <div className="mt-4 flex flex-wrap items-center gap-2 rounded-2xl border border-primary/15 bg-primary/5 px-4 py-3">
                <span className="text-sm font-medium text-foreground">
                  {t("localCli.updatesFocus.title", { count: updateCount })}
                </span>
                <button
                  type="button"
                  onClick={() => handleFocusUpdates("all")}
                  className={`h-8 rounded-full px-3 text-xs transition-colors ${
                    activeTab === "all" && showUpdatesOnly
                      ? "bg-primary text-primary-foreground"
                      : "bg-card text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {t("localCli.tabs.all", { count: updateCount })}
                </button>
                {activeManagers
                  .filter((m) => tools.some((t) => t.manager === m && t.update_available))
                  .map((manager) => {
                    const count = tools.filter(
                      (t) => t.manager === manager && t.update_available
                    ).length;
                    return (
                      <button
                        key={manager}
                        type="button"
                        onClick={() => handleFocusUpdates(manager)}
                        className={`h-8 rounded-full px-3 text-xs transition-colors ${
                          activeTab === manager && showUpdatesOnly
                            ? "bg-primary text-primary-foreground"
                            : "bg-card text-muted-foreground hover:text-foreground"
                        }`}
                      >
                        {managerLabel(manager, (key) => t(key))} ({count})
                      </button>
                    );
                  })}
                <div className="ml-auto flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleBulkUpdate}
                    disabled={
                      bulkUpdateProgress !== null ||
                      isChecking ||
                      isRescanning ||
                      isUpdating ||
                      isUninstalling
                    }
                    className="h-8 rounded-full bg-primary px-3 text-xs font-medium text-primary-foreground transition-colors hover:bg-primary/90 disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-1.5"
                  >
                    {bulkUpdateProgress ? (
                      <>
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        {t("localCli.updatesFocus.bulkUpdating", {
                          done: bulkUpdateProgress.done,
                          total: bulkUpdateProgress.total,
                        })}
                      </>
                    ) : (
                      t("localCli.updatesFocus.bulkUpdate")
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowUpdatesOnly((v) => !v)}
                    className="h-8 rounded-full border border-border bg-card px-3 text-xs text-muted-foreground transition-colors hover:text-foreground"
                  >
                    {showUpdatesOnly
                      ? t("localCli.updatesFocus.showAll")
                      : t("localCli.updatesFocus.showOnly")}
                  </button>
                </div>
              </div>
            )}

            {busyMessage && (
              <div className="mt-4">
                <PageBusyNotice message={busyMessage} />
              </div>
            )}
          </div>
        </div>
      </div>

      <div
        ref={listContainerRef}
        className="flex-1 overflow-y-auto overscroll-contain px-8 pb-8"
        onScroll={(e) => {
          const el = e.currentTarget as HTMLDivElement;
          setIsHeaderCollapsed((prev) => nextHeaderCollapsedState(el, prev));
        }}
      >
        <div className={`max-w-6xl mx-auto ${isHeaderCollapsed ? "pt-4" : "pt-6"}`}>
          {isLoading ? (
            <CardGridSkeleton count={6} />
          ) : filtered.length > 0 ? (
            <VirtualizedCardGrid
              items={filtered}
              scrollContainerRef={listContainerRef}
              getKey={(tool) => tool.detected_path}
              estimatedRowHeight={240}
              renderItem={(tool) => (
                <CliToolCard
                  tool={tool}
                  description={getToolDescription(tool)}
                  isFetchingDesc={
                    isFetchingDesc && !tool.description && !descriptionMap[tool.detected_path]
                  }
                  onUpdate={handleUpdateTool}
                  isUpdating={isUpdating && updatingTool?.detected_path === tool.detected_path}
                  onOpenFolder={handleOpenFolder}
                  onRequestUninstall={setPendingUninstall}
                  isUninstalling={
                    isUninstalling && uninstallingTool?.detected_path === tool.detected_path
                  }
                  isAnyOperationPending={
                    isRescanning ||
                    isUpdating ||
                    isChecking ||
                    isUninstalling ||
                    bulkUpdateProgress !== null
                  }
                />
              )}
            />
          ) : (
            <div className="flex flex-col items-center justify-center py-20 apple-card">
              <div className="w-20 h-20 rounded-full bg-secondary flex items-center justify-center mb-5">
                {search || activeTab !== "all" ? (
                  <SearchX className="w-10 h-10 text-muted-foreground" />
                ) : (
                  <Package className="w-10 h-10 text-muted-foreground" />
                )}
              </div>
              <p className="text-sm text-muted-foreground">
                {search.trim()
                  ? t("localCli.empty.noResults", { query: search })
                  : activeTab !== "all"
                    ? t("localCli.empty.noItemsInFilter")
                    : showUpdatesOnly
                      ? t("localCli.empty.noUpdates")
                      : t("localCli.empty.all")}
              </p>
              {(search || activeTab !== "all") && (
                <button
                  onClick={() => {
                    setSearch("");
                    setActiveTab("all");
                    setShowUpdatesOnly(false);
                  }}
                  className="mt-5 apple-button-secondary"
                >
                  {t("localCli.empty.clearFilters")}
                </button>
              )}
              {!search && activeTab === "all" && showUpdatesOnly && (
                <button
                  onClick={() => setShowUpdatesOnly(false)}
                  className="mt-5 apple-button-secondary"
                >
                  {t("localCli.updatesFocus.showAll")}
                </button>
              )}
            </div>
          )}
        </div>
      </div>

      <SkillUninstallConfirmDialog
        open={pendingUninstall !== null}
        skillName={pendingUninstall?.id ?? ""}
        operationCount={1}
        pathCount={1}
        isConfirming={
          pendingUninstall
            ? isUninstalling && uninstallingTool?.detected_path === pendingUninstall.detected_path
            : false
        }
        labels={{
          title: t("localCli.uninstallDialog.title"),
          description: t("localCli.uninstallDialog.description", {
            name: pendingUninstall?.id ?? "",
          }),
          impact: t("localCli.uninstallDialog.impact", {
            manager: pendingUninstall
              ? managerLabel(pendingUninstall.manager, (key) => t(key))
              : "",
            package: pendingUninstall?.package_name ?? pendingUninstall?.id ?? "",
          }),
          cancel: t("localCli.uninstallDialog.cancel"),
          confirm: t("localCli.uninstallDialog.confirm"),
          confirming: t("localCli.uninstallDialog.confirming"),
        }}
        onCancel={() => {
          if (!isUninstalling) setPendingUninstall(null);
        }}
        onConfirm={() => {
          void handleConfirmUninstall();
        }}
      />
    </div>
  );
}

function formatLastChecked(value: string | undefined, fallback: string): string {
  if (!value) return fallback;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return fallback;

  return new Intl.DateTimeFormat(undefined, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

const CliToolCard = React.memo(function CliToolCard({
  tool,
  description,
  isFetchingDesc,
  onUpdate,
  onOpenFolder,
  onRequestUninstall,
  isUpdating,
  isUninstalling,
  isAnyOperationPending,
}: {
  tool: LocalCliTool;
  description?: string;
  isFetchingDesc: boolean;
  onUpdate: (tool: LocalCliTool) => void;
  onOpenFolder: (tool: LocalCliTool) => void;
  onRequestUninstall: (tool: LocalCliTool) => void;
  isUpdating: boolean;
  isUninstalling: boolean;
  isAnyOperationPending: boolean;
}) {
  const { t } = useTranslation();
  const hasUpdate = tool.update_available;
  const isFailed = tool.update_status === "failed";
  const isNativeSelfUpdater = canNativeSelfUpdate(tool);
  const canRunUpdate = hasUpdate || isNativeSelfUpdater || (isFailed && canAutoUpdate(tool));
  const packageName = tool.package_name && tool.package_name !== tool.id ? tool.package_name : null;
  const lastChecked = formatLastChecked(tool.last_checked, t("localCli.card.notChecked"));

  return (
    <div className="apple-card p-4 group flex flex-col relative h-full">
      <div className="flex items-start justify-between gap-3 mb-3">
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2.5 mb-1 flex-wrap">
            <h3 className="font-semibold text-foreground font-mono text-sm truncate">{tool.id}</h3>
            <span className="text-[10px] uppercase tracking-normal bg-secondary text-muted-foreground px-1.5 py-0.5 rounded-md font-medium">
              {managerLabel(tool.manager, (key) => t(key))}
            </span>
            {hasUpdate && (
              <span className="text-[10px] bg-amber-500/15 text-amber-600 border border-amber-500/40 px-2 py-0.5 rounded-full font-medium">
                {t("localCli.update")}
              </span>
            )}
            {tool.update_status === "success" && (
              <span className="text-[10px] bg-emerald-500/15 text-emerald-600 border border-emerald-500/40 px-2 py-0.5 rounded-full font-medium">
                {t("localCli.updated")}
              </span>
            )}
            {isFailed && (
              <span className="text-[10px] bg-destructive/15 text-destructive border border-destructive/40 px-2 py-0.5 rounded-full font-medium">
                {t("localCli.updateFailed")}
              </span>
            )}
          </div>
          {packageName && (
            <div className="text-xs text-muted-foreground font-mono truncate">{packageName}</div>
          )}
          {tool.bundled_tool_ids && tool.bundled_tool_ids.length > 0 && (
            <div
              className="text-[11px] text-muted-foreground/60 mt-0.5"
              title={tool.bundled_tool_ids.join(", ")}
            >
              +{tool.bundled_tool_ids.length} {t("localCli.card.bundledTools")}
            </div>
          )}
        </div>

        <div className="flex gap-2 shrink-0">
          {canRunUpdate && (
            <button
              onClick={() => onUpdate(tool)}
              disabled={isAnyOperationPending}
              title={
                isNativeSelfUpdater && !hasUpdate
                  ? t("localCli.card.nativeSelfUpdateHint")
                  : undefined
              }
              className="apple-button-primary h-8 px-3 text-xs flex items-center gap-1.5"
            >
              {isUpdating ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  {t("localCli.card.updating")}
                </>
              ) : (
                <>
                  <Download className="w-3.5 h-3.5" />
                  {isFailed
                    ? t("localCli.card.retryUpdate")
                    : hasUpdate
                      ? t("localCli.update")
                      : t("localCli.card.checkAndUpdate")}
                </>
              )}
            </button>
          )}
          {tool.manager !== "native" && tool.manager !== "unknown" && tool.package_name && (
            <button
              onClick={() => onRequestUninstall(tool)}
              disabled={isAnyOperationPending}
              aria-label={`${t("localCli.uninstall")}: ${tool.id}`}
              title={`${t("localCli.uninstall")}: ${tool.id}`}
              className="apple-button-destructive h-8 px-3 text-xs flex items-center gap-1.5"
            >
              {isUninstalling ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  {t("localCli.card.uninstalling")}
                </>
              ) : (
                <>
                  <Trash2 className="w-3.5 h-3.5" />
                  {t("localCli.uninstall")}
                </>
              )}
            </button>
          )}
        </div>
      </div>

      {description ? (
        <p
          title={description}
          className="text-sm text-muted-foreground leading-5 mb-3 line-clamp-2"
        >
          {description}
        </p>
      ) : isFetchingDesc ? (
        <div className="flex items-center gap-2 mb-3 text-xs text-muted-foreground/60">
          <Loader2 className="w-3 h-3 animate-spin" />
          <span>...</span>
        </div>
      ) : null}

      {tool.update_check_error && (
        <p
          role="status"
          title={tool.update_check_error}
          className="mb-3 rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-2 text-xs text-amber-700 break-words"
        >
          {t("localCli.card.checkFailed", { error: tool.update_check_error })}
        </p>
      )}

      {tool.update_log && (
        <details className="mb-3 rounded-lg border border-border/70 bg-secondary/40 px-2.5 py-1.5 text-xs">
          <summary className="cursor-pointer font-medium text-muted-foreground hover:text-foreground select-none">
            {t("localCli.card.updateLog")}
          </summary>
          <pre className="mt-2 max-h-36 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-foreground/90">
            {tool.update_log}
          </pre>
        </details>
      )}

      <div className="grid grid-cols-2 gap-x-4 gap-y-1.5 mb-3 text-xs mt-auto">
        <div className="min-w-0">
          <span className="text-muted-foreground">{t("localCli.card.version")}</span>{" "}
          <span className="font-mono font-medium text-foreground">
            {tool.current_version ?? t("localCli.card.noVersion")}
          </span>
        </div>
        {hasUpdate && tool.latest_version && (
          <div className="min-w-0">
            <span className="text-muted-foreground">{t("localCli.card.latest")}</span>{" "}
            <span className="font-mono font-medium text-amber-600">v{tool.latest_version}</span>
          </div>
        )}
        <div className="min-w-0 col-span-2">
          <span className="text-muted-foreground">{t("localCli.card.lastChecked")}</span>{" "}
          <span className="font-mono text-foreground/80">{lastChecked}</span>
        </div>
      </div>

      <div className="pt-3 border-t border-border/60">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => onOpenFolder(tool)}
            aria-label={`${t("localCli.card.openFolder")}: ${tool.detected_path}`}
            title={`${t("localCli.card.openFolder")}: ${tool.detected_path}`}
            className="text-blue-500 hover:text-blue-600 transition-colors"
          >
            <FolderOpen className="w-4 h-4" />
          </button>
          <p
            title={tool.detected_path}
            className="text-xs text-muted-foreground/60 font-mono truncate"
          >
            {tool.detected_path}
          </p>
        </div>
      </div>
    </div>
  );
});
