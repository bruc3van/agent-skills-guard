import { useState } from "react";
import { useTranslation } from "react-i18next";
import {
  LayoutDashboard,
  Package,
  ShoppingCart,
  Settings,
  Terminal,
  ChevronUp,
  ChevronDown,
  Loader2,
  CheckCircle2,
  AlertCircle,
  X,
} from "lucide-react";
import { useNavigationProtection } from "../hooks/useNavigationProtection";
import { useTaskQueue } from "../contexts/TaskQueueContext";
import type { TabType } from "../types";

interface SidebarProps {
  currentTab: TabType;
  onTabChange: (tab: TabType) => void;
}

const mainNavItems: { id: TabType; icon: typeof LayoutDashboard; labelKey: string }[] = [
  { id: "overview", icon: LayoutDashboard, labelKey: "nav.overview" },
  { id: "marketplace", icon: ShoppingCart, labelKey: "nav.marketplace" },
  { id: "installed", icon: Package, labelKey: "nav.installed" },
  { id: "local-cli", icon: Terminal, labelKey: "nav.localCli" },
];

const settingsItem = { id: "settings" as TabType, icon: Settings, labelKey: "nav.settings" };

export function Sidebar({ currentTab, onTabChange }: SidebarProps) {
  const { t } = useTranslation();
  const { isBusy } = useNavigationProtection();
  const { tasks, runningCount, dismissTask, clearCompleted } = useTaskQueue();
  const [tasksExpanded, setTasksExpanded] = useState(false);

  const activeCount = Math.max(runningCount, isBusy ? 1 : 0);
  const failedCount = tasks.filter((task) => task.status === "error").length;
  const showTaskPill = activeCount > 0 || tasks.length > 0;
  const hasCompleted = tasks.some((task) => task.status !== "running");

  return (
    <aside className="w-[240px] flex-shrink-0 bg-sidebar flex flex-col">
      <nav className="p-4 space-y-1 flex-1 overflow-y-auto">
        {mainNavItems.map((item) => {
          const Icon = item.icon;
          const isActive =
            currentTab === item.id || (item.id === "marketplace" && currentTab === "repositories");

          return (
            <button
              key={item.id}
              onClick={() => onTabChange(item.id)}
              className={`sidebar-item w-full ${isActive ? "sidebar-item-active" : ""}`}
            >
              <Icon className="w-[18px] h-[18px]" strokeWidth={isActive ? 2.5 : 2} />
              <span>{t(item.labelKey)}</span>
            </button>
          );
        })}
      </nav>

      {showTaskPill && (
        <div className="px-3 pb-2">
          <div className="rounded-xl border border-border/70 bg-card/80 overflow-hidden shadow-sm">
            <button
              type="button"
              disabled={tasks.length === 0}
              aria-expanded={tasks.length > 0 ? tasksExpanded : undefined}
              onClick={() => {
                if (tasks.length === 0) return;
                setTasksExpanded((prev) => !prev);
              }}
              className={`w-full px-3 py-2 flex items-center justify-between gap-2 text-xs text-foreground transition-colors ${
                tasks.length > 0 ? "hover:bg-secondary/60 cursor-pointer" : "cursor-default"
              }`}
            >
              <span className="flex items-center gap-2 min-w-0">
                {activeCount > 0 ? (
                  <span className="relative flex h-2 w-2 flex-shrink-0">
                    <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-primary opacity-60" />
                    <span className="relative inline-flex rounded-full h-2 w-2 bg-primary" />
                  </span>
                ) : failedCount > 0 ? (
                  <AlertCircle className="w-3.5 h-3.5 text-destructive flex-shrink-0" />
                ) : (
                  <CheckCircle2 className="w-3.5 h-3.5 text-success flex-shrink-0" />
                )}
                <span className="truncate font-medium">
                  {activeCount > 0
                    ? runningCount > 0
                      ? t("sidebar.tasksRunning", { count: runningCount })
                      : t("sidebar.busy")
                    : failedCount > 0
                      ? t("sidebar.tasksFailed", { count: failedCount })
                      : t("sidebar.tasksCompleted", { count: tasks.length })}
                </span>
              </span>
              {tasks.length > 0 &&
                (tasksExpanded ? (
                  <ChevronDown className="w-3.5 h-3.5 text-muted-foreground flex-shrink-0" />
                ) : (
                  <ChevronUp className="w-3.5 h-3.5 text-muted-foreground flex-shrink-0" />
                ))}
            </button>

            {tasksExpanded && tasks.length > 0 && (
              <div className="border-t border-border/60 px-2.5 py-2 space-y-1.5 max-h-48 overflow-y-auto">
                {tasks.map((task) => (
                  <div
                    key={task.id}
                    className="flex items-start justify-between gap-2 text-[11px] leading-4"
                  >
                    <div className="flex items-start gap-1.5 min-w-0">
                      {task.status === "running" ? (
                        <Loader2 className="w-3 h-3 mt-0.5 text-primary animate-spin flex-shrink-0" />
                      ) : task.status === "done" ? (
                        <CheckCircle2 className="w-3 h-3 mt-0.5 text-success flex-shrink-0" />
                      ) : (
                        <AlertCircle className="w-3 h-3 mt-0.5 text-destructive flex-shrink-0" />
                      )}
                      <div className="min-w-0">
                        <div className="text-foreground truncate" title={task.label}>
                          {task.label}
                          {task.progress ? ` (${task.progress.done}/${task.progress.total})` : ""}
                        </div>
                        {task.detail && (
                          <div
                            className={`line-clamp-2 break-words ${
                              task.status === "error" ? "text-destructive" : "text-muted-foreground"
                            }`}
                            title={task.detail}
                          >
                            {task.detail}
                          </div>
                        )}
                      </div>
                    </div>
                    {task.status !== "running" && (
                      <button
                        type="button"
                        onClick={() => dismissTask(task.id)}
                        className="text-muted-foreground hover:text-foreground flex-shrink-0"
                        aria-label={t("common.close", "Close")}
                      >
                        <X className="w-3 h-3" />
                      </button>
                    )}
                  </div>
                ))}
                {hasCompleted && (
                  <button
                    type="button"
                    onClick={clearCompleted}
                    className="w-full pt-1 text-[11px] text-primary hover:underline text-left"
                  >
                    {t("sidebar.clearTasks")}
                  </button>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      <div className="p-4 border-t border-border/50">
        <button
          onClick={() => onTabChange(settingsItem.id)}
          className={`sidebar-item w-full ${
            currentTab === settingsItem.id ? "sidebar-item-active" : ""
          }`}
        >
          <settingsItem.icon
            className="w-[18px] h-[18px]"
            strokeWidth={currentTab === settingsItem.id ? 2.5 : 2}
          />
          <span>{t(settingsItem.labelKey)}</span>
        </button>
      </div>
    </aside>
  );
}
