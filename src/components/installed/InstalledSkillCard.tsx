import React, { useMemo } from "react";
import { Download, FolderOpen, Loader2, Plug, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { Skill, SkillPluginUpgradeCandidate } from "@/types";
import { api } from "@/lib/api";
import { appToast } from "@/lib/toast";
import { formatRepositoryTag } from "@/lib/utils";
import { getDisplayedToolIds, getVisibleInstalledPaths } from "@/lib/installed-skills";
import { ToolIcons } from "../ui/ToolIcons";
import { TypeCornerBadge } from "../ui/TypeCornerBadge";

export interface InstalledSkillCardProps {
  skill: Skill;
  pluginUpgradeCandidate?: SkillPluginUpgradeCandidate;
  onShowPluginUpgrade: () => void;
  onUninstall: () => void;
  onUninstallPath: (path: string) => void;
  onUpdate: () => void;
  onToggleTool: (toolId: string, active: boolean) => void;
  onRequestCancelSync?: (toolId: string, toolLabel: string) => void;
  toolPathMap: ReadonlyMap<string, string>;
  pendingToolId?: string | null;
  hasUpdate: boolean;
  isUninstalling: boolean;
  isPreparingUpdate: boolean;
  isApplyingUpdate: boolean;
  isAnyOperationPending: boolean;
  selectable?: boolean;
  selected?: boolean;
  onToggleSelect?: () => void;
}

export const InstalledSkillCard = React.memo(function InstalledSkillCard({
  skill,
  pluginUpgradeCandidate,
  onShowPluginUpgrade,
  onUninstall,
  onUninstallPath,
  onUpdate,
  onToggleTool,
  onRequestCancelSync,
  toolPathMap,
  pendingToolId,
  hasUpdate,
  isUninstalling,
  isPreparingUpdate,
  isApplyingUpdate,
  isAnyOperationPending,
  selectable = false,
  selected = false,
  onToggleSelect,
}: InstalledSkillCardProps) {
  const { t } = useTranslation();
  const extraPaths = useMemo(() => getVisibleInstalledPaths(skill), [skill]);
  const activeToolIds = useMemo(() => getDisplayedToolIds(skill), [skill]);

  return (
    <div
      className={`apple-card p-6 pt-10 group flex flex-col h-full relative ${
        selected ? "ring-2 ring-primary" : ""
      }`}
    >
      <TypeCornerBadge kind="skill" label={t("skills.badge")} />
      <div className="flex items-start justify-between mb-4">
        <div className="flex-1 flex items-start gap-2.5 min-w-0">
          {selectable && (
            <input
              type="checkbox"
              checked={selected}
              onChange={onToggleSelect}
              aria-label={skill.name}
              className="mt-1 h-4 w-4 rounded accent-primary cursor-pointer flex-shrink-0"
            />
          )}
          <div className="flex items-center gap-2.5 mb-1 flex-wrap min-w-0">
            <h3 className="font-semibold text-foreground">{skill.name}</h3>
            <span
              className={`text-xs px-2.5 py-1 rounded-full font-medium ${
                skill.repository_owner === "local"
                  ? "text-muted-foreground bg-secondary"
                  : "text-blue-600 bg-blue-500/10"
              }`}
            >
              {formatRepositoryTag(skill)}
            </span>
            {skill.is_local_only && (
              <span className="text-xs px-2.5 py-1 rounded-full font-medium text-amber-600 bg-amber-500/10">
                {t("installed_skills.local", "本地")}
              </span>
            )}
            {pluginUpgradeCandidate && (
              <span className="text-xs px-2.5 py-1 rounded-full font-medium text-warning bg-warning/10">
                {t("skills.installedPage.upgradeBadge")}
              </span>
            )}
          </div>
        </div>

        <div className="flex gap-2 ml-4 flex-shrink-0">
          {pluginUpgradeCandidate && (
            <button
              onClick={onShowPluginUpgrade}
              disabled={isAnyOperationPending}
              aria-label={`${t("skills.installedPage.upgradeToPlugin")}: ${skill.name}`}
              title={`${t("skills.installedPage.upgradeToPlugin")}: ${skill.name}`}
              className="apple-button-secondary h-8 px-3 text-xs flex items-center gap-1.5 disabled:opacity-50"
            >
              <Plug className="w-3.5 h-3.5" />
              {t("skills.installedPage.upgradeToPlugin")}
            </button>
          )}
          {hasUpdate && !skill.repository_owner?.includes("local") && (
            <button
              onClick={onUpdate}
              disabled={isAnyOperationPending}
              aria-label={`${t("skills.update")}: ${skill.name}`}
              title={`${t("skills.update")}: ${skill.name}`}
              className="apple-button-primary h-8 px-3 text-xs flex items-center gap-1.5"
            >
              {isPreparingUpdate || isApplyingUpdate ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  {isApplyingUpdate
                    ? t("skills.installedPage.applyingUpdate")
                    : t("skills.installedPage.securityChecking")}
                </>
              ) : (
                <>
                  <Download className="w-3.5 h-3.5" />
                  {t("skills.update")}
                </>
              )}
            </button>
          )}
          <button
            onClick={onUninstall}
            disabled={isAnyOperationPending}
            aria-label={`${t("skills.uninstallAll")}: ${skill.name}`}
            title={`${t("skills.uninstallAll")}: ${skill.name}`}
            className="apple-button-destructive h-8 px-3 text-xs flex items-center gap-1.5"
          >
            {isUninstalling ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                {t("skills.uninstalling")}
              </>
            ) : (
              <>
                <Trash2 className="w-3.5 h-3.5" />
                {t("skills.uninstallAll")}
              </>
            )}
          </button>
        </div>
      </div>

      <p
        title={skill.description || undefined}
        className="text-sm text-muted-foreground leading-5 min-h-[3.75rem] mb-4 line-clamp-3"
      >
        {skill.description || t("skills.noDescription")}
      </p>

      <div className="text-sm text-muted-foreground mb-4">
        <span className="text-blue-500 font-medium">{t("skills.repo")}</span>{" "}
        {skill.repository_url === "local" ? (
          <span>{skill.repository_url}</span>
        ) : (
          <a
            href={skill.repository_url}
            target="_blank"
            rel="noopener noreferrer"
            className="text-blue-500 hover:text-blue-600 transition-colors break-all"
          >
            {skill.repository_url}
          </a>
        )}
      </div>

      <ToolIcons
        activeToolIds={activeToolIds}
        isLocalOnly={skill.is_local_only}
        onToggle={onToggleTool}
        onRequestCancelSync={onRequestCancelSync}
        toolPathMap={toolPathMap}
        disabled={isAnyOperationPending}
        pendingToolId={pendingToolId}
      />

      {extraPaths.length > 0 && (
        <div className="pt-4 border-t border-border/60">
          <div className="text-xs font-medium text-blue-500 mb-3">
            {t("installed_skills.project_install_paths", { count: extraPaths.length })}
          </div>
          <div className="space-y-2">
            {extraPaths.map((path, idx) => (
              <div
                key={idx}
                className="flex items-center justify-between gap-3 p-3 bg-secondary/50 rounded-xl"
              >
                <div className="flex items-center gap-3 flex-1 min-w-0">
                  <button
                    onClick={async () => {
                      try {
                        await api.openSkillDirectory(path);
                        appToast.success(t("skills.folder.opened"), { duration: 5000 });
                      } catch (error: unknown) {
                        const msg = error instanceof Error ? error.message : String(error);
                        appToast.error(t("skills.folder.openFailed", { error: msg }), {
                          duration: 5000,
                        });
                      }
                    }}
                    aria-label={`${t("skills.folder.opened")}: ${path}`}
                    title={`${t("skills.folder.opened")}: ${path}`}
                    className="text-blue-500 hover:text-blue-600 transition-colors"
                  >
                    <FolderOpen className="w-4 h-4" />
                  </button>
                  <span className="text-sm text-muted-foreground truncate" title={path}>
                    {path}
                  </span>
                </div>
                <button
                  onClick={() => onUninstallPath(path)}
                  disabled={isAnyOperationPending}
                  aria-label={`${t("skills.uninstall")}: ${path}`}
                  title={`${t("skills.uninstall")}: ${path}`}
                  className="text-red-500 hover:text-red-600 transition-colors disabled:opacity-50"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
});
