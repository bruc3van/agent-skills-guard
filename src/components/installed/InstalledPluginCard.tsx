import React from "react";
import { Download, FolderOpen, Loader2, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { Plugin } from "@/types";
import { api } from "@/lib/api";
import { appToast } from "@/lib/toast";
import { formatRepositoryTag } from "@/lib/utils";
import { getVisiblePluginInstallPath } from "@/lib/installed-skills";
import { TypeCornerBadge } from "../ui/TypeCornerBadge";

export interface InstalledPluginCardProps {
  plugin: Plugin;
  hasUpdate: boolean;
  latestVersion?: string;
  isUpdating: boolean;
  isUninstalling: boolean;
  isAnyOperationPending: boolean;
  onUpdate: () => void;
  onUninstall: () => void;
}

export const InstalledPluginCard = React.memo(function InstalledPluginCard({
  plugin,
  hasUpdate,
  latestVersion,
  isUpdating,
  isUninstalling,
  isAnyOperationPending,
  onUpdate,
  onUninstall,
}: InstalledPluginCardProps) {
  const { t } = useTranslation();
  const installPath = getVisiblePluginInstallPath(plugin);

  return (
    <div className="apple-card p-6 pt-10 group flex flex-col h-full relative">
      <TypeCornerBadge kind="plugin" label={t("plugins.badge")} />
      <div className="flex items-start justify-between mb-4">
        <div className="flex-1">
          <div className="flex items-center gap-2.5 mb-1 flex-wrap">
            <h3 className="font-semibold text-foreground">{plugin.name}</h3>
            <span
              className={`text-xs px-2.5 py-1 rounded-full font-medium ${
                plugin.repository_owner === "local"
                  ? "text-muted-foreground bg-secondary"
                  : "text-blue-600 bg-blue-500/10"
              }`}
            >
              {formatRepositoryTag(plugin)}
            </span>
          </div>
          {plugin.marketplace_name && (
            <div className="text-xs text-muted-foreground">
              {t("plugins.marketplace")}: {plugin.marketplace_name}
            </div>
          )}
        </div>

        <div className="flex gap-2 ml-4">
          {hasUpdate && (
            <button
              onClick={onUpdate}
              disabled={isAnyOperationPending}
              aria-label={`${t("plugins.updates.update")}: ${plugin.name}`}
              title={
                latestVersion
                  ? `${t("plugins.updates.update")}: ${plugin.name} (${t("plugins.updates.available", { version: latestVersion })})`
                  : undefined
              }
              className="apple-button-primary h-8 px-3 text-xs flex items-center gap-1.5"
            >
              {isUpdating ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  {t("plugins.updates.updating")}
                </>
              ) : (
                <>
                  <Download className="w-3.5 h-3.5" />
                  {t("plugins.updates.update")}
                </>
              )}
            </button>
          )}
          <button
            onClick={onUninstall}
            disabled={isAnyOperationPending}
            aria-label={`${t("plugins.uninstall")}: ${plugin.name}`}
            title={`${t("plugins.uninstall")}: ${plugin.name}`}
            className="apple-button-destructive h-8 px-3 text-xs flex items-center gap-1.5 disabled:opacity-50"
          >
            {isUninstalling ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                {t("plugins.uninstalling")}
              </>
            ) : (
              <>
                <Trash2 className="w-3.5 h-3.5" />
                {t("plugins.uninstall")}
              </>
            )}
          </button>
        </div>
      </div>

      <p
        title={plugin.description || undefined}
        className="text-sm text-muted-foreground leading-5 min-h-[3.75rem] mb-4 line-clamp-3"
      >
        {plugin.description || t("plugins.noDescription")}
      </p>

      <div className="text-sm text-muted-foreground mb-4">
        <span className="text-blue-500 font-medium">{t("plugins.repo")}</span>{" "}
        <a
          href={plugin.repository_url}
          target="_blank"
          rel="noopener noreferrer"
          className="text-blue-500 hover:text-blue-600 transition-colors break-all"
        >
          {plugin.repository_url}
        </a>
      </div>

      {installPath && (
        <div className="pt-4 border-t border-border/60">
          <div className="text-xs font-medium text-blue-500 mb-3">
            {t("skills.installedPaths")} (1)
          </div>
          <div className="space-y-2">
            <div className="flex items-center gap-3 p-3 bg-secondary/50 rounded-xl">
              <button
                onClick={async () => {
                  try {
                    await api.openSkillDirectory(installPath);
                    appToast.success(t("skills.folder.opened"), { duration: 5000 });
                  } catch (error: unknown) {
                    const msg = error instanceof Error ? error.message : String(error);
                    appToast.error(t("skills.folder.openFailed", { error: msg }), {
                      duration: 5000,
                    });
                  }
                }}
                aria-label={`${t("skills.folder.opened")}: ${installPath}`}
                title={`${t("skills.folder.opened")}: ${installPath}`}
                className="text-blue-500 hover:text-blue-600 transition-colors"
              >
                <FolderOpen className="w-4 h-4" />
              </button>
              <span className="text-sm text-muted-foreground truncate" title={installPath}>
                {installPath}
              </span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
});
