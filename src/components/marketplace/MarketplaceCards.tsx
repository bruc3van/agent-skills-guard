import React from "react";
import { CheckCircle, Download, Loader2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { Plugin, Skill } from "@/types";
import { formatRepositoryTag } from "@/lib/utils";
import { TypeCornerBadge } from "../ui/TypeCornerBadge";

export interface MarketplaceSkillCardProps {
  skill: Skill;
  onInstall: (skill: Skill) => void;
  isInstalling: boolean;
  isPreparing: boolean;
  isAnyOperationPending: boolean;
}

export const MarketplaceSkillCard = React.memo(function MarketplaceSkillCard({
  skill,
  onInstall,
  isInstalling,
  isPreparing,
  isAnyOperationPending,
}: MarketplaceSkillCardProps) {
  const { t } = useTranslation();

  const actionLabel = isPreparing
    ? `${t("skills.scanning")}: ${skill.name}`
    : isInstalling
      ? `${t("skills.installing")}: ${skill.name}`
      : skill.installed
        ? `${t("skills.installToOther")}: ${skill.name}`
        : `${t("skills.install")}: ${skill.name}`;

  return (
    <div className="apple-card p-5 pt-10 flex flex-col relative">
      <TypeCornerBadge kind="skill" label={t("skills.badge")} />
      <div className="flex items-start justify-between gap-4 mb-3">
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap mb-1">
            <h3 className="font-medium text-foreground">{skill.name}</h3>
            <span
              className={`text-xs px-2 py-0.5 rounded-full ${
                skill.repository_owner === "local"
                  ? "bg-muted text-muted-foreground"
                  : "bg-blue-500/10 text-blue-600"
              }`}
            >
              {formatRepositoryTag(skill)}
            </span>
            {skill.installed && (
              <span className="text-xs px-2 py-0.5 rounded-full bg-green-500/10 text-green-600">
                {t("skills.installed")}
              </span>
            )}
            {isInstalling && (
              <span className="text-xs px-2 py-0.5 rounded-full bg-blue-500/10 text-blue-600">
                {t("skills.installing")}
              </span>
            )}
          </div>
        </div>

        <div className="flex gap-2 flex-shrink-0">
          <button
            onClick={() => onInstall(skill)}
            disabled={isAnyOperationPending}
            aria-label={actionLabel}
            title={actionLabel}
            className="apple-button-primary h-8 px-3 text-xs flex items-center gap-1.5 disabled:opacity-50"
          >
            {isPreparing ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                <span className="hidden sm:inline">{t("skills.scanning")}</span>
              </>
            ) : isInstalling ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                <span className="hidden sm:inline">{t("skills.installing")}</span>
              </>
            ) : (
              <>
                <Download className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">
                  {skill.installed ? t("skills.installToOther") : t("skills.install")}
                </span>
              </>
            )}
          </button>
        </div>
      </div>

      <p
        title={skill.description || undefined}
        className="text-sm text-muted-foreground leading-5 min-h-[3.75rem] mb-3 line-clamp-3"
      >
        {skill.description || t("skills.noDescription")}
      </p>

      <div className="text-xs text-muted-foreground mt-auto">
        <span className="text-blue-500 font-medium">{t("skills.repo")}</span>{" "}
        <a
          href={skill.repository_url}
          target="_blank"
          rel="noopener noreferrer"
          className="text-blue-500 hover:text-blue-600 hover:underline break-all transition-colors"
        >
          {skill.repository_url}
        </a>
      </div>
    </div>
  );
});

export interface MarketplacePluginCardProps {
  plugin: Plugin;
  isInstalling: boolean;
  isAnyOperationPending: boolean;
  onViewLog: (plugin: Plugin) => void;
  onInstall: (plugin: Plugin) => void;
}

export const MarketplacePluginCard = React.memo(function MarketplacePluginCard({
  plugin,
  isInstalling,
  isAnyOperationPending,
  onViewLog,
  onInstall,
}: MarketplacePluginCardProps) {
  const { t } = useTranslation();
  const isUnsupported = plugin.install_status === "unsupported";
  const isBlocked = plugin.install_status === "blocked";
  const canViewLog =
    plugin.install_log != null ||
    ["installed", "already_installed", "failed", "uninstalled", "uninstall_failed"].includes(
      plugin.install_status ?? ""
    );

  const actionLabel = plugin.installed
    ? `${t("market.installed")}: ${plugin.name}`
    : isUnsupported
      ? `${t("plugins.unsupported")}: ${plugin.name}`
      : isInstalling
        ? `${t("plugins.installing")}: ${plugin.name}`
        : `${t("plugins.install")}: ${plugin.name}`;

  return (
    <div className="apple-card p-5 pt-10 flex flex-col relative">
      <TypeCornerBadge kind="plugin" label={t("plugins.badge")} />
      <div className="flex items-start justify-between gap-4 mb-3">
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap mb-1">
            <h3 className="font-medium text-foreground">{plugin.name}</h3>
            <span
              className={`text-xs px-2 py-0.5 rounded-full ${
                plugin.repository_owner === "local"
                  ? "bg-muted text-muted-foreground"
                  : "bg-blue-500/10 text-blue-600"
              }`}
            >
              {formatRepositoryTag(plugin)}
            </span>
            {isUnsupported && (
              <span className="text-xs px-2 py-0.5 rounded-full bg-yellow-500/10 text-yellow-700">
                {t("plugins.unsupported")}
              </span>
            )}
            {isBlocked && (
              <span className="text-xs px-2 py-0.5 rounded-full bg-red-500/10 text-red-600">
                {t("plugins.status.blocked")}
              </span>
            )}
          </div>
          <p className="text-xs text-muted-foreground">
            {t("plugins.marketplace")}: {plugin.marketplace_name}
          </p>
        </div>

        <div className="flex gap-2">
          {isBlocked && !plugin.installed && (
            <button
              onClick={() => onInstall(plugin)}
              disabled={isAnyOperationPending}
              className="apple-button-secondary text-xs"
            >
              {t("overview.rescan")}
            </button>
          )}
          <button
            onClick={() => onInstall(plugin)}
            disabled={isAnyOperationPending || plugin.installed || isUnsupported || isBlocked}
            aria-label={actionLabel}
            title={actionLabel}
            className="apple-button-primary h-8 px-3 text-xs flex items-center gap-1.5 disabled:opacity-50"
          >
            {plugin.installed ? (
              <>
                <CheckCircle className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">{t("market.installed")}</span>
              </>
            ) : isInstalling ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                <span className="hidden sm:inline">{t("plugins.installing")}</span>
              </>
            ) : (
              <>
                <Download className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">{t("plugins.install")}</span>
              </>
            )}
          </button>
        </div>
      </div>

      <p
        title={plugin.description || undefined}
        className="text-sm text-muted-foreground leading-5 min-h-[3.75rem] mb-3 line-clamp-3"
      >
        {plugin.description || t("plugins.noDescription")}
      </p>

      <div className="text-xs text-muted-foreground space-y-1">
        <div>
          <span className="text-blue-500 font-medium">{t("plugins.repo")}</span>{" "}
          <a
            href={plugin.repository_url}
            target="_blank"
            rel="noopener noreferrer"
            className="text-blue-500 hover:text-blue-600 hover:underline break-all transition-colors"
          >
            {plugin.repository_url}
          </a>
        </div>
      </div>

      {canViewLog && (
        <button
          onClick={() => onViewLog(plugin)}
          className="mt-3 text-xs text-blue-500 hover:text-blue-600 transition-colors self-start"
        >
          {t("plugins.viewLog")}
        </button>
      )}
    </div>
  );
});
