import React from "react";
import { Download, Loader2, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";

export interface InstalledMarketplaceCardProps {
  marketplaceName: string;
  marketplaceRepo: string;
  description?: string;
  installedCount: number;
  totalCount: number;
  hasUpdate: boolean;
  latestHead?: string;
  isUpdating: boolean;
  isRemoving: boolean;
  isAnyOperationPending: boolean;
  onUpdate: () => void;
  onRemove: () => void;
}

export const InstalledMarketplaceCard = React.memo(function InstalledMarketplaceCard({
  marketplaceName,
  marketplaceRepo,
  description,
  installedCount,
  totalCount,
  hasUpdate,
  latestHead,
  isUpdating,
  isRemoving,
  isAnyOperationPending,
  onUpdate,
  onRemove,
}: InstalledMarketplaceCardProps) {
  const { t } = useTranslation();

  return (
    <div className="apple-card p-6 group flex flex-col h-full">
      <div className="flex items-start justify-between mb-4">
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2.5 mb-1 flex-wrap">
            <h3 className="font-semibold text-foreground">{marketplaceName}</h3>
            <span className="text-xs px-2.5 py-1 rounded-full font-medium text-purple-600 bg-purple-500/10">
              Marketplace
            </span>
          </div>
        </div>

        <div className="flex gap-2 ml-4">
          {hasUpdate && (
            <button
              onClick={onUpdate}
              disabled={isAnyOperationPending}
              title={
                latestHead
                  ? t("plugins.marketplaces.updates.available", { version: latestHead })
                  : undefined
              }
              className="apple-button-primary h-8 px-3 text-xs flex items-center gap-1.5"
            >
              {isUpdating ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  {t("plugins.marketplaces.updates.updating")}
                </>
              ) : (
                <>
                  <Download className="w-3.5 h-3.5" />
                  {t("plugins.marketplaces.updates.update")}
                </>
              )}
            </button>
          )}
          <button
            onClick={onRemove}
            disabled={isAnyOperationPending}
            className="apple-button-destructive h-8 px-3 text-xs flex items-center gap-1.5 disabled:opacity-50"
          >
            {isRemoving ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                {t("plugins.removingMarketplace")}
              </>
            ) : (
              <>
                <Trash2 className="w-3.5 h-3.5" />
                {t("plugins.removeMarketplace")}
              </>
            )}
          </button>
        </div>
      </div>

      {description && (
        <p className="text-sm text-muted-foreground mb-4 leading-5 line-clamp-3">{description}</p>
      )}

      <div className="text-sm text-muted-foreground mt-auto">
        <span className="text-blue-500 font-medium">
          {t("installed.marketplaces.pluginsCount")}
        </span>{" "}
        {installedCount} / {totalCount}
      </div>

      <div className="text-sm text-muted-foreground mt-2">
        <span className="text-blue-500 font-medium">{t("installed.marketplaces.source")}</span>{" "}
        {marketplaceRepo ? (
          <a
            href={marketplaceRepo}
            target="_blank"
            rel="noopener noreferrer"
            className="text-blue-500 hover:text-blue-600 transition-colors break-all"
          >
            {marketplaceRepo}
          </a>
        ) : (
          <span>{t("skills.empty")}</span>
        )}
      </div>
    </div>
  );
});
