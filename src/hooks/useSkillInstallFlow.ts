import { useCallback } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { api } from "@/lib/api";
import { ApiError } from "@/lib/api-error";
import { addRecentInstallPath } from "@/lib/storage";
import { appToast } from "@/lib/toast";
import {
  INSTALLED_SKILLS_QUERY_KEY,
  SCAN_RESULTS_QUERY_KEY,
  SKILLS_CATALOG_QUERY_KEY,
} from "./useSkills";
import type { SecurityReport } from "@/types/security";

export function isLinkCreationAllFailed(error: unknown): boolean {
  if (error instanceof ApiError) return error.code === "LINK_CREATION_ALL_FAILED";
  const message = error instanceof Error ? error.message : String(error);
  return message.startsWith("LINK_CREATION_ALL_FAILED");
}

export function useSkillInstallFlow() {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const refetchSkillQueries = useCallback(
    () =>
      Promise.all([
        queryClient.refetchQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true }),
        queryClient.refetchQueries({ queryKey: INSTALLED_SKILLS_QUERY_KEY, exact: true }),
        queryClient.refetchQueries({ queryKey: SCAN_RESULTS_QUERY_KEY, exact: true }),
      ]),
    [queryClient]
  );

  const confirmSkillInstall = useCallback(
    async ({
      skillId,
      report,
      selectedPath,
      targetTools,
      onInstalled,
    }: {
      skillId: string;
      report: SecurityReport | null;
      selectedPath: string;
      targetTools: string[];
      onInstalled?: () => void;
    }) => {
      try {
        await api.confirmSkillInstallation(
          skillId,
          selectedPath,
          Boolean(report?.partial_scan || report?.skipped_files?.length),
          targetTools
        );
        addRecentInstallPath(selectedPath);
        await refetchSkillQueries();
        onInstalled?.();
        appToast.success(t("skills.toast.installed"));
        return true;
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : String(error);
        if (isLinkCreationAllFailed(error)) {
          addRecentInstallPath(selectedPath);
          await refetchSkillQueries();
          onInstalled?.();
          appToast.warning(`${t("skills.toast.installedWithSyncWarning")}: ${message}`);
          return true;
        }
        appToast.error(`${t("skills.toast.installFailed")}: ${message}`);
        return false;
      }
    },
    [refetchSkillQueries, t]
  );

  return { confirmSkillInstall, refetchSkillQueries };
}
