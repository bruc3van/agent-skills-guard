import { useEffect, useState } from "react";
import { Lightbulb } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { SecurityReport } from "@/types/security";
import { AlertDialogCancel } from "../ui/alert-dialog";
import { SkillSecurityDialog, SkillSecurityDialogConfirmButton } from "../ui/SkillSecurityDialog";

export interface SkillUpdateConfirmDialogProps {
  open: boolean;
  onClose: () => void;
  onConfirm: (forceOverwrite: boolean) => void;
  isConfirming: boolean;
  report: SecurityReport | null;
  conflicts: string[];
  skillName: string;
}

export function SkillUpdateConfirmDialog({
  open,
  onClose,
  onConfirm,
  isConfirming,
  report,
  conflicts,
  skillName,
}: SkillUpdateConfirmDialogProps) {
  const { t } = useTranslation();
  const [forceOverwrite, setForceOverwrite] = useState(false);

  useEffect(() => {
    setForceOverwrite(false);
  }, [open, skillName]);
  const hasConflicts = conflicts.length > 0;
  const confirmTone = !report
    ? "primary"
    : report.score < 50 || report.blocked
      ? "destructive"
      : report.partial_scan || report.score < 70
        ? "warning"
        : "primary";

  return (
    <SkillSecurityDialog
      open={open}
      onOpenChange={(nextOpen) => {
        if (!nextOpen) onClose();
      }}
      title={t("skills.installedPage.updateScanResult")}
      skillName={skillName}
      preparingLabel={t("skills.installedPage.preparingUpdate")}
      report={report}
      issuePreviewCount={5}
      contentClassName="max-w-2xl max-h-[80vh]"
      leadContent={
        <>
          <div className="rounded-lg bg-primary/10 p-3">
            <div className="flex items-center gap-2 text-sm text-primary">
              <Lightbulb className="h-4 w-4" />
              {t("skills.installedPage.updateTip")}
            </div>
          </div>

          {hasConflicts && (
            <div className="rounded-lg border border-warning/30 bg-warning/10 p-4">
              <div className="mb-1 font-medium text-warning">
                {t("skills.installedPage.conflictDetected")}
              </div>
              <div className="mb-2 text-sm text-muted-foreground">
                {t("skills.installedPage.conflictDescription")}
              </div>
              <ul className="max-h-32 space-y-1 overflow-y-auto text-xs text-warning">
                {conflicts.slice(0, 10).map((conflict, idx) => (
                  <li key={idx}>• {conflict}</li>
                ))}
                {conflicts.length > 10 && (
                  <li className="text-muted-foreground">
                    ... {t("skills.installedPage.andMore", { count: conflicts.length - 10 })}
                  </li>
                )}
              </ul>
              <label className="mt-3 flex cursor-pointer items-center gap-2 rounded-lg bg-card p-2">
                <input
                  type="checkbox"
                  checked={forceOverwrite}
                  onChange={(event) => setForceOverwrite(event.target.checked)}
                  className="h-4 w-4 rounded"
                />
                <span className="text-sm">{t("skills.installedPage.forceOverwrite")}</span>
              </label>
            </div>
          )}
        </>
      }
      footer={
        <>
          <AlertDialogCancel disabled={isConfirming}>
            {t("skills.marketplace.install.cancel")}
          </AlertDialogCancel>
          <SkillSecurityDialogConfirmButton
            onClick={() => onConfirm(forceOverwrite)}
            disabled={!report || Boolean(report.blocked) || (hasConflicts && !forceOverwrite)}
            isLoading={isConfirming}
            loadingLabel={t("skills.installedPage.applyingUpdate")}
            label={
              report?.partial_scan
                ? t("skills.installedPage.continueUpdate")
                : t("skills.marketplace.install.continue")
            }
            tone={confirmTone}
          />
        </>
      }
    />
  );
}
