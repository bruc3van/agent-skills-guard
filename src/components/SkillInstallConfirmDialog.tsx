import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { SecurityReport } from "@/types/security";
import { InstallPathSelector } from "./InstallPathSelector";
import { AlertDialogCancel } from "./ui/alert-dialog";
import { SkillSecurityDialog, SkillSecurityDialogConfirmButton } from "./ui/SkillSecurityDialog";
import { getDefaultInstallTargetToolIds, useAgentTools } from "@/lib/agent-tools";

export interface SkillInstallConfirmDialogProps {
  open: boolean;
  onClose: () => void;
  onConfirm: (selectedPath: string, targetTools: string[]) => void;
  report: SecurityReport | null;
  skillName: string;
  contentClassName?: string;
}

export function SkillInstallConfirmDialog({
  open,
  onClose,
  onConfirm,
  report,
  skillName,
  contentClassName = "max-w-2xl",
}: SkillInstallConfirmDialogProps) {
  const { t } = useTranslation();
  const [selectedPath, setSelectedPath] = useState<string>("");
  const { data: agentTools = [] } = useAgentTools();
  const [selectedTools, setSelectedTools] = useState<Set<string>>(() => new Set());
  const toolsInitializedRef = useRef(false);

  useEffect(() => {
    if (!open) {
      setSelectedPath("");
      toolsInitializedRef.current = false;
      return;
    }
    if (!toolsInitializedRef.current && agentTools.length > 0) {
      setSelectedTools(new Set(getDefaultInstallTargetToolIds(agentTools)));
      toolsInitializedRef.current = true;
    }
  }, [open, agentTools]);

  function toggleTool(id: string) {
    setSelectedTools((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  const confirmTone = !report
    ? "primary"
    : report.score < 50 || report.blocked
      ? "destructive"
      : report.partial_scan || report.score < 70
        ? "warning"
        : "success";

  const syncableTools = agentTools.filter((tool) => tool.id !== "agents");

  return (
    <SkillSecurityDialog
      open={open}
      onOpenChange={(nextOpen) => {
        if (!nextOpen) onClose();
      }}
      title={t("skills.marketplace.install.scanResult")}
      skillName={skillName}
      preparingLabel={t("skills.marketplace.install.preparingInstall")}
      report={report}
      issuePreviewCount={3}
      contentClassName={contentClassName}
      extraContent={
        <div className="border-t border-border py-4 space-y-4">
          <InstallPathSelector onSelect={setSelectedPath} />
          {syncableTools.length > 0 && (
            <div>
              <p className="text-xs text-muted-foreground mb-2 font-medium">
                {t("skills.marketplace.install.syncToOtherTools")}
              </p>
              <div className="flex flex-wrap gap-2">
                {syncableTools.map((tool) => (
                  <label
                    key={tool.id}
                    className="flex items-center gap-1.5 text-xs cursor-pointer select-none"
                  >
                    <input
                      type="checkbox"
                      checked={selectedTools.has(tool.id)}
                      onChange={() => toggleTool(tool.id)}
                      className="accent-primary"
                    />
                    {tool.label}
                  </label>
                ))}
              </div>
            </div>
          )}
        </div>
      }
      footer={
        <>
          <AlertDialogCancel>{t("skills.marketplace.install.cancel")}</AlertDialogCancel>
          <SkillSecurityDialogConfirmButton
            onClick={() => onConfirm(selectedPath, Array.from(selectedTools))}
            disabled={!report || !selectedPath}
            loadingLabel={t("skills.installing")}
            label={
              report?.partial_scan
                ? t("skills.marketplace.install.installCautiously")
                : report && (report.score < 50 || report.blocked)
                  ? t("skills.marketplace.install.installAnyway")
                  : t("skills.marketplace.install.confirmInstall")
            }
            tone={confirmTone}
          />
        </>
      }
    />
  );
}
