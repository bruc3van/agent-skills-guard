import React, { useMemo, useState } from "react";
import { Network, Loader2, FolderOpen } from "lucide-react";
import { useTranslation } from "react-i18next";
import { api } from "@/lib/api";
import { appToast } from "@/lib/toast";
import { useAgentTools } from "@/lib/agent-tools";
import {
  AntigravityIcon,
  ClaudeCodeIcon,
  CodexIcon,
  OpenCodeIcon,
  type BrandIconProps,
} from "@/components/icons/BrandIcons";
import {
  AlertDialog,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "./alert-dialog";

type IconComponent = React.FC<BrandIconProps>;

interface ToolIconsProps {
  activeToolIds: string[];
  isLocalOnly?: boolean;
  onToggle: (toolId: string, active: boolean) => void;
  disabled?: boolean;
  pendingToolId?: string | null;
  /** 父级预计算的 toolId -> 目录路径映射，传入后避免每张卡片重复订阅 useAgentTools */
  toolPathMap?: ReadonlyMap<string, string>;
  /** 父级托管的取消同步确认回调，传入后避免每张卡片挂载独立 AlertDialog */
  onRequestCancelSync?: (toolId: string, toolLabel: string) => void;
}

export interface ToolDef {
  id: string;
  label: string;
  Icon: IconComponent;
  color: string;
  bg: string;
}

export const AGENT_TOOL_DEFS: ToolDef[] = [
  {
    id: "claude-code",
    label: "Claude Code",
    Icon: ClaudeCodeIcon,
    color: "#D97757",
    bg: "#D9775715",
  },
  {
    id: "codex",
    label: "Codex",
    Icon: CodexIcon,
    color: "#4d9de0",
    bg: "#4d9de015",
  },
  {
    id: "antigravity",
    label: "Antigravity",
    Icon: AntigravityIcon,
    color: "#8b5cf6",
    bg: "#8b5cf615",
  },
  {
    id: "opencode",
    label: "OpenCode",
    Icon: OpenCodeIcon,
    color: "#374151",
    bg: "#37415115",
  },
];

async function openToolDir(path: string, formatError: (error: string) => string) {
  try {
    await api.openSkillDirectory(path);
  } catch (error: unknown) {
    const msg = error instanceof Error ? error.message : String(error);
    appToast.error(formatError(msg));
  }
}

export function buildToolPathMap(
  agentTools: Array<{ id: string; present: boolean; path?: string | null }>
): Map<string, string> {
  const map = new Map<string, string>();
  for (const tool of agentTools) {
    if (tool.present && tool.path) {
      map.set(tool.id, tool.path);
    }
  }
  return map;
}

function ToolIconsFallbackPathMap(props: Omit<ToolIconsProps, "toolPathMap">) {
  const { data: agentTools = [] } = useAgentTools();
  const toolPathMap = useMemo(() => buildToolPathMap(agentTools), [agentTools]);
  return <ToolIconsInner {...props} toolPathMap={toolPathMap} />;
}

const ToolIconsInner = React.memo(function ToolIconsInner({
  activeToolIds,
  isLocalOnly = false,
  onToggle,
  disabled = false,
  pendingToolId = null,
  toolPathMap,
  onRequestCancelSync,
}: ToolIconsProps & { toolPathMap: ReadonlyMap<string, string> }) {
  const [confirmTarget, setConfirmTarget] = useState<ToolDef | null>(null);
  const { t } = useTranslation();
  const agentsPath = toolPathMap.get("agents");

  function handleClick(tool: ToolDef, active: boolean) {
    if (disabled) return;
    if (active) {
      if (onRequestCancelSync) {
        onRequestCancelSync(tool.id, tool.label);
      } else {
        setConfirmTarget(tool);
      }
    } else {
      onToggle(tool.id, false);
    }
  }

  return (
    <>
      <div className="pt-4 border-t border-border/60">
        <div className="text-xs font-medium text-muted-foreground mb-3">
          {t("tool_icons.programming_tools", "编程工具")}
        </div>
        <div className="flex flex-wrap gap-2">
          {activeToolIds.includes("agents") ? (
            <div className="flex items-center">
              <div
                className={`flex items-center px-2 py-1.5 border border-emerald-500/50 bg-emerald-500/10 text-emerald-500
                  ${agentsPath ? "rounded-l-lg rounded-r-none border-r-0" : "rounded-lg"}`}
                title="Universal (.agents)"
              >
                <Network className="w-4 h-4" />
              </div>
              {agentsPath && (
                <button
                  type="button"
                  onClick={() =>
                    void openToolDir(agentsPath, (error) =>
                      t("skills.folder.openFailed", { error })
                    )
                  }
                  title={t("tool_icons.open_dir", { path: agentsPath })}
                  className="h-full px-1.5 py-1.5 rounded-r-lg border border-emerald-500/50 bg-emerald-500/10 text-emerald-600 hover:text-emerald-700 transition-colors"
                >
                  <FolderOpen className="w-3 h-3" />
                </button>
              )}
            </div>
          ) : isLocalOnly ? (
            <div className="flex items-center">
              <button
                type="button"
                onClick={() => !disabled && onToggle("agents", false)}
                disabled={disabled || pendingToolId === "agents"}
                title={t(
                  "tool_icons.click_sync_to_universal",
                  "点击同步到通用目录（~/.agents/skills），原位置替换为链接"
                )}
                className={`
                  flex items-center px-2 py-1.5 border transition-all cursor-pointer
                  ${agentsPath ? "rounded-l-lg rounded-r-none border-r-0" : "rounded-lg"}
                  border-border/60 opacity-50 hover:opacity-80
                  ${disabled || pendingToolId === "agents" ? "opacity-30 cursor-not-allowed" : ""}
                `}
              >
                {pendingToolId === "agents" ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <Network className="w-4 h-4 grayscale opacity-50" />
                )}
              </button>
              {agentsPath && (
                <button
                  type="button"
                  onClick={() =>
                    void openToolDir(agentsPath, (error) =>
                      t("skills.folder.openFailed", { error })
                    )
                  }
                  title={t("tool_icons.open_dir", { path: agentsPath })}
                  className="h-full px-1.5 py-1.5 rounded-r-lg border border-border/60 opacity-50 hover:opacity-80 transition-colors"
                >
                  <FolderOpen className="w-3 h-3" />
                </button>
              )}
            </div>
          ) : null}

          {AGENT_TOOL_DEFS.map((tool) => {
            const active = activeToolIds.includes(tool.id);
            const isPending = pendingToolId === tool.id;
            const interactionDisabled = disabled || isPending;
            const toolPath = toolPathMap.get(tool.id);
            const hasFolder = !!toolPath;

            const toggleBtn = (
              <button
                type="button"
                onClick={() => handleClick(tool, active)}
                disabled={interactionDisabled}
                aria-disabled={interactionDisabled}
                title={
                  isLocalOnly
                    ? active
                      ? t("tool_icons.active_local_click_cancel", { label: tool.label })
                      : t("tool_icons.click_sync_to_tool_move", { label: tool.label })
                    : active
                      ? t("tool_icons.synced_click_cancel", { label: tool.label })
                      : t("tool_icons.click_sync_to", { label: tool.label })
                }
                className={`
                  flex items-center px-2 py-1.5 border transition-all cursor-pointer
                  ${hasFolder ? "rounded-l-lg rounded-r-none border-r-0" : "rounded-lg"}
                  ${active ? "shadow-sm border-current" : "border-border/60 opacity-50 hover:opacity-80"}
                  ${interactionDisabled ? "opacity-30" : ""}
                `}
                style={
                  active
                    ? { borderColor: tool.color, backgroundColor: tool.bg, color: tool.color }
                    : undefined
                }
              >
                {isPending ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <tool.Icon
                    size={16}
                    className={active ? "" : "grayscale"}
                    style={!active ? { filter: "grayscale(1)", opacity: 0.5 } : undefined}
                  />
                )}
              </button>
            );

            return hasFolder ? (
              <div key={tool.id} className="flex items-center">
                {toggleBtn}
                <button
                  type="button"
                  onClick={() =>
                    void openToolDir(toolPath!, (error) => t("skills.folder.openFailed", { error }))
                  }
                  title={t("tool_icons.open_dir", { path: toolPath })}
                  className={`h-full px-1.5 py-1.5 rounded-r-lg border transition-colors
                    ${active ? "" : "border-border/60 opacity-50 hover:opacity-80"}`}
                  style={
                    active
                      ? { borderColor: tool.color, backgroundColor: tool.bg, color: tool.color }
                      : undefined
                  }
                >
                  <FolderOpen className="w-3 h-3" />
                </button>
              </div>
            ) : (
              <div key={tool.id}>{toggleBtn}</div>
            );
          })}
        </div>
      </div>

      {!onRequestCancelSync && (
        <AlertDialog
          open={!!confirmTarget}
          onOpenChange={(open) => {
            if (!open) setConfirmTarget(null);
          }}
        >
          <AlertDialogContent className="max-w-sm">
            <AlertDialogHeader>
              <AlertDialogTitle>{t("tool_icons.cancel_sync", "取消同步")}</AlertDialogTitle>
              <AlertDialogDescription>
                {t("tool_icons.cancel_sync_description", { label: confirmTarget?.label ?? "" })}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <button
                className="px-4 py-2 text-sm rounded-md border hover:bg-muted/50 transition-colors"
                onClick={() => setConfirmTarget(null)}
              >
                {t("common.cancel", "取消")}
              </button>
              <button
                className="px-4 py-2 text-sm rounded-md bg-red-500 text-white hover:bg-red-600 transition-colors"
                onClick={() => {
                  if (confirmTarget) {
                    onToggle(confirmTarget.id, true);
                    setConfirmTarget(null);
                  }
                }}
              >
                {t("tool_icons.remove_sync", "移除同步")}
              </button>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
    </>
  );
});

export const ToolIcons = React.memo(function ToolIcons(props: ToolIconsProps) {
  if (props.toolPathMap) {
    return <ToolIconsInner {...props} toolPathMap={props.toolPathMap} />;
  }
  return <ToolIconsFallbackPathMap {...props} />;
});
