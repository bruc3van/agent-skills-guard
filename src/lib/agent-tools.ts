import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "./api";
import type { AgentToolInfo } from "../types";
import { INSTALLED_SKILLS_QUERY_KEY, SKILLS_CATALOG_QUERY_KEY } from "../hooks/useSkills";

export const AGENT_TOOLS_KEY = ["agent-tools"] as const;

export const TOOL_LABELS: Record<string, string> = {
  agents: "Universal (.agents)",
  "claude-code": "Claude Code",
  codex: "Codex",
  antigravity: "Antigravity",
  opencode: "OpenCode",
};

export function getDefaultInstallTargetToolIds(_tools: AgentToolInfo[]): string[] {
  return [];
}

export function useAgentTools() {
  return useQuery<AgentToolInfo[]>({
    queryKey: AGENT_TOOLS_KEY,
    queryFn: () => api.listAgentTools(),
    staleTime: 30_000,
  });
}

export function useSyncSkillToTools() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ skillId, tools }: { skillId: string; tools: string[] }) =>
      api.syncSkillToTools(skillId, tools),
    onSuccess: () => {
      qc.refetchQueries({ queryKey: INSTALLED_SKILLS_QUERY_KEY, exact: true });
      qc.refetchQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true });
      qc.refetchQueries({ queryKey: AGENT_TOOLS_KEY, exact: true });
    },
  });
}

export function useSyncAllSkillsToTools() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (tools: string[]) => api.syncAllSkillsToTools(tools),
    onSuccess: () => {
      qc.refetchQueries({ queryKey: INSTALLED_SKILLS_QUERY_KEY, exact: true });
      qc.refetchQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true });
      qc.refetchQueries({ queryKey: AGENT_TOOLS_KEY, exact: true });
    },
  });
}
