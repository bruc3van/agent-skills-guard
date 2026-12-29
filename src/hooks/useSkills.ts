import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";
import { appToast } from "../lib/toast";

export const SKILLS_CATALOG_QUERY_KEY = ["skills", "catalog"] as const;
export const INSTALLED_SKILLS_QUERY_KEY = ["skills", "installed"] as const;
export const SCAN_RESULTS_QUERY_KEY = ["scanResults"] as const;

export function useSkills() {
  return useQuery({
    queryKey: SKILLS_CATALOG_QUERY_KEY,
    queryFn: () => api.getSkills(),
    staleTime: 5 * 60 * 1000,
  });
}

const INSTALLED_SKILLS_STALE_TIME_MS = 30 * 1000;

export function useInstalledSkills() {
  return useQuery({
    queryKey: INSTALLED_SKILLS_QUERY_KEY,
    queryFn: () => api.getInstalledSkills(),
    staleTime: INSTALLED_SKILLS_STALE_TIME_MS,
    refetchOnWindowFocus: false,
  });
}

export function useScanResults() {
  return useQuery({
    queryKey: SCAN_RESULTS_QUERY_KEY,
    queryFn: () => api.getScanResults(),
    staleTime: 60 * 1000,
  });
}

export function useUninstallSkill() {
  const queryClient = useQueryClient();

  return useMutation<unknown, Error, string>({
    mutationFn: (skillId: string) => api.uninstallSkill(skillId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true });
      queryClient.invalidateQueries({ queryKey: INSTALLED_SKILLS_QUERY_KEY, exact: true });
      queryClient.invalidateQueries({ queryKey: SCAN_RESULTS_QUERY_KEY, exact: true });
    },
    onError: (error: Error) => {
      console.error("Uninstall skill failed:", error);
      appToast.error(error.message);
    },
  });
}

export function useUninstallSkillPath() {
  const queryClient = useQueryClient();

  return useMutation<unknown, Error, { skillId: string; path: string }>({
    mutationFn: ({ skillId, path }) => api.uninstallSkillPath(skillId, path),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true });
      queryClient.invalidateQueries({ queryKey: INSTALLED_SKILLS_QUERY_KEY, exact: true });
      queryClient.invalidateQueries({ queryKey: SCAN_RESULTS_QUERY_KEY, exact: true });
    },
    onError: (error: Error) => {
      console.error("Uninstall skill path failed:", error);
      appToast.error(error.message);
    },
  });
}
