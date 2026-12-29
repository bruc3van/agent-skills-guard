import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";
import { SKILLS_CATALOG_QUERY_KEY } from "./useSkills";

export function useRepositories() {
  return useQuery({
    queryKey: ["repositories"],
    queryFn: () => api.getRepositories(),
    staleTime: 5 * 60 * 1000,
  });
}

export function useAddRepository() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: ({ url, name }: { url: string; name: string }) => api.addRepository(url, name),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["repositories"], exact: true });
    },
  });
}

export function useDeleteRepository() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: (repoId: string) => api.deleteRepository(repoId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["repositories"], exact: true });
      queryClient.invalidateQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true });
      queryClient.invalidateQueries({ queryKey: ["plugins"] });
    },
  });
}

export function useScanRepository() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: (repoId: string) => api.scanRepository(repoId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true });
      queryClient.invalidateQueries({ queryKey: ["plugins"] });
      queryClient.invalidateQueries({ queryKey: ["repositories"], exact: true });
      queryClient.invalidateQueries({ queryKey: ["cache-stats"], exact: true });
    },
  });
}
