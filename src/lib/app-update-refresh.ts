import type { QueryClient, QueryKey } from "@tanstack/react-query";
import { AGENT_TOOLS_KEY } from "./agent-tools";
import { api } from "./api";
import {
  INSTALLED_SKILLS_QUERY_KEY,
  SCAN_RESULTS_QUERY_KEY,
  SKILLS_CATALOG_QUERY_KEY,
} from "../hooks/useSkills";

export const APP_VERSION_SKILL_REFRESH_KEY = "agent-skills-guard:skill-state-refreshed-version";

const RELATED_SKILL_QUERY_KEYS: QueryKey[] = [
  SKILLS_CATALOG_QUERY_KEY,
  SCAN_RESULTS_QUERY_KEY,
  AGENT_TOOLS_KEY,
];

type AppVersionSkillRefreshDeps = {
  storage?: Pick<Storage, "getItem" | "setItem">;
  refreshSkillLinks?: () => Promise<Awaited<ReturnType<typeof api.refreshSkillLinks>>>;
  scanLocalSkills?: () => Promise<unknown>;
  getInstalledSkills?: () => Promise<Awaited<ReturnType<typeof api.getInstalledSkills>>>;
};

type StartupSkillRefreshDeps = AppVersionSkillRefreshDeps & {
  retryDelaysMs?: readonly number[];
  sleep?: (delayMs: number) => Promise<void>;
};

const DEFAULT_STARTUP_RETRY_DELAYS_MS = [250, 1_000] as const;

function sleep(delayMs: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, delayMs));
}

function getLocalStorage(): Storage | null {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null;
  }
}

async function refetchRelatedSkillQueries(queryClient: QueryClient): Promise<void> {
  await Promise.all(
    RELATED_SKILL_QUERY_KEYS.map((queryKey) =>
      queryClient.refetchQueries({ queryKey, exact: true, type: "all" })
    )
  );
}

/**
 * 扫描磁盘上的本地技能/软链接，写入数据库后单次拉取已安装列表并刷新相关缓存。
 */
export async function refreshSkillStateFromDisk(
  queryClient: QueryClient,
  deps: AppVersionSkillRefreshDeps = {}
): Promise<void> {
  if (deps.refreshSkillLinks) {
    await deps.refreshSkillLinks();
  } else {
    await api.refreshSkillLinks();
  }
  await (deps.scanLocalSkills ?? api.scanLocalSkills)();

  // 单次拉取已安装技能并写入缓存，避免先 refetchQueries 再显式调用导致 get_installed_skills 跑两遍。
  const installed = await (deps.getInstalledSkills ?? api.getInstalledSkills)();
  queryClient.setQueryData(INSTALLED_SKILLS_QUERY_KEY, installed);
  await refetchRelatedSkillQueries(queryClient);
}

export async function prepareSkillStateForAppUpdate(
  queryClient: QueryClient,
  deps: AppVersionSkillRefreshDeps = {}
): Promise<void> {
  await refreshSkillStateFromDisk(queryClient, deps);
}

export async function reconcileSkillStateOnAppStartup(
  queryClient: QueryClient,
  currentVersion: string,
  deps: StartupSkillRefreshDeps = {}
): Promise<boolean> {
  const retryDelaysMs = deps.retryDelaysMs ?? DEFAULT_STARTUP_RETRY_DELAYS_MS;
  let attempt = 0;

  while (true) {
    try {
      await refreshSkillStateFromDisk(queryClient, deps);
      break;
    } catch (error) {
      const retryDelayMs = retryDelaysMs[attempt];
      if (retryDelayMs === undefined) throw error;

      attempt += 1;
      await (deps.sleep ?? sleep)(retryDelayMs);
    }
  }

  const storage = deps.storage ?? getLocalStorage();
  if (storage) {
    try {
      storage.setItem(APP_VERSION_SKILL_REFRESH_KEY, currentVersion);
    } catch {
      // ignore
    }
  }

  return true;
}
