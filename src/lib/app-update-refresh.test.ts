import { QueryClient } from "@tanstack/react-query";
import { describe, expect, it } from "vitest";
import { AGENT_TOOLS_KEY } from "./agent-tools";
import {
  APP_VERSION_SKILL_REFRESH_KEY,
  prepareSkillStateForAppUpdate,
  reconcileSkillStateOnAppStartup,
} from "./app-update-refresh";
import type { Skill } from "@/types";

function mockSkill(overrides: Partial<Skill> = {}): Skill {
  return {
    id: "fresh",
    name: "Fresh Skill",
    repository_url: "local",
    file_path: "SKILL.md",
    installed: true,
    ...overrides,
  };
}

function createMemoryStorage(initial: Record<string, string> = {}): Storage {
  const values = new Map(Object.entries(initial));

  return {
    get length() {
      return values.size;
    },
    clear() {
      values.clear();
    },
    getItem(key: string) {
      return values.get(key) ?? null;
    },
    key(index: number) {
      return Array.from(values.keys())[index] ?? null;
    },
    removeItem(key: string) {
      values.delete(key);
    },
    setItem(key: string, value: string) {
      values.set(key, value);
    },
  };
}

async function prefetchSkillQueries(queryClient: QueryClient, calls: string[]) {
  await queryClient.prefetchQuery({
    queryKey: ["skills", "catalog"],
    queryFn: async () => {
      calls.push("skills");
      return [];
    },
  });
  await queryClient.prefetchQuery({
    queryKey: ["skills", "installed"],
    queryFn: async () => {
      calls.push("installed");
      return [{ id: "stale", linked_tools: [] }];
    },
  });
  await queryClient.prefetchQuery({
    queryKey: ["scanResults"],
    queryFn: async () => {
      calls.push("scanResults");
      return [];
    },
  });
  await queryClient.prefetchQuery({
    queryKey: AGENT_TOOLS_KEY,
    queryFn: async () => {
      calls.push("agentTools");
      return [];
    },
  });
}

describe("prepareSkillStateForAppUpdate", () => {
  it("forces linked-tool refresh, rescans, hydrates installed cache, then refetches related queries", async () => {
    const queryClient = new QueryClient({
      defaultOptions: {
        queries: {
          retry: false,
          staleTime: Infinity,
        },
      },
    });
    const calls: string[] = [];
    await prefetchSkillQueries(queryClient, calls);

    let scanCount = 0;
    let refreshCount = 0;
    calls.length = 0;

    await prepareSkillStateForAppUpdate(queryClient, {
      refreshSkillLinks: async () => {
        refreshCount += 1;
        calls.push("refreshSkillLinks");
        return [];
      },
      scanLocalSkills: async () => {
        scanCount += 1;
        calls.push("scanLocalSkills");
        return [];
      },
      getInstalledSkills: async () => {
        calls.push("getInstalled");
        return [mockSkill({ linked_tools: ["claude-code"] })];
      },
    });

    expect(scanCount).toBe(1);
    expect(refreshCount).toBe(1);
    // refresh_skill_links must run before scan so scan adopts with fresh link state
    expect(calls.indexOf("refreshSkillLinks")).toBeLessThan(calls.indexOf("scanLocalSkills"));
    expect(queryClient.getQueryData(["skills", "installed"])).toMatchObject([
      { id: "fresh", linked_tools: ["claude-code"] },
    ]);
    expect(
      calls
        .filter((c) => ["agentTools", "getInstalled", "scanResults", "skills"].includes(c))
        .sort()
    ).toEqual(["agentTools", "getInstalled", "scanResults", "skills"]);
    // 不应重复通过 refetchQueries 再次触发 installed 查询
    expect(calls.filter((c) => c === "installed")).toEqual([]);
  });
});

describe("reconcileSkillStateOnAppStartup", () => {
  it("always rescans on startup even when the stored version is unchanged", async () => {
    const queryClient = new QueryClient({
      defaultOptions: {
        queries: {
          retry: false,
          staleTime: Infinity,
        },
      },
    });
    const calls: string[] = [];
    await prefetchSkillQueries(queryClient, calls);

    const storage = createMemoryStorage({
      [APP_VERSION_SKILL_REFRESH_KEY]: "1.2.5",
    });
    let scanCount = 0;
    let refreshCount = 0;
    calls.length = 0;

    const didRefresh = await reconcileSkillStateOnAppStartup(queryClient, "1.2.5", {
      storage,
      refreshSkillLinks: async () => {
        refreshCount += 1;
        calls.push("refreshSkillLinks");
        return [];
      },
      scanLocalSkills: async () => {
        scanCount += 1;
        calls.push("scanLocalSkills");
        return [];
      },
      getInstalledSkills: async () => {
        calls.push("getInstalled");
        return [mockSkill({ linked_tools: ["claude-code"] })];
      },
    });

    expect(didRefresh).toBe(true);
    expect(scanCount).toBe(1);
    expect(refreshCount).toBe(1);
    expect(storage.getItem(APP_VERSION_SKILL_REFRESH_KEY)).toBe("1.2.5");
    expect(queryClient.getQueryData(["skills", "installed"])).toMatchObject([
      { id: "fresh", linked_tools: ["claude-code"] },
    ]);
  });

  it("retries a transient startup failure without requiring another process restart", async () => {
    const queryClient = new QueryClient({
      defaultOptions: {
        queries: {
          retry: false,
          staleTime: Infinity,
        },
      },
    });
    const storage = createMemoryStorage();
    const calls: string[] = [];
    let refreshCount = 0;

    const didRefresh = await reconcileSkillStateOnAppStartup(queryClient, "1.3.7", {
      storage,
      retryDelaysMs: [10],
      sleep: async (delayMs) => {
        calls.push(`sleep:${delayMs}`);
      },
      refreshSkillLinks: async () => {
        refreshCount += 1;
        calls.push(`refresh:${refreshCount}`);
        if (refreshCount === 1) throw new Error("transient updater relaunch race");
        return [];
      },
      scanLocalSkills: async () => {
        calls.push("scanLocalSkills");
        return [];
      },
      getInstalledSkills: async () => {
        calls.push("getInstalled");
        return [mockSkill({ linked_tools: ["claude-code", "codex"] })];
      },
    });

    expect(didRefresh).toBe(true);
    expect(calls).toEqual([
      "refresh:1",
      "sleep:10",
      "refresh:2",
      "scanLocalSkills",
      "getInstalled",
    ]);
    expect(storage.getItem(APP_VERSION_SKILL_REFRESH_KEY)).toBe("1.3.7");
    expect(queryClient.getQueryData(["skills", "installed"])).toMatchObject([
      { id: "fresh", linked_tools: ["claude-code", "codex"] },
    ]);
  });
});
