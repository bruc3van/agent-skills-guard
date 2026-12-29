// @vitest-environment jsdom
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import React from "react";
import type { Skill } from "../types";
import { INSTALLED_SKILLS_QUERY_KEY } from "../hooks/useSkills";
import { TaskQueueProvider } from "../contexts/TaskQueueContext";

let isClaudeMarketplacesLoading = false;
const mockUninstallSkill = vi.fn();
const mockSyncSkillToTools = vi.fn();
const mockToastError = vi.fn();
const mockToastSuccess = vi.fn();

const skillA: Skill = {
  id: "skill-a",
  name: "Alpha Skill",
  description: "First skill",
  repository_owner: "owner1",
  repository_url: "https://github.com/owner1/alpha",
  installed: true,
  linked_tools: ["claude-code"],
  local_path: "/home/u/.agents/skills/alpha",
  file_path: "alpha",
  checksum: "a",
  security_issues: [],
} as unknown as Skill;

const skillB: Skill = {
  id: "skill-b",
  name: "Beta Skill",
  description: "Second skill",
  repository_owner: "owner2",
  repository_url: "https://github.com/owner2/beta",
  installed: true,
  linked_tools: ["claude-code"],
  local_path: "/home/u/.agents/skills/beta",
  file_path: "beta",
  checksum: "b",
  security_issues: [],
} as unknown as Skill;

vi.mock("../hooks/useSkills", async () => {
  const ReactQuery = await import("@tanstack/react-query");
  return {
    SKILLS_CATALOG_QUERY_KEY: ["skills", "catalog"],
    INSTALLED_SKILLS_QUERY_KEY: ["skills", "installed"],
    SCAN_RESULTS_QUERY_KEY: ["scanResults"],
    useInstalledSkills: () => {
      const qc = ReactQuery.useQueryClient();
      const cached = qc.getQueryData<Skill[]>(["skills", "installed"]) ?? [skillA, skillB];
      return { data: cached, isLoading: false };
    },
    useUninstallSkillPath: () => ({
      mutate: vi.fn(),
      mutateAsync: vi.fn(),
      isPending: false,
      variables: null,
    }),
  };
});

vi.mock("../hooks/usePlugins", () => ({
  useClaudeMarketplaces: () => ({ data: [], isLoading: isClaudeMarketplacesLoading }),
  usePlugins: () => ({ data: [], isLoading: false }),
  useUninstallPlugin: () => ({
    mutateAsync: vi.fn(),
    isPending: false,
    variables: null,
  }),
  useRemoveMarketplace: () => ({
    mutateAsync: vi.fn(),
    isPending: false,
    variables: null,
  }),
}));

vi.mock("../lib/api", () => ({
  api: {
    getFeaturedMarketplaces: vi.fn().mockResolvedValue([]),
    uninstallSkill: (id: string) => mockUninstallSkill(id),
    syncSkillToTools: (skillId: string, tools: string[]) =>
      mockSyncSkillToTools({ skillId, tools }),
  },
}));

vi.mock("../lib/toast", () => ({
  appToast: {
    success: (...args: unknown[]) => mockToastSuccess(...args),
    error: (...args: unknown[]) => mockToastError(...args),
    info: vi.fn(),
    warning: vi.fn(),
  },
}));

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (k: string) => k, i18n: { language: "en" } }),
}));

vi.mock("@/lib/agent-tools", () => ({
  AGENT_TOOLS_KEY: ["agent-tools"],
  useSyncSkillToTools: () => ({
    mutateAsync: (args: { skillId: string; tools: string[] }) => mockSyncSkillToTools(args),
    isPending: false,
  }),
  useSyncAllSkillsToTools: () => ({ mutateAsync: vi.fn(), isPending: false }),
  useAgentTools: () => ({
    data: [
      { id: "claude-code", label: "Claude Code", present: true, skill_count: 2 },
      { id: "codex", label: "Codex", present: true, skill_count: 0 },
    ],
  }),
}));

vi.mock("@/lib/installed-skills", () => ({
  getDisplayedPluginToolIds: vi.fn(() => []),
  getDisplayedToolIds: vi.fn((s: Skill) => s.linked_tools ?? []),
  getOperationSkillIds: vi.fn((s: Skill) => [s.id]),
  getVisibleInstalledPaths: vi.fn(() => []),
  getVisiblePluginInstallPath: vi.fn(() => null),
  groupSkillsByName: vi.fn((skills: Skill[]) => skills),
  normalizeInstalledSkills: vi.fn((skills: Skill[]) => skills),
}));

function makeWrapper(qc?: QueryClient) {
  const client =
    qc ??
    new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
  client.setQueryData(INSTALLED_SKILLS_QUERY_KEY, [skillA, skillB]);
  return {
    client,
    wrapper: ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={client}>
        <TaskQueueProvider>{children}</TaskQueueProvider>
      </QueryClientProvider>
    ),
  };
}

afterEach(() => {
  cleanup();
  isClaudeMarketplacesLoading = false;
  mockUninstallSkill.mockReset();
  mockSyncSkillToTools.mockReset();
  mockToastError.mockReset();
  mockToastSuccess.mockReset();
});

describe("InstalledSkillsPage", () => {
  it("renders without crashing", async () => {
    const { InstalledSkillsPage } = await import("./InstalledSkillsPage");
    const { wrapper } = makeWrapper();
    render(<InstalledSkillsPage />, { wrapper });
    expect(screen.getByText("Alpha Skill")).not.toBeNull();
    expect(screen.getByText("Beta Skill")).not.toBeNull();
  });

  it("does not block the page while Claude marketplaces are loading", async () => {
    isClaudeMarketplacesLoading = true;
    const { InstalledSkillsPage } = await import("./InstalledSkillsPage");
    const { wrapper } = makeWrapper();
    render(<InstalledSkillsPage />, { wrapper });

    expect(screen.getByText("Alpha Skill")).not.toBeNull();
    expect(screen.queryByText("skills.loading")).toBeNull();
  });

  it("switches between tabs", async () => {
    const user = userEvent.setup();
    const { InstalledSkillsPage } = await import("./InstalledSkillsPage");
    const { wrapper } = makeWrapper();
    render(<InstalledSkillsPage />, { wrapper });

    await user.click(screen.getByRole("button", { name: "installed.tabs.skills" }));
    await user.click(screen.getByRole("button", { name: "installed.tabs.plugins" }));
    await user.click(screen.getByRole("button", { name: "installed.tabs.marketplaces" }));
    await user.click(screen.getByRole("button", { name: "installed.tabs.all" }));
  });

  it("prunes hidden selected skills when filtering and exits select mode on non-skill tab", async () => {
    const user = userEvent.setup();
    mockUninstallSkill.mockResolvedValue(undefined);
    const { InstalledSkillsPage } = await import("./InstalledSkillsPage");
    const { wrapper } = makeWrapper();
    render(<InstalledSkillsPage />, { wrapper });

    await user.click(screen.getByRole("button", { name: "installed_skills.select_mode" }));
    await user.click(screen.getByRole("button", { name: "installed_skills.select_all" }));

    const searchInput = screen.getByRole("textbox");
    await user.type(searchInput, "Alpha");
    await waitFor(() => {
      expect(screen.queryByText("Beta Skill")).toBeNull();
    });

    await user.click(screen.getByRole("button", { name: "installed_skills.bulk_uninstall" }));
    const confirmButtons = screen.getAllByRole("button", {
      name: "installed_skills.bulk_uninstall",
    });
    await user.click(confirmButtons[confirmButtons.length - 1]);

    await waitFor(() => {
      expect(mockUninstallSkill).toHaveBeenCalledTimes(1);
    });
    expect(mockUninstallSkill).toHaveBeenCalledWith("skill-a");

    await user.click(screen.getByRole("button", { name: "installed_skills.select_mode" }));
    await user.click(screen.getByRole("button", { name: "installed.tabs.plugins" }));
    expect(screen.queryByRole("button", { name: "installed_skills.select_all" })).toBeNull();
  });

  it("rolls back only the failed skill item without clobbering concurrent success", async () => {
    const user = userEvent.setup();
    let rejectA: (err: Error) => void = () => {};
    mockSyncSkillToTools.mockImplementation(({ skillId }: { skillId: string }) => {
      if (skillId === "skill-a") {
        return new Promise((_resolve, reject) => {
          rejectA = reject;
        });
      }
      return Promise.resolve();
    });

    const { InstalledSkillsPage } = await import("./InstalledSkillsPage");
    const { wrapper, client } = makeWrapper();
    render(<InstalledSkillsPage />, { wrapper });

    // Concurrently trigger tool sync on A (codex, index 0) and B (codex, index 3)
    const addCodexButtons = screen.getAllByTitle("tool_icons.click_sync_to");
    expect(addCodexButtons.length).toBe(6);
    await user.click(addCodexButtons[0]);
    await user.click(addCodexButtons[3]);

    await waitFor(() => {
      expect(mockSyncSkillToTools).toHaveBeenCalledWith({
        skillId: "skill-a",
        tools: ["claude-code", "codex"],
      });
      expect(mockSyncSkillToTools).toHaveBeenCalledWith({
        skillId: "skill-b",
        tools: ["claude-code", "codex"],
      });
    });

    // Fail A — A must roll back to ["claude-code"] while B keeps ["claude-code", "codex"]
    rejectA(new Error("sync boom"));

    await waitFor(() => {
      const cached = client.getQueryData<Skill[]>(INSTALLED_SKILLS_QUERY_KEY) ?? [];
      const a = cached.find((s) => s.id === "skill-a");
      const b = cached.find((s) => s.id === "skill-b");
      expect(a?.linked_tools).toEqual(["claude-code"]);
      expect(b?.linked_tools).toEqual(["claude-code", "codex"]);
    });
    expect(mockToastError).toHaveBeenCalledTimes(1);
  });
});
