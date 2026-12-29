// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { REPOSITORIES_PAGE_STATUS_KEY } from "../hooks/useNavigationProtection";
import { TaskQueueProvider, useTaskQueue } from "../contexts/TaskQueueContext";
import { Sidebar } from "./Sidebar";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({
    t: (key: string, opts?: Record<string, unknown>) => {
      const labels: Record<string, string> = {
        "nav.overview": "Overview",
        "nav.marketplace": "Marketplace",
        "nav.installed": "Installed",
        "nav.localCli": "CLI",
        "nav.settings": "Settings",
        "sidebar.busy": "Operation in progress",
        "sidebar.clearTasks": "Clear finished",
      };
      if (key === "sidebar.tasksRunning") {
        return `${opts?.count ?? 0} background task(s)`;
      }
      return labels[key] ?? key;
    },
  }),
}));

function renderSidebar(queryClient: QueryClient, onTabChange = vi.fn()) {
  render(
    <QueryClientProvider client={queryClient}>
      <TaskQueueProvider>
        <Sidebar currentTab="overview" onTabChange={onTabChange} />
      </TaskQueueProvider>
    </QueryClientProvider>
  );
  return onTabChange;
}

afterEach(() => {
  cleanup();
});

describe("Sidebar", () => {
  it("shows background progress without blocking tab navigation while an operation is active", async () => {
    const user = userEvent.setup();
    const queryClient = new QueryClient();
    const onTabChange = renderSidebar(queryClient);

    act(() => {
      queryClient.setQueryData(REPOSITORIES_PAGE_STATUS_KEY, {
        scanningRepoId: null,
        refreshingRepoId: null,
        deletingRepoId: null,
        preparingSkillId: "skill-a",
        installingSkillId: null,
        pendingSkillInstall: null,
      });
    });

    await waitFor(() => expect(screen.getByText("Operation in progress")).toBeTruthy());

    const marketplaceButton = screen.getByRole("button", { name: /marketplace/i });
    expect((marketplaceButton as HTMLButtonElement).disabled).toBe(false);

    await user.click(marketplaceButton);
    expect(onTabChange).toHaveBeenCalledWith("marketplace");

    await user.click(screen.getByRole("button", { name: /settings/i }));
    expect(onTabChange).toHaveBeenCalledWith("settings");
  });

  it("renders expandable background tasks from TaskQueueContext", async () => {
    const user = userEvent.setup();
    const queryClient = new QueryClient();

    function TaskTrigger() {
      const { startTask } = useTaskQueue();
      return (
        <button
          type="button"
          onClick={() => startTask("Scanning repositories", { done: 1, total: 3 })}
        >
          trigger-task
        </button>
      );
    }

    render(
      <QueryClientProvider client={queryClient}>
        <TaskQueueProvider>
          <TaskTrigger />
          <Sidebar currentTab="overview" onTabChange={vi.fn()} />
        </TaskQueueProvider>
      </QueryClientProvider>
    );

    await user.click(screen.getByText("trigger-task"));
    const pill = screen.getByText("1 background task(s)");
    expect(pill).toBeTruthy();

    await user.click(pill);
    expect(screen.getByText("Scanning repositories (1/3)")).toBeTruthy();
  });
});
