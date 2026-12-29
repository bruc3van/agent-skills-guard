// @vitest-environment jsdom
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { InstallPathSelector } from "./InstallPathSelector";

const getDefaultInstallPath = vi.fn();
const selectCustomInstallPath = vi.fn();

vi.mock("@/lib/api", () => ({
  api: {
    getDefaultInstallPath: () => getDefaultInstallPath(),
    selectCustomInstallPath: () => selectCustomInstallPath(),
  },
}));

vi.mock("@/lib/storage", () => ({
  getRecentInstallPaths: () => ["/recent/skills"],
}));

vi.mock("react-i18next", () => ({
  useTranslation: () => ({
    t: (k: string, fallback?: string) => (typeof fallback === "string" ? fallback : k),
  }),
}));

afterEach(() => {
  cleanup();
  getDefaultInstallPath.mockReset();
  selectCustomInstallPath.mockReset();
});

describe("InstallPathSelector", () => {
  it("starts collapsed, notifies default path, expands options, and picks custom path", async () => {
    const user = userEvent.setup();
    const onSelect = vi.fn();
    getDefaultInstallPath.mockResolvedValue("/home/u/.agents/skills");
    selectCustomInstallPath.mockResolvedValue("/custom/project/skills");

    render(<InstallPathSelector onSelect={onSelect} />);

    await waitFor(() => {
      expect(onSelect).toHaveBeenCalledWith("/home/u/.agents/skills");
    });
    expect(screen.getByText("/home/u/.agents/skills")).toBeTruthy();
    expect(screen.queryByText("/recent/skills")).toBeNull();

    await user.click(screen.getByRole("button", { name: "更改路径" }));
    expect(screen.getByText("/recent/skills")).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "skills.pathSelection.customPath" }));
    await waitFor(() => {
      expect(onSelect).toHaveBeenCalledWith("/custom/project/skills");
    });
    expect(screen.getAllByText("/custom/project/skills").length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText(/::$/)).toBeNull();
  });

  it("does not invoke onSelect after unmount when default path resolves late", async () => {
    let resolvePath: (value: string) => void = () => {};
    getDefaultInstallPath.mockReturnValue(
      new Promise<string>((resolve) => {
        resolvePath = resolve;
      })
    );
    const onSelect = vi.fn();

    const { unmount } = render(<InstallPathSelector onSelect={onSelect} />);
    unmount();

    resolvePath("/late/default/skills");
    await Promise.resolve();
    expect(onSelect).not.toHaveBeenCalled();
  });
});
