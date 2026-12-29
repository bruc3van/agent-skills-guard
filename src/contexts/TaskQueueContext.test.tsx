// @vitest-environment jsdom
import { act, cleanup, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { ReactNode } from "react";
import { TaskQueueProvider, useTaskQueue } from "./TaskQueueContext";

const wrapper = ({ children }: { children: ReactNode }) => (
  <TaskQueueProvider>{children}</TaskQueueProvider>
);

afterEach(() => {
  cleanup();
});

describe("TaskQueueContext", () => {
  it("tracks lifecycle transitions and clears completed tasks", () => {
    const { result } = renderHook(() => useTaskQueue(), { wrapper });

    let idA = "";
    let idB = "";
    act(() => {
      idA = result.current.startTask("Scan A", { done: 0, total: 2 });
      idB = result.current.startTask("Scan B");
    });
    expect(result.current.runningCount).toBe(2);

    act(() => {
      result.current.updateTask(idA, { progress: { done: 1, total: 2 } });
      result.current.finishTask(idA, "ok");
      result.current.failTask(idB, "failed");
    });
    expect(result.current.runningCount).toBe(0);
    expect(result.current.tasks.find((t) => t.id === idA)?.status).toBe("done");
    expect(result.current.tasks.find((t) => t.id === idB)?.status).toBe("error");

    act(() => {
      result.current.dismissTask(idA);
    });
    expect(result.current.tasks).toHaveLength(1);

    act(() => {
      result.current.clearCompleted();
    });
    expect(result.current.tasks).toHaveLength(0);
  });

  it("preserves all running tasks when capping queue length at 20", () => {
    const { result } = renderHook(() => useTaskQueue(), { wrapper });

    const longRunningIds: string[] = [];
    act(() => {
      for (let i = 0; i < 3; i++) {
        longRunningIds.push(result.current.startTask(`Running ${i}`));
      }
      for (let i = 0; i < 25; i++) {
        const id = result.current.startTask(`Finished ${i}`);
        result.current.finishTask(id, "done");
      }
    });

    expect(result.current.tasks.length).toBe(20);
    expect(result.current.runningCount).toBe(3);
    for (const id of longRunningIds) {
      expect(result.current.tasks.some((t) => t.id === id && t.status === "running")).toBe(true);
    }
  });
});
