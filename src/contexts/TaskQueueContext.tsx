import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";

export type BackgroundTaskStatus = "running" | "done" | "error";

export interface BackgroundTask {
  id: string;
  label: string;
  status: BackgroundTaskStatus;
  progress?: { done: number; total: number };
  detail?: string;
  startedAt: number;
}

export interface TaskQueueContextValue {
  tasks: BackgroundTask[];
  runningCount: number;
  startTask: (label: string, progress?: { done: number; total: number }) => string;
  updateTask: (
    id: string,
    patch: Partial<Pick<BackgroundTask, "label" | "progress" | "detail">>
  ) => void;
  finishTask: (id: string, detail?: string) => void;
  failTask: (id: string, detail?: string) => void;
  dismissTask: (id: string) => void;
  clearCompleted: () => void;
}

const NOOP_CONTEXT: TaskQueueContextValue = {
  tasks: [],
  runningCount: 0,
  startTask: () => "",
  updateTask: () => undefined,
  finishTask: () => undefined,
  failTask: () => undefined,
  dismissTask: () => undefined,
  clearCompleted: () => undefined,
};

const TaskQueueContext = createContext<TaskQueueContextValue>(NOOP_CONTEXT);

export function TaskQueueProvider({ children }: { children: ReactNode }) {
  const [tasks, setTasks] = useState<BackgroundTask[]>([]);
  const seqRef = useRef(0);

  const startTask = useCallback((label: string, progress?: { done: number; total: number }) => {
    const id = `task-${++seqRef.current}-${Date.now()}`;
    setTasks((prev) => {
      const next: BackgroundTask[] = [
        { id, label, status: "running", progress, startedAt: Date.now() },
        ...prev,
      ];
      if (next.length <= 20) return next;
      const running = next.filter((item) => item.status === "running");
      const finished = next.filter((item) => item.status !== "running");
      const allowedFinished = Math.max(0, 20 - running.length);
      return [...running, ...finished.slice(0, allowedFinished)];
    });
    return id;
  }, []);

  const updateTask = useCallback(
    (id: string, patch: Partial<Pick<BackgroundTask, "label" | "progress" | "detail">>) => {
      if (!id) return;
      setTasks((prev) => prev.map((task) => (task.id === id ? { ...task, ...patch } : task)));
    },
    []
  );

  const finishTask = useCallback((id: string, detail?: string) => {
    if (!id) return;
    setTasks((prev) =>
      prev.map((task) => (task.id === id ? { ...task, status: "done", detail } : task))
    );
  }, []);

  const failTask = useCallback((id: string, detail?: string) => {
    if (!id) return;
    setTasks((prev) =>
      prev.map((task) => (task.id === id ? { ...task, status: "error", detail } : task))
    );
  }, []);

  const dismissTask = useCallback((id: string) => {
    setTasks((prev) => prev.filter((task) => task.id !== id));
  }, []);

  const clearCompleted = useCallback(() => {
    setTasks((prev) => prev.filter((task) => task.status === "running"));
  }, []);

  const runningCount = useMemo(
    () => tasks.filter((task) => task.status === "running").length,
    [tasks]
  );

  const value = useMemo<TaskQueueContextValue>(
    () => ({
      tasks,
      runningCount,
      startTask,
      updateTask,
      finishTask,
      failTask,
      dismissTask,
      clearCompleted,
    }),
    [clearCompleted, dismissTask, failTask, finishTask, runningCount, startTask, tasks, updateTask]
  );

  return <TaskQueueContext.Provider value={value}>{children}</TaskQueueContext.Provider>;
}

export function useTaskQueue(): TaskQueueContextValue {
  return useContext(TaskQueueContext);
}
