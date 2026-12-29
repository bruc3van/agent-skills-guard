import { useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { LocalCliTool } from "@/types";
import { LOCAL_CLI_QUERY_KEY } from "./useLocalCli";
import {
  INSTALLED_SKILLS_QUERY_KEY,
  SCAN_RESULTS_QUERY_KEY,
  SKILLS_CATALOG_QUERY_KEY,
} from "./useSkills";
import { AGENT_TOOLS_KEY } from "@/lib/agent-tools";

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

/** 监听后端推送的后台异步刷新事件，自动更新 React Query 缓存 */
export function useBackendEvents() {
  const queryClient = useQueryClient();

  useEffect(() => {
    if (!isTauriRuntime()) return;

    let disposed = false;
    const unlisteners: UnlistenFn[] = [];

    const register = async () => {
      try {
        const unlistenCli = await listen<LocalCliTool[]>("local-cli-tools-updated", (event) => {
          if (Array.isArray(event.payload)) {
            queryClient.setQueryData(LOCAL_CLI_QUERY_KEY, event.payload);
          } else {
            void queryClient.invalidateQueries({ queryKey: LOCAL_CLI_QUERY_KEY, exact: true });
          }
        });
        if (disposed) {
          unlistenCli();
        } else {
          unlisteners.push(unlistenCli);
        }
      } catch (error) {
        console.debug("Failed to subscribe local-cli-tools-updated event:", error);
      }

      try {
        const unlistenMigrated = await listen("skills-migrated", () => {
          void Promise.all([
            queryClient.invalidateQueries({ queryKey: SKILLS_CATALOG_QUERY_KEY, exact: true }),
            queryClient.invalidateQueries({ queryKey: INSTALLED_SKILLS_QUERY_KEY, exact: true }),
            queryClient.invalidateQueries({ queryKey: SCAN_RESULTS_QUERY_KEY, exact: true }),
            queryClient.invalidateQueries({ queryKey: AGENT_TOOLS_KEY, exact: true }),
          ]);
        });
        if (disposed) {
          unlistenMigrated();
        } else {
          unlisteners.push(unlistenMigrated);
        }
      } catch (error) {
        console.debug("Failed to subscribe skills-migrated event:", error);
      }
    };

    void register();

    return () => {
      disposed = true;
      for (const unlisten of unlisteners) {
        try {
          unlisten();
        } catch {
          // ignore cleanup failure
        }
      }
    };
  }, [queryClient]);
}
