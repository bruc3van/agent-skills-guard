import { useEffect } from "react";
import type { TabType } from "../types";

export function useGlobalShortcuts(currentTab: TabType) {
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.isComposing || event.keyCode === 229) return;
      if (
        (event.metaKey || event.ctrlKey) &&
        !event.altKey &&
        !event.shiftKey &&
        event.key.toLowerCase() === "k"
      ) {
        if (document.querySelector('[role="alertdialog"], [role="dialog"]')) return;
        const activePane = document.querySelector<HTMLInputElement>(
          `[data-tab-pane="${currentTab}"] input[data-global-search="true"]`
        );
        if (activePane && activePane.offsetParent !== null) {
          event.preventDefault();
          activePane.focus();
          activePane.select();
        }
        return;
      }
      if (event.key === "Escape") {
        const active = document.activeElement;
        if (active instanceof HTMLInputElement && active.dataset.globalSearch === "true") {
          if (active.value) {
            const setter = Object.getOwnPropertyDescriptor(
              HTMLInputElement.prototype,
              "value"
            )?.set;
            setter?.call(active, "");
            active.dispatchEvent(new Event("input", { bubbles: true }));
          }
          active.blur();
        }
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [currentTab]);
}
