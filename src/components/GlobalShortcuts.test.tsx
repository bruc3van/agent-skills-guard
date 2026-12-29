// @vitest-environment jsdom
import { cleanup, render, screen, fireEvent } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { useEffect, useRef, useState } from "react";
import { useGlobalShortcuts } from "../hooks/useGlobalShortcuts";
import type { TabType } from "../types";

function ShortcutFixture({
  tab = "marketplace",
  modalOpen = false,
  visible = true,
}: {
  tab?: TabType;
  modalOpen?: boolean;
  visible?: boolean;
}) {
  const [value, setValue] = useState("hello");
  const inputRef = useRef<HTMLInputElement | null>(null);
  useGlobalShortcuts(tab);

  useEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    Object.defineProperty(el, "offsetParent", {
      value: visible ? document.body : null,
      configurable: true,
    });
  }, [visible]);

  return (
    <div data-tab-pane={tab}>
      <input
        ref={inputRef}
        data-global-search="true"
        aria-label="search"
        value={value}
        onChange={(e) => setValue(e.target.value)}
      />
      {modalOpen && (
        <div role="alertdialog">
          <button type="button">modal-action</button>
        </div>
      )}
    </div>
  );
}

afterEach(() => {
  cleanup();
});

describe("useGlobalShortcuts", () => {
  it("focuses visible search on Cmd/Ctrl+K, ignores Shift/Alt combos and IME Esc, clears on normal Esc", () => {
    render(<ShortcutFixture />);
    const input = screen.getByLabelText("search") as HTMLInputElement;
    expect(document.activeElement).not.toBe(input);

    fireEvent.keyDown(window, { key: "k", ctrlKey: true, shiftKey: true });
    expect(document.activeElement).not.toBe(input);

    fireEvent.keyDown(window, { key: "k", ctrlKey: true, altKey: true });
    expect(document.activeElement).not.toBe(input);

    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(document.activeElement).toBe(input);

    fireEvent.keyDown(window, { key: "Escape", isComposing: true });
    expect(input.value).toBe("hello");
    expect(document.activeElement).toBe(input);

    fireEvent.keyDown(window, { key: "Escape", isComposing: false });
    expect(input.value).toBe("");
    expect(document.activeElement).not.toBe(input);
  });

  it("ignores hidden inputs and open modal dialogs on Cmd/Ctrl+K", () => {
    const { rerender } = render(<ShortcutFixture visible={false} />);
    const input = screen.getByLabelText("search") as HTMLInputElement;
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    expect(document.activeElement).not.toBe(input);

    rerender(<ShortcutFixture visible modalOpen />);
    const modalBtn = screen.getByText("modal-action");
    modalBtn.focus();

    fireEvent.keyDown(window, { key: "k", metaKey: true });
    expect(document.activeElement).toBe(modalBtn);
  });
});
