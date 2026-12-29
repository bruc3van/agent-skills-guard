// @vitest-environment jsdom
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { createRef } from "react";
import { afterEach, describe, expect, it } from "vitest";
import { VirtualizedCardGrid } from "./VirtualizedCardGrid";

afterEach(() => {
  cleanup();
});

function makeItems(count: number) {
  return Array.from({ length: count }, (_, idx) => ({ id: `item-${idx}`, label: `Item ${idx}` }));
}

function setContainerMetrics(
  el: HTMLDivElement,
  { width, height, scrollTop }: { width: number; height: number; scrollTop: number }
) {
  Object.defineProperty(el, "clientWidth", { value: width, configurable: true });
  Object.defineProperty(el, "clientHeight", { value: height, configurable: true });
  Object.defineProperty(el, "scrollTop", { value: scrollTop, writable: true, configurable: true });
}

describe("VirtualizedCardGrid", () => {
  it("renders all items directly when count <= 60", () => {
    const ref = createRef<HTMLDivElement>();
    const items = makeItems(60);
    render(
      <div ref={ref}>
        <VirtualizedCardGrid
          items={items}
          scrollContainerRef={ref}
          getKey={(item) => item.id}
          renderItem={(item) => <div>{item.label}</div>}
        />
      </div>
    );

    expect(screen.getByText("Item 0")).toBeTruthy();
    expect(screen.getByText("Item 59")).toBeTruthy();
  });

  it("derives column count from container width and slices rows with spacers when > 60", async () => {
    const ref = createRef<HTMLDivElement>();
    const items = makeItems(120);
    const { container } = render(
      <div ref={ref}>
        <VirtualizedCardGrid
          items={items}
          scrollContainerRef={ref}
          getKey={(item) => item.id}
          estimatedRowHeight={200}
          renderItem={(item) => <div data-testid="card">{item.label}</div>}
        />
      </div>
    );

    const scrollEl = ref.current!;
    // 先排空挂载后的一次性 rAF，确保后续断言验证的是持久 resize/scroll 监听器而非初始 rAF
    await new Promise((resolve) => window.requestAnimationFrame(() => resolve(undefined)));

    setContainerMetrics(scrollEl, { width: 1100, height: 600, scrollTop: 0 });
    act(() => {
      window.dispatchEvent(new Event("resize"));
    });

    const gridEl = container.querySelector('[style*="grid-template-columns"]') as HTMLDivElement;
    await waitFor(() => {
      expect(gridEl.style.gridTemplateColumns).toBe("repeat(3, minmax(0, 1fr))");
      expect(screen.queryAllByTestId("card").length).toBeLessThan(120);
      expect(container.querySelectorAll('[aria-hidden="true"]').length).toBe(1);
    });

    await new Promise((resolve) => window.requestAnimationFrame(() => resolve(undefined)));
    setContainerMetrics(scrollEl, { width: 700, height: 600, scrollTop: 2000 });
    act(() => {
      scrollEl.dispatchEvent(new Event("scroll"));
    });
    await waitFor(() => {
      expect(gridEl.style.gridTemplateColumns).toBe("repeat(2, minmax(0, 1fr))");
      expect(container.querySelectorAll('[aria-hidden="true"]').length).toBe(2);
    });
  });

  it("ignores hidden zero dimensions and clamps startRow when list shrinks", async () => {
    const ref = createRef<HTMLDivElement>();
    const items = makeItems(120);
    const { rerender, container } = render(
      <div ref={ref}>
        <VirtualizedCardGrid
          items={items}
          scrollContainerRef={ref}
          getKey={(item) => item.id}
          estimatedRowHeight={200}
          renderItem={(item) => <div data-testid="card">{item.label}</div>}
        />
      </div>
    );

    const scrollEl = ref.current!;
    await new Promise((resolve) => window.requestAnimationFrame(() => resolve(undefined)));
    setContainerMetrics(scrollEl, { width: 1100, height: 600, scrollTop: 2000 });
    act(() => {
      scrollEl.dispatchEvent(new Event("scroll"));
    });

    let topSpacerBeforeHide = "";
    await waitFor(() => {
      const spacers = container.querySelectorAll<HTMLDivElement>('[aria-hidden="true"]');
      expect(spacers.length).toBeGreaterThanOrEqual(1);
      topSpacerBeforeHide = spacers[0].style.height;
      expect(Number.parseInt(topSpacerBeforeHide, 10)).toBeGreaterThan(0);
    });

    // 模拟 Keep-Alive display:none 隐藏态将宽高与 scrollTop 归 0
    setContainerMetrics(scrollEl, { width: 0, height: 0, scrollTop: 0 });
    act(() => {
      window.dispatchEvent(new Event("resize"));
    });
    await new Promise((resolve) => window.requestAnimationFrame(() => resolve(undefined)));

    const spacersAfterHide = container.querySelectorAll<HTMLDivElement>('[aria-hidden="true"]');
    expect(spacersAfterHide[0]?.style.height).toBe(topSpacerBeforeHide);

    // 列表缩容后仍应正常渲染卡片而非空白视口
    rerender(
      <div ref={ref}>
        <VirtualizedCardGrid
          items={makeItems(65)}
          scrollContainerRef={ref}
          getKey={(item) => item.id}
          estimatedRowHeight={200}
          renderItem={(item) => <div data-testid="card">{item.label}</div>}
        />
      </div>
    );
    expect(screen.queryAllByTestId("card").length).toBeGreaterThan(0);
  });
});
