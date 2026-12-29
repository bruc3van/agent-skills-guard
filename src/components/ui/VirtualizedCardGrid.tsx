import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
  type RefObject,
} from "react";

const VIRTUALIZATION_THRESHOLD = 60;
const OVERSCAN_ROWS = 2;
const DEFAULT_VIEWPORT_HEIGHT = 800;

function getColumnCount(containerWidth: number): number {
  if (containerWidth >= 960) return 3;
  if (containerWidth >= 560) return 2;
  return 1;
}

function stripRedundantGridClasses(className: string): string {
  return className
    .split(/\s+/)
    .filter((token) => token && token !== "grid" && !/^(?:[a-z0-9]+:)?grid-cols-/.test(token))
    .join(" ");
}

function measureOffsetTop(wrapper: HTMLDivElement | null, container: HTMLDivElement): number {
  if (!wrapper) return 0;
  const wrapperRect = wrapper.getBoundingClientRect();
  const containerRect = container.getBoundingClientRect();
  if (
    wrapperRect.top !== 0 ||
    wrapperRect.height !== 0 ||
    containerRect.top !== 0 ||
    containerRect.height !== 0
  ) {
    return Math.max(0, Math.round(wrapperRect.top - containerRect.top + container.scrollTop));
  }
  return Math.max(0, wrapper.offsetTop - container.offsetTop);
}

export interface VirtualizedCardGridProps<T> {
  items: ReadonlyArray<T>;
  scrollContainerRef: RefObject<HTMLDivElement | null>;
  renderItem: (item: T, index: number) => ReactNode;
  getKey: (item: T, index: number) => string;
  estimatedRowHeight?: number;
  gapClassName?: string;
  gridClassName?: string;
}

/**
 * 响应式 1/2/3 列卡片网格：
 * - ≤ 60 条直接全量渲染，无额外开销；
 * - > 60 条按滚动容器实际宽度驱动列数并窗口化渲染，确保 CSS 实际列数与虚拟化切片列数使用同一基准。
 */
export function VirtualizedCardGrid<T>({
  items,
  scrollContainerRef,
  renderItem,
  getKey,
  estimatedRowHeight = 260,
  gapClassName = "gap-4",
  gridClassName,
}: VirtualizedCardGridProps<T>) {
  const shouldVirtualize = items.length > VIRTUALIZATION_THRESHOLD;
  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const [viewport, setViewport] = useState({
    scrollTop: 0,
    height: 0,
    width: 1024,
    offsetTop: 0,
  });

  useLayoutEffect(() => {
    const container = scrollContainerRef.current;
    if (!container) return;

    const applyMeasure = () => {
      const nextHeight = container.clientHeight;
      const nextWidth = container.clientWidth;
      // 隐藏标签页（display: none）宽高均为 0 且浏览器会重置 scrollTop，直接跳过以保留原滚动位置
      if (nextHeight === 0 && nextWidth === 0) return;
      const offsetTop = measureOffsetTop(wrapperRef.current, container);
      setViewport((prev) => {
        const scrollTop = container.scrollTop;
        const height = nextHeight > 0 ? nextHeight : prev.height;
        const width = nextWidth > 0 ? nextWidth : prev.width;
        if (
          prev.scrollTop === scrollTop &&
          prev.height === height &&
          prev.width === width &&
          prev.offsetTop === offsetTop
        ) {
          return prev;
        }
        return { scrollTop, height, width, offsetTop };
      });
    };

    let rafId = 0;
    const scheduleMeasure = () => {
      if (rafId !== 0) return;
      rafId = window.requestAnimationFrame(() => {
        rafId = 0;
        applyMeasure();
      });
    };

    applyMeasure();
    container.addEventListener("scroll", scheduleMeasure, { passive: true });
    window.addEventListener("resize", scheduleMeasure, { passive: true });

    let resizeObserver: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      resizeObserver = new ResizeObserver(scheduleMeasure);
      resizeObserver.observe(container);
    }

    return () => {
      if (rafId !== 0) window.cancelAnimationFrame(rafId);
      container.removeEventListener("scroll", scheduleMeasure);
      window.removeEventListener("resize", scheduleMeasure);
      resizeObserver?.disconnect();
    };
  }, [scrollContainerRef]);

  // 列表长度变化（如搜索/筛选）后同步最新 scrollTop，避免旧 scrollTop 越界导致空视口
  useEffect(() => {
    if (!shouldVirtualize) return;
    const container = scrollContainerRef.current;
    if (!container) return;
    const rafId = window.requestAnimationFrame(() => {
      if (container.clientHeight === 0 && container.clientWidth === 0) return;
      const offsetTop = measureOffsetTop(wrapperRef.current, container);
      setViewport((prev) => {
        const scrollTop = container.scrollTop;
        const height = container.clientHeight > 0 ? container.clientHeight : prev.height;
        const width = container.clientWidth > 0 ? container.clientWidth : prev.width;
        if (
          prev.scrollTop === scrollTop &&
          prev.height === height &&
          prev.width === width &&
          prev.offsetTop === offsetTop
        ) {
          return prev;
        }
        return { scrollTop, height, width, offsetTop };
      });
    });
    return () => window.cancelAnimationFrame(rafId);
  }, [items.length, scrollContainerRef, shouldVirtualize]);

  const cols = getColumnCount(viewport.width);

  const windowSlice = useMemo(() => {
    if (!shouldVirtualize || items.length === 0) {
      return {
        startIndex: 0,
        endIndex: items.length,
        topSpacer: 0,
        bottomSpacer: 0,
      };
    }

    const effectiveHeight = viewport.height > 0 ? viewport.height : DEFAULT_VIEWPORT_HEIGHT;
    const relativeScrollTop = Math.max(0, viewport.scrollTop - viewport.offsetTop);
    const totalRows = Math.ceil(items.length / cols);
    const rawStartRow = Math.floor(relativeScrollTop / estimatedRowHeight) - OVERSCAN_ROWS;
    const startRow = Math.min(Math.max(0, totalRows - 1), Math.max(0, rawStartRow));
    const visibleRows = Math.ceil(effectiveHeight / estimatedRowHeight) + OVERSCAN_ROWS * 2;
    const endRow = Math.min(totalRows, startRow + visibleRows);

    return {
      startIndex: startRow * cols,
      endIndex: Math.min(items.length, endRow * cols),
      topSpacer: startRow * estimatedRowHeight,
      bottomSpacer: Math.max(0, (totalRows - endRow) * estimatedRowHeight),
    };
  }, [
    cols,
    estimatedRowHeight,
    items.length,
    shouldVirtualize,
    viewport.height,
    viewport.offsetTop,
    viewport.scrollTop,
  ]);

  const visibleItems = shouldVirtualize
    ? items.slice(windowSlice.startIndex, windowSlice.endIndex)
    : items;

  const cleanedGridClass = gridClassName ? stripRedundantGridClasses(gridClassName) : "";
  const baseGridClass = cleanedGridClass
    ? `grid ${cleanedGridClass}`
    : `grid ${gapClassName} items-start`;

  return (
    <div ref={wrapperRef}>
      {windowSlice.topSpacer > 0 && (
        <div style={{ height: windowSlice.topSpacer }} aria-hidden="true" />
      )}
      <div
        className={baseGridClass}
        style={{ gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` }}
      >
        {visibleItems.map((item, offset) => {
          const realIndex = windowSlice.startIndex + offset;
          return (
            <div key={getKey(item, realIndex)} className="h-full min-w-0">
              {renderItem(item, realIndex)}
            </div>
          );
        })}
      </div>
      {windowSlice.bottomSpacer > 0 && (
        <div style={{ height: windowSlice.bottomSpacer }} aria-hidden="true" />
      )}
    </div>
  );
}
