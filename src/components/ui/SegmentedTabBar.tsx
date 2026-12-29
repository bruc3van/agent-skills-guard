import React from "react";

export interface SegmentedTabItem<T extends string = string> {
  value: T;
  label: string;
}

interface SegmentedTabBarProps<T extends string = string> {
  items: ReadonlyArray<SegmentedTabItem<T>>;
  value: T;
  onChange: (value: T) => void;
  className?: string;
}

export function SegmentedTabBar<T extends string = string>({
  items,
  value,
  onChange,
  className = "flex flex-wrap items-center gap-2",
}: SegmentedTabBarProps<T>) {
  return (
    <div className={className}>
      {items.map((item) => {
        const active = item.value === value;
        return (
          <button
            key={item.value}
            type="button"
            onClick={() => onChange(item.value)}
            className={`h-9 px-4 rounded-lg text-sm transition-colors border ${
              active
                ? "bg-primary text-primary-foreground border-primary"
                : "bg-card text-muted-foreground border-border hover:text-foreground hover:border-primary/40"
            }`}
          >
            {item.label}
          </button>
        );
      })}
    </div>
  );
}

export const SegmentedTabBarMemo = React.memo(SegmentedTabBar) as typeof SegmentedTabBar;
