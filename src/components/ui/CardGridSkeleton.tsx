import React from "react";

interface CardGridSkeletonProps {
  count?: number;
  columnsClassName?: string;
}

export const CardGridSkeleton = React.memo(function CardGridSkeleton({
  count = 6,
  columnsClassName = "grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4",
}: CardGridSkeletonProps) {
  return (
    <div className={columnsClassName} aria-busy="true">
      {Array.from({ length: count }).map((_, idx) => (
        <div key={idx} className="apple-card p-5 space-y-3 animate-pulse">
          <div className="flex items-center justify-between gap-3">
            <div className="h-5 w-2/5 rounded-md bg-secondary" />
            <div className="h-7 w-16 rounded-full bg-secondary" />
          </div>
          <div className="space-y-2 pt-1">
            <div className="h-3.5 w-full rounded bg-secondary/80" />
            <div className="h-3.5 w-4/5 rounded bg-secondary/80" />
          </div>
          <div className="h-3 w-3/5 rounded bg-secondary/60 pt-2" />
        </div>
      ))}
    </div>
  );
});
