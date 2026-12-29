import React from "react";

export type ResourceBadgeKind = "skill" | "plugin" | "marketplace";

const BADGE_COLOR: Record<ResourceBadgeKind, string> = {
  skill: "bg-blue-600",
  plugin: "bg-purple-600",
  marketplace: "bg-emerald-600",
};

export const TypeCornerBadge = React.memo(function TypeCornerBadge({
  kind,
  label,
}: {
  kind: ResourceBadgeKind;
  label: string;
}) {
  return (
    <div
      style={{
        clipPath: "polygon(0 0, 100% 0, 100% 100%, 50% 72%, 0 100%)",
      }}
      className={`pointer-events-none absolute left-5 top-0 z-10 select-none px-1 pt-1 pb-3 text-xs font-semibold leading-none text-white shadow-md ${BADGE_COLOR[kind]}`}
    >
      {label}
    </div>
  );
});
