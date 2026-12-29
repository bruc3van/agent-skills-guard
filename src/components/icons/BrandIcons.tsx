import type { SVGProps } from "react";

export type BrandIconProps = SVGProps<SVGSVGElement> & { size?: number };

export function ClaudeCodeIcon({ size = 16, ...props }: BrandIconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true" {...props}>
      <path
        d="M12 2.5L14.2 9.1L20.5 6.8L15.8 11.8L21.5 14.5L14.8 14.9L16.3 21.3L12 16.3L7.7 21.3L9.2 14.9L2.5 14.5L8.2 11.8L3.5 6.8L9.8 9.1L12 2.5Z"
        fill="#D97757"
      />
    </svg>
  );
}

export function CodexIcon({ size = 16, ...props }: BrandIconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true" {...props}>
      <rect x="2.5" y="3.5" width="19" height="17" rx="4" stroke="#4D9DE0" strokeWidth="2" />
      <path
        d="M8.5 9.5L6 12L8.5 14.5M15.5 9.5L18 12L15.5 14.5M13.2 8.5L10.8 15.5"
        stroke="#4D9DE0"
        strokeWidth="1.9"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function AntigravityIcon({ size = 16, ...props }: BrandIconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true" {...props}>
      <path d="M12 3L20 19H15.4L12 11.8L8.6 19H4L12 3Z" fill="#8B5CF6" />
      <circle cx="12" cy="17.2" r="2" fill="#A78BFA" />
    </svg>
  );
}

export function OpenCodeIcon({ size = 16, ...props }: BrandIconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true" {...props}>
      <rect x="3" y="3" width="18" height="18" rx="4" stroke="currentColor" strokeWidth="2" />
      <rect x="8" y="8" width="8" height="8" rx="1.5" fill="currentColor" />
    </svg>
  );
}
