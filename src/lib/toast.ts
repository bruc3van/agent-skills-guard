import React from "react";
import { toast, type ExternalToast } from "sonner";

type ToastPosition = NonNullable<ExternalToast["position"]>;

export type AppToastOptions = Omit<ExternalToast, "position"> & {
  position?: ToastPosition;
};

const DEFAULT_DURATION_MS = 3000;

const defaultCornerOptions: Pick<ExternalToast, "duration" | "position"> = {
  duration: DEFAULT_DURATION_MS,
  position: "top-right",
};

export const appToast = {
  message(message: React.ReactNode, options?: AppToastOptions) {
    return toast.message(message, { ...defaultCornerOptions, ...options });
  },
  success(message: React.ReactNode, options?: AppToastOptions) {
    return toast.success(message, { ...defaultCornerOptions, ...options });
  },
  info(message: React.ReactNode, options?: AppToastOptions) {
    return toast.info(message, { ...defaultCornerOptions, ...options });
  },
  warning(message: React.ReactNode, options?: AppToastOptions) {
    return toast.warning(message, { ...defaultCornerOptions, ...options });
  },
  error(message: React.ReactNode, options?: AppToastOptions) {
    return toast.error(message, { ...defaultCornerOptions, ...options });
  },
  loading(message: React.ReactNode, options?: AppToastOptions) {
    return toast.loading(message, { ...defaultCornerOptions, ...options });
  },
};
