import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle } from "lucide-react";
import i18next from "i18next";

interface Props {
  children: ReactNode;
  fallback?: (error: Error, reset: () => void) => ReactNode;
}

interface State {
  error: Error | null;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("[ErrorBoundary]", error, info.componentStack);
  }

  reset = () => this.setState({ error: null });

  render() {
    const { error } = this.state;
    if (error) {
      if (this.props.fallback) {
        return this.props.fallback(error, this.reset);
      }
      return (
        <div className="flex flex-col items-center justify-center p-8 text-center min-h-[240px]">
          <div className="w-12 h-12 rounded-2xl bg-destructive/10 text-destructive flex items-center justify-center mb-4">
            <AlertTriangle className="w-6 h-6" />
          </div>
          <h3 className="text-lg font-semibold text-foreground mb-2">
            {i18next.t("error_boundary.title", "Something went wrong")}
          </h3>
          <p className="text-sm text-muted-foreground mb-4 max-w-md">
            {i18next.t(
              "error_boundary.message",
              "An unexpected error occurred. Please try refreshing or restarting the app."
            )}
          </p>
          <details className="text-xs text-muted-foreground mb-5 max-w-lg w-full">
            <summary className="cursor-pointer hover:text-foreground">
              {i18next.t("error_boundary.details", "Error details")}
            </summary>
            <pre className="mt-2 p-3 bg-secondary text-foreground rounded-xl border border-border text-left overflow-auto max-h-48">
              {error.message}
            </pre>
          </details>
          <button onClick={this.reset} className="apple-button-primary">
            {i18next.t("error_boundary.retry", "Retry")}
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
