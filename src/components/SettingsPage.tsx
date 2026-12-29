import { useTranslation } from "react-i18next";
import {
  Info,
  Github,
  RefreshCw,
  ExternalLink,
  Hash,
  Languages,
  Trash2,
  ShieldCheck,
  Gauge,
  Power,
} from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { appToast } from "@/lib/toast";
import { useUpdate } from "../contexts/UpdateContext";
import { GroupCard, GroupCardItem } from "./ui/GroupCard";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "./ui/alert-dialog";
import { clearWebPersistedData } from "@/lib/reset";
import { api } from "@/lib/api";
import { relaunchApp } from "@/lib/updater";
import { prepareSkillStateForAppUpdate } from "@/lib/app-update-refresh";
import {
  getDefaultScanConcurrency,
  getMaxScanConcurrency,
  getPluginScanPromptEnabled,
  getScanConcurrency,
  setPluginScanPromptEnabled,
  setScanConcurrency,
} from "@/lib/storage";

declare const __APP_VERSION__: string;

function renderInlineMarkdown(text: string): ReactNode {
  const tokenRe = /\*\*(.+?)\*\*|`([^`]+)`|\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g;
  const nodes: ReactNode[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let key = 0;

  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }
    if (match[1] !== undefined) {
      nodes.push(
        <strong key={key++} className="font-semibold text-foreground">
          {match[1]}
        </strong>
      );
    } else if (match[2] !== undefined) {
      nodes.push(
        <code key={key++} className="px-1 py-0.5 rounded bg-secondary text-xs font-mono">
          {match[2]}
        </code>
      );
    } else if (match[3] !== undefined && match[4] !== undefined) {
      nodes.push(
        <a
          key={key++}
          href={match[4]}
          target="_blank"
          rel="noopener noreferrer"
          className="text-primary hover:underline"
        >
          {match[3]}
        </a>
      );
    }
    lastIndex = match.index + match[0].length;
  }

  if (lastIndex === 0) return text;
  if (lastIndex < text.length) nodes.push(text.slice(lastIndex));
  return nodes;
}

function renderUpdateNotes(markdown: string) {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const elements: ReactNode[] = [];
  let codeLines: string[] | null = null;
  let listType: "ul" | "ol" | null = null;
  let listItems: string[] = [];
  const flushList = (keySuffix: string | number) => {
    if (!listType || listItems.length === 0) return;
    if (listType === "ol") {
      elements.push(
        <ol key={`ol-${keySuffix}`} className="list-decimal pl-5 space-y-1">
          {listItems.map((item, itemIdx) => (
            <li key={itemIdx}>{renderInlineMarkdown(item)}</li>
          ))}
        </ol>
      );
    } else {
      elements.push(
        <ul key={`ul-${keySuffix}`} className="list-disc pl-5 space-y-1">
          {listItems.map((item, itemIdx) => (
            <li key={itemIdx}>{renderInlineMarkdown(item)}</li>
          ))}
        </ul>
      );
    }
    listType = null;
    listItems = [];
  };

  for (let idx = 0; idx < lines.length; idx += 1) {
    const raw = lines[idx];
    const line = raw.trim();
    if (line.startsWith("```")) {
      flushList(idx);
      if (codeLines === null) {
        codeLines = [];
      } else {
        elements.push(
          <pre
            key={`code-${idx}`}
            className="p-2.5 rounded-lg bg-secondary text-xs font-mono overflow-x-auto"
          >
            {codeLines.join("\n")}
          </pre>
        );
        codeLines = null;
      }
      continue;
    }
    if (codeLines !== null) {
      codeLines.push(raw);
      continue;
    }
    if (!line) {
      flushList(idx);
      continue;
    }
    const heading = line.match(/^#{1,6}\s+(.*)$/);
    if (heading) {
      flushList(idx);
      elements.push(
        <h4 key={idx} className="text-sm font-semibold text-foreground pt-1">
          {renderInlineMarkdown(heading[1])}
        </h4>
      );
      continue;
    }
    const ordered = line.match(/^\d+\.\s+(.*)$/);
    if (ordered) {
      if (listType !== "ol") {
        flushList(idx);
        listType = "ol";
      }
      listItems.push(ordered[1]);
      continue;
    }
    const unordered = line.match(/^[-*+]\s+(.*)$/);
    if (unordered) {
      if (listType !== "ul") {
        flushList(idx);
        listType = "ul";
      }
      listItems.push(unordered[1]);
      continue;
    }
    flushList(idx);
    elements.push(<p key={idx}>{renderInlineMarkdown(line)}</p>);
  }
  flushList("end");

  if (codeLines && codeLines.length > 0) {
    elements.push(
      <pre
        key="code-tail"
        className="p-2.5 rounded-lg bg-secondary text-xs font-mono overflow-x-auto"
      >
        {codeLines.join("\n")}
      </pre>
    );
  }

  return <div className="space-y-1.5">{elements}</div>;
}

export function SettingsPage() {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();
  const updateContext = useUpdate();
  const currentLang = i18n.language;
  const [resetDialogOpen, setResetDialogOpen] = useState(false);
  const [isResetting, setIsResetting] = useState(false);
  const [scanPromptEnabled, setScanPromptEnabled] = useState(() => getPluginScanPromptEnabled());
  const [scanConcurrency, setScanConcurrencyState] = useState(() => getScanConcurrency());
  const updatePhase = updateContext.updatePhase;
  const isDownloading = updatePhase === "downloading";
  const isInstalling = updatePhase === "installing" || updatePhase === "restarting";
  const isRestartRequired = updatePhase === "restartRequired";
  const isUpdating = isDownloading || isInstalling || isRestartRequired;
  const downloadPercent = updateContext.updateProgress?.percent;
  const maxScanConcurrency = getMaxScanConcurrency();
  const defaultScanConcurrency = getDefaultScanConcurrency();

  const handleLanguageChange = (lang: string) => {
    i18n.changeLanguage(lang).catch((error) => {
      console.error("Failed to change language:", error);
    });
    try {
      localStorage.setItem("language", lang);
    } catch (error) {
      console.warn("Failed to save language preference:", error);
    }
  };

  const handleCheckUpdate = async () => {
    try {
      const result = await updateContext.checkUpdate();
      if (result.hasUpdate) {
        updateContext.resetDismiss();
        appToast.success(t("update.newVersionAvailable") + ": " + result.info.availableVersion);
      } else {
        appToast.success(t("update.upToDate"));
      }
    } catch (error) {
      console.error("Check update error:", error);
      appToast.error(t("update.checkFailed"));
    }
  };

  const handleInstallUpdate = async () => {
    if (!updateContext.updateHandle) return;

    appToast.info(t("update.downloading"));

    // Windows updater 会在安装前直接结束当前进程，所以必须在开始下载/安装前
    // 把软链状态写回 DB；放在 downloadAndInstall 返回之后的代码在 Windows 上不可达。
    const ok = await updateContext.installUpdate({
      onBeforeDownload: async () => {
        await prepareSkillStateForAppUpdate(queryClient);
      },
    });
    if (!ok) {
      appToast.error(t("update.failed"));
    }
  };

  const handleRestartApp = async () => {
    try {
      appToast.info(t("update.restarting"));
      await relaunchApp();
    } catch (error) {
      console.error("Restart app error:", error);
      appToast.error(t("update.failed"));
    }
  };

  useEffect(() => {
    if (updatePhase === "installing") {
      appToast.success(t("update.installing"));
    }
    if (updatePhase === "restartRequired") {
      appToast.success(t("update.restartRequired"));
    }
  }, [updatePhase, t]);

  const handleResetAppData = async () => {
    if (isResetting) return;

    setIsResetting(true);
    try {
      appToast.info(t("settings.reset.working"));
      await clearWebPersistedData();
      await api.resetAppData();
      appToast.success(t("settings.reset.success"));
      await relaunchApp();
    } catch (error) {
      console.error("Reset app data error:", error);
      appToast.error(t("settings.reset.failed"));
    } finally {
      setIsResetting(false);
      setResetDialogOpen(false);
    }
  };

  const handleScanPromptToggle = (enabled: boolean) => {
    setScanPromptEnabled(enabled);
    setPluginScanPromptEnabled(enabled);
  };

  const handleScanConcurrencyChange = (value: number) => {
    const clamped = Math.min(Math.max(Math.round(value), 1), maxScanConcurrency);
    setScanConcurrency(clamped);
    setScanConcurrencyState(clamped);
  };

  const handleScanConcurrencyStep = (delta: number) => {
    handleScanConcurrencyChange(scanConcurrency + delta);
  };

  return (
    <div className="space-y-8">
      {/* 页面标题 */}
      <div>
        <h1 className="text-headline text-foreground">{t("nav.settings")}</h1>
      </div>

      {/* 应用信息 */}
      <GroupCard>
        <GroupCardItem className="py-3">
          <div className="apple-section-title mb-0">{t("settings.appInfo.title")}</div>
        </GroupCardItem>
        <GroupCardItem>
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 rounded-lg bg-blue-500 flex items-center justify-center">
                <Hash className="w-4 h-4 text-white" />
              </div>
              <span className="text-sm font-medium">{t("settings.appInfo.version")}</span>
            </div>
            <span className="text-sm text-blue-500 font-semibold">{__APP_VERSION__}</span>
          </div>
        </GroupCardItem>

        <GroupCardItem>
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 rounded-lg bg-gray-800 flex items-center justify-center">
                <Github className="w-4 h-4 text-white" />
              </div>
              <span className="text-sm font-medium">{t("settings.appInfo.repository")}</span>
            </div>
            <a
              href="https://github.com/bruc3van/agent-skills-guard"
              target="_blank"
              rel="noopener noreferrer"
              className="flex items-center gap-1.5 text-sm text-blue-500 hover:text-blue-600 transition-colors"
            >
              <span>agent-skills-guard</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          </div>
        </GroupCardItem>

        <GroupCardItem noBorder>
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 rounded-lg bg-green-500 flex items-center justify-center">
                <RefreshCw className="w-4 h-4 text-white" />
              </div>
              <span className="text-sm font-medium">{t("settings.appInfo.updates")}</span>
            </div>
            <div className="flex items-center gap-2">
              {updateContext.hasUpdate && updateContext.updateHandle && !isUpdating && (
                <button
                  onClick={handleInstallUpdate}
                  disabled={updateContext.isChecking}
                  className="apple-button-primary h-8 px-3 text-xs"
                >
                  {t("update.downloadAndInstall")}
                </button>
              )}
              {isDownloading && (
                <span className="text-xs text-blue-500 font-medium">
                  {t("update.downloading")}
                  {typeof downloadPercent === "number" && downloadPercent > 0
                    ? ` ${downloadPercent}%`
                    : ""}
                </span>
              )}
              {isInstalling && (
                <span className="text-xs text-blue-500 font-medium">{t("update.installing")}</span>
              )}
              {isRestartRequired && (
                <span className="text-xs text-blue-500 font-medium">
                  {t("update.restartRequired")}
                </span>
              )}
              {isRestartRequired && (
                <button
                  onClick={handleRestartApp}
                  className="apple-button-primary h-8 px-3 text-xs flex items-center gap-1.5"
                >
                  <Power className="w-3.5 h-3.5" />
                  {t("update.restartNow")}
                </button>
              )}
              <button
                onClick={handleCheckUpdate}
                disabled={updateContext.isChecking || isUpdating}
                className="apple-button-secondary h-8 px-3 text-xs flex items-center gap-1.5"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${updateContext.isChecking ? "animate-spin" : ""}`}
                />
                {updateContext.isChecking ? t("update.checking") : t("update.check")}
              </button>
            </div>
          </div>
        </GroupCardItem>
      </GroupCard>

      {updateContext.hasUpdate && updateContext.updateInfo && (
        <GroupCard>
          <GroupCardItem className="py-3">
            <div className="apple-section-title mb-0">{t("update.newVersionAvailable")}</div>
          </GroupCardItem>
          <GroupCardItem noBorder>
            <div className="space-y-3">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-orange-500 flex items-center justify-center">
                  <Info className="w-4 h-4 text-white" />
                </div>
                <span className="text-sm font-semibold text-orange-500">
                  {updateContext.updateInfo.availableVersion}
                </span>
              </div>
              {updateContext.updateInfo.notes && (
                <div className="text-sm text-muted-foreground p-3 bg-secondary/50 rounded-xl">
                  {renderUpdateNotes(updateContext.updateInfo.notes)}
                </div>
              )}
            </div>
          </GroupCardItem>
        </GroupCard>
      )}

      {/* 偏好设置 */}
      <GroupCard>
        <GroupCardItem className="py-3">
          <div className="apple-section-title mb-0">{t("settings.preferences.title")}</div>
        </GroupCardItem>
        <GroupCardItem>
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-start gap-3">
              <div className="w-8 h-8 rounded-lg bg-emerald-500 flex items-center justify-center flex-shrink-0 mt-0.5">
                <ShieldCheck className="w-4 h-4 text-white" />
              </div>
              <div className="space-y-1">
                <div className="text-sm font-medium">
                  {t("settings.preferences.scanPrompt.title")}
                </div>
                <div className="text-xs text-muted-foreground">
                  {t("settings.preferences.scanPrompt.description")}
                </div>
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={scanPromptEnabled}
              aria-label={t("settings.preferences.scanPrompt.title")}
              onClick={() => handleScanPromptToggle(!scanPromptEnabled)}
              className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 ${
                scanPromptEnabled ? "bg-emerald-500" : "bg-secondary"
              }`}
            >
              <span
                className={`inline-block h-5 w-5 transform rounded-full bg-white shadow transition-transform ${
                  scanPromptEnabled ? "translate-x-5" : "translate-x-0.5"
                }`}
              />
            </button>
          </div>
        </GroupCardItem>
        <GroupCardItem>
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-start gap-3">
              <div className="w-8 h-8 rounded-lg bg-cyan-500 flex items-center justify-center flex-shrink-0 mt-0.5">
                <Gauge className="w-4 h-4 text-white" />
              </div>
              <div className="space-y-1">
                <div className="text-sm font-medium">
                  {t("settings.preferences.scanConcurrency.title")}
                </div>
                <div className="text-xs text-muted-foreground">
                  {t("settings.preferences.scanConcurrency.description", {
                    max: maxScanConcurrency,
                    default: defaultScanConcurrency,
                  })}
                </div>
              </div>
            </div>
            <div className="flex items-center">
              <div className="flex items-center gap-1 rounded-full bg-secondary/80 p-1 shadow-[inset_0_0_0_0.5px_rgba(0,0,0,0.08)]">
                <button
                  type="button"
                  onClick={() => handleScanConcurrencyStep(-1)}
                  disabled={scanConcurrency <= 1}
                  aria-label={t("settings.preferences.scanConcurrency.decrease")}
                  className="h-7 w-7 rounded-full bg-card text-foreground shadow-sm transition-colors hover:bg-muted disabled:opacity-40"
                >
                  -
                </button>
                <div className="min-w-8 px-2 text-center text-sm font-semibold text-foreground">
                  {scanConcurrency}
                </div>
                <button
                  type="button"
                  onClick={() => handleScanConcurrencyStep(1)}
                  disabled={scanConcurrency >= maxScanConcurrency}
                  aria-label={t("settings.preferences.scanConcurrency.increase")}
                  className="h-7 w-7 rounded-full bg-card text-foreground shadow-sm transition-colors hover:bg-muted disabled:opacity-40"
                >
                  +
                </button>
              </div>
            </div>
          </div>
        </GroupCardItem>
        <GroupCardItem>
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 rounded-lg bg-purple-500 flex items-center justify-center">
                <Languages className="w-4 h-4 text-white" />
              </div>
              <div className="space-y-1">
                <div className="text-sm font-medium">{t("settings.language.label")}</div>
                <div className="text-xs text-muted-foreground">
                  {t("settings.language.description")}
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => handleLanguageChange("zh")}
                className={`h-8 px-4 text-sm font-medium rounded-lg transition-all ${
                  currentLang === "zh"
                    ? "bg-blue-500 text-white"
                    : "bg-secondary text-muted-foreground hover:bg-secondary/80"
                }`}
              >
                中文
              </button>
              <button
                onClick={() => handleLanguageChange("en")}
                className={`h-8 px-4 text-sm font-medium rounded-lg transition-all ${
                  currentLang === "en"
                    ? "bg-blue-500 text-white"
                    : "bg-secondary text-muted-foreground hover:bg-secondary/80"
                }`}
              >
                English
              </button>
            </div>
          </div>
        </GroupCardItem>
        <GroupCardItem noBorder>
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-start gap-3">
              <div className="w-8 h-8 rounded-lg bg-red-500 flex items-center justify-center flex-shrink-0 mt-0.5">
                <Trash2 className="w-4 h-4 text-white" />
              </div>
              <div className="space-y-1">
                <div className="text-sm font-medium">{t("settings.reset.label")}</div>
                <div className="text-xs text-muted-foreground">
                  {t("settings.reset.description")}
                </div>
              </div>
            </div>

            <AlertDialog open={resetDialogOpen} onOpenChange={setResetDialogOpen}>
              <AlertDialogTrigger asChild>
                <button
                  disabled={isResetting}
                  className="apple-button-destructive h-8 px-3 text-xs flex items-center gap-1.5 disabled:opacity-50"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  {t("settings.reset.button")}
                </button>
              </AlertDialogTrigger>
              <AlertDialogContent className="max-w-xl">
                <AlertDialogHeader>
                  <AlertDialogTitle>{t("settings.reset.confirmTitle")}</AlertDialogTitle>
                  <AlertDialogDescription>
                    {t("settings.reset.confirmDescription")}
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel disabled={isResetting}>
                    {t("settings.reset.confirmCancel")}
                  </AlertDialogCancel>
                  <AlertDialogAction
                    onClick={() => void handleResetAppData()}
                    disabled={isResetting}
                    className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
                  >
                    {isResetting ? t("settings.reset.working") : t("settings.reset.confirmConfirm")}
                  </AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          </div>
        </GroupCardItem>
      </GroupCard>
    </div>
  );
}
