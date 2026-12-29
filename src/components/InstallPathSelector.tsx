import { useState, useEffect, useRef } from "react";
import { User, Clock, FolderPlus, ChevronDown, ChevronUp } from "lucide-react";
import { useTranslation } from "react-i18next";
import { api } from "@/lib/api";
import { getRecentInstallPaths } from "@/lib/storage";

interface InstallPathSelectorProps {
  onSelect: (path: string) => void;
  defaultPath?: string;
}

export function InstallPathSelector({ onSelect, defaultPath }: InstallPathSelectorProps) {
  const { t } = useTranslation();
  const [selectedPath, setSelectedPath] = useState<string>("");
  const [userPath, setUserPath] = useState<string>("");
  const [recentPaths, setRecentPaths] = useState<string[]>([]);
  const [customPath, setCustomPath] = useState<string>("");
  const [isSelecting, setIsSelecting] = useState(false);
  const [expanded, setExpanded] = useState(false);

  const onSelectRef = useRef(onSelect);
  onSelectRef.current = onSelect;
  const userPickedRef = useRef(false);

  useEffect(() => {
    let cancelled = false;
    userPickedRef.current = false;

    api
      .getDefaultInstallPath()
      .then((path) => {
        if (cancelled) return;
        setUserPath(path);
        if (!userPickedRef.current) {
          const initial = defaultPath || path;
          setSelectedPath(initial);
          onSelectRef.current(initial);
        }
      })
      .catch((error) => {
        if (!cancelled) {
          console.error("Failed to get default install path:", error);
        }
      });

    setRecentPaths(getRecentInstallPaths());
    return () => {
      cancelled = true;
    };
  }, [defaultPath]);

  const handleSelect = (path: string) => {
    userPickedRef.current = true;
    setSelectedPath(path);
    onSelectRef.current(path);
  };

  const handleCustomPath = async () => {
    setIsSelecting(true);
    try {
      const selectedCustomPath = await api.selectCustomInstallPath();
      if (selectedCustomPath) {
        setCustomPath(selectedCustomPath);
        handleSelect(selectedCustomPath);
      }
    } catch (error: unknown) {
      console.error("Failed to select custom path:", error);
    } finally {
      setIsSelecting(false);
    }
  };

  const displayPath = selectedPath || userPath;

  return (
    <div className="space-y-2.5">
      <div className="flex items-center justify-between gap-3 px-3.5 py-2.5 rounded-xl bg-secondary/60 border border-border/70">
        <div className="min-w-0">
          <div className="text-xs font-medium text-muted-foreground">
            {t("skills.pathSelection.selectPath")}
          </div>
          <div className="text-xs text-foreground font-mono truncate mt-0.5" title={displayPath}>
            {displayPath || "~/.agents/skills"}
          </div>
        </div>
        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          className="flex items-center gap-1 text-xs font-medium text-primary hover:text-primary/80 transition-colors flex-shrink-0"
        >
          <span>
            {expanded
              ? t("install_path.hide_options", "收起选项")
              : t("install_path.change_path", "更改路径")}
          </span>
          {expanded ? (
            <ChevronUp className="w-3.5 h-3.5" />
          ) : (
            <ChevronDown className="w-3.5 h-3.5" />
          )}
        </button>
      </div>

      {expanded && (
        <div className="space-y-3 pt-1">
          {userPath && (
            <PathOption
              icon={<User className="w-4 h-4" />}
              label={t("skills.pathSelection.userDirectory")}
              path={userPath}
              selected={selectedPath === userPath}
              onClick={() => handleSelect(userPath)}
            />
          )}

          {recentPaths.filter((path) => path.toLowerCase() !== userPath.toLowerCase()).length >
            0 && (
            <div className="border-t border-border pt-3 space-y-2">
              <label className="text-xs text-muted-foreground block">
                {t("skills.pathSelection.recentPaths")}:
              </label>
              {recentPaths
                .filter((path) => path.toLowerCase() !== userPath.toLowerCase())
                .map((path, idx) => (
                  <PathOption
                    key={path}
                    icon={<Clock className="w-4 h-4" />}
                    label={`${t("skills.pathSelection.recent")} ${idx + 1}`}
                    path={path}
                    selected={selectedPath === path}
                    onClick={() => handleSelect(path)}
                  />
                ))}
            </div>
          )}

          {customPath && customPath !== userPath && !recentPaths.includes(customPath) && (
            <div className="border-t border-border pt-3">
              <label className="text-xs text-muted-foreground mb-2 block">
                {t("install_path.custom_path_label", "自定义路径:")}
              </label>
              <PathOption
                icon={<FolderPlus className="w-4 h-4" />}
                label={t("install_path.custom", "自定义")}
                path={customPath}
                selected={selectedPath === customPath}
                onClick={() => handleSelect(customPath)}
              />
            </div>
          )}

          <button
            type="button"
            onClick={handleCustomPath}
            disabled={isSelecting}
            className="w-full flex items-center gap-2 px-4 py-2.5 border border-dashed border-primary/50 rounded-lg hover:bg-primary/5 transition-colors disabled:opacity-50"
          >
            <FolderPlus className="w-4 h-4 text-primary" />
            <span className="text-sm text-primary">
              {isSelecting
                ? t("skills.pathSelection.selecting")
                : t("skills.pathSelection.customPath")}
            </span>
          </button>
        </div>
      )}
    </div>
  );
}

function PathOption({
  icon,
  label,
  path,
  selected,
  onClick,
}: {
  icon: React.ReactNode;
  label: string;
  path: string;
  selected: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`w-full flex items-start gap-3 px-4 py-3 border rounded-lg transition-colors ${
        selected ? "border-primary bg-primary/5" : "border-border hover:border-primary/50"
      }`}
    >
      <div className={`mt-0.5 ${selected ? "text-primary" : "text-muted-foreground"}`}>{icon}</div>
      <div className="flex-1 text-left">
        <div className="text-sm font-medium">{label}</div>
        <div className="text-xs text-muted-foreground break-all">{path}</div>
      </div>
      {selected && (
        <div className="w-5 h-5 rounded-full border-2 border-primary flex items-center justify-center flex-shrink-0">
          <div className="w-2.5 h-2.5 rounded-full bg-primary" />
        </div>
      )}
    </button>
  );
}
