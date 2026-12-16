export type ThemeId = "ocean" | "midnight" | "daylight";

export interface ThemePreset {
  id: ThemeId;
  name: string;
  swatch: string;
  titleBarOverlay: {
    color: string;
    symbolColor: string;
  };
}

export const THEMES: ThemePreset[] = [
  {
    id: "ocean",
    name: "深海青",
    swatch: "#2dd4bf",
    titleBarOverlay: { color: "#0b131c", symbolColor: "#dce6ee" },
  },
  {
    id: "midnight",
    name: "暗夜碳",
    swatch: "#60a5fa",
    titleBarOverlay: { color: "#0b0c10", symbolColor: "#e4e4e7" },
  },
  {
    id: "daylight",
    name: "极简浅",
    swatch: "#0d9488",
    titleBarOverlay: { color: "#ffffff", symbolColor: "#0f172a" },
  },
];

const STORAGE_KEY = "perfinject.theme";

export function getSavedTheme(): ThemeId {
  try {
    const v = localStorage.getItem(STORAGE_KEY) as ThemeId | null;
    if (v === "ocean" || v === "midnight" || v === "daylight") return v;
  } catch {
    // ignore
  }
  return "ocean";
}

export function applyTheme(themeId: ThemeId): ThemePreset {
  const preset = THEMES.find((t) => t.id === themeId) ?? THEMES[0];
  document.documentElement.dataset.theme = preset.id;
  try {
    localStorage.setItem(STORAGE_KEY, preset.id);
  } catch {
    // ignore
  }
  void window.perfInjectDesktop?.setTitleBarTheme(preset.titleBarOverlay);
  return preset;
}
