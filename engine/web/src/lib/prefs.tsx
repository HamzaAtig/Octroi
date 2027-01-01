import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { MESSAGES, type MessageKey } from "./messages";
import { COLOR_VISION, applyTheme, readChoice, resolvePalette, type ColorVision, type Palette, type ThemeChoice, type ThemeName } from "./theme";
import type { Lang } from "./types";

export type Role = "decider" | "architect" | "team";

interface Prefs {
  lang: Lang;
  setLang: (lang: Lang) => void;
  theme: ThemeChoice;
  setTheme: (theme: ThemeChoice) => void;
  /** The theme on screen, once "system" is resolved. */
  shown: ThemeName;
  /** How the person sees colors: standard, or red-green. */
  vision: ColorVision;
  setVision: (vision: ColorVision) => void;
  /** The colors on screen, as the person sees them: charts read them here. */
  palette: Palette;
  role: Role;
  setRole: (role: Role) => void;
  t: (key: MessageKey, values?: Record<string, string | number>) => string;
}

const Context = createContext<Prefs | null>(null);

function saved<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  const value = localStorage.getItem(key) as T | null;
  return value && allowed.includes(value) ? value : fallback;
}

export function translate(lang: Lang, key: MessageKey, values?: Record<string, string | number>): string {
  let text: string = MESSAGES[lang][key] ?? MESSAGES.en[key] ?? key;
  for (const [name, value] of Object.entries(values ?? {})) text = text.replace(`{${name}}`, String(value));
  return text;
}

export function PrefsProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(() =>
    saved("lab-lang", ["en", "fr"] as const, navigator.language.toLowerCase().startsWith("fr") ? "fr" : "en"));
  const [theme, setThemeState] = useState<ThemeChoice>(() => readChoice(localStorage.getItem("lab-theme")));
  const [vision, setVisionState] = useState<ColorVision>(() => saved("lab-vision", [COLOR_VISION.standard, COLOR_VISION.redGreen] as const, COLOR_VISION.standard));
  const [role, setRoleState] = useState<Role>(() => saved("lab-role", ["decider", "architect", "team"] as const, "decider"));
  const [shown, setShown] = useState<ThemeName>(() => applyTheme(theme, vision));

  useEffect(() => {
    setShown(applyTheme(theme, vision));
    if (theme !== "system") return;
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const follow = () => setShown(applyTheme("system", vision));
    media.addEventListener("change", follow);
    return () => media.removeEventListener("change", follow);
  }, [theme, vision]);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const setLang = useCallback((value: Lang) => { localStorage.setItem("lab-lang", value); setLangState(value); }, []);
  const setTheme = useCallback((value: ThemeChoice) => { localStorage.setItem("lab-theme", value); setThemeState(value); }, []);
  const setVision = useCallback((value: ColorVision) => { localStorage.setItem("lab-vision", value); setVisionState(value); }, []);
  const palette = useMemo(() => resolvePalette(shown, vision), [shown, vision]);
  const setRole = useCallback((value: Role) => { localStorage.setItem("lab-role", value); setRoleState(value); }, []);
  const t = useCallback((key: MessageKey, values?: Record<string, string | number>) => translate(lang, key, values), [lang]);

  const value = useMemo(() => ({ lang, setLang, theme, setTheme, shown, vision, setVision, palette, role, setRole, t }),
    [lang, setLang, theme, setTheme, shown, vision, setVision, palette, role, setRole, t]);
  return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function usePrefs(): Prefs {
  const prefs = useContext(Context);
  if (!prefs) throw new Error("usePrefs needs PrefsProvider");
  return prefs;
}
