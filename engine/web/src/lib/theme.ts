// Colors. One table per theme, written into CSS variables that Tailwind reads.
// The six themes, their values and their rule are those of AgentForge (frontend/src/lib/palette.ts):
// the table below is copied from it by script, not retyped.
//
// The rule (ISA-101, high performance HMI): the chrome is neutral, color is kept for a state that needs
// someone's eye. Four meanings only: success, warn, danger, human. A state is never shown by its color
// alone: it has a shape and a word.
//
// Each theme also has its brand couple (brand, brand2): the color of what is active or chosen (the
// current menu item, the primary action, a choice that is on) and its secondary. A sober theme takes
// its ink as couple. A brand color must never read as a state.
//
// The contrast and the distance between these colors are checked by theme.test.ts, for normal and
// red-green color vision.
export const THEME = {
  graphite: "graphite", clair: "clair", contraste: "contraste", forge: "forge", ardoise: "ardoise", azur: "azur",
} as const;
export type ThemeName = (typeof THEME)[keyof typeof THEME];
/** "system" follows the machine: Clair by day, Graphite by night. */
export type ThemeChoice = ThemeName | "system";
export const THEME_CHOICES: ThemeChoice[] = ["system", ...(Object.values(THEME) as ThemeName[])];

/** How the person sees colors. "red-green" moves the state colors onto the blue-yellow axis and onto
 *  lightness, readable with deuteranopia and protanopia. */
export const COLOR_VISION = { standard: "standard", redGreen: "red-green" } as const;
export type ColorVision = (typeof COLOR_VISION)[keyof typeof COLOR_VISION];

export type Scheme = "light" | "dark";

export interface Palette {
  bg: string; surface: string; border: string; idle: string;
  ink: string; ink2: string; muted: string;
  /** Brand couple: what is active or chosen, and its secondary. */
  brand: string; brand2: string;
  success: string; warn: string; danger: string; human: string;
  successFill: string; warnFill: string; dangerFill: string; humanFill: string;
}

/** The colors that carry a meaning. The rest is chrome. */
export const STATE_TOKENS = ["success", "warn", "danger", "human"] as const;
export type StateToken = (typeof STATE_TOKENS)[number];

export interface ThemeDef {
  scheme: Scheme;
  colors: Palette;
  /** State colors for red-green color vision. The chrome stays the same. */
  redGreen: Pick<Palette, StateToken | `${StateToken}Fill`>;
}

export const THEMES: Record<ThemeName, ThemeDef> = {
  graphite: {
    scheme: "dark",
    colors: {
      bg: "#111214",
      surface: "#18191c",
      border: "#2a2c30",
      idle: "#3a3d42",
      ink: "#e9e9e6",
      ink2: "#b9bbbf",
      brand: "#e9e9e6",
      brand2: "#b9bbbf",
      muted: "#8b9099",
      success: "#5fa877",
      warn: "#d4a03a",
      danger: "#e0605a",
      human: "#6f9fe0",
      successFill: "#18241c",
      warnFill: "#2a2316",
      dangerFill: "#2b1918",
      humanFill: "#172030",
    },
    redGreen: {
      success: "#3d9be9",
      warn: "#f0e050",
      danger: "#d9741a",
      human: "#e6dcff",
      successFill: "#14212d",
      warnFill: "#2a2714",
      dangerFill: "#2d1d0c",
      humanFill: "#24222e",
    },
  },
  clair: {
    scheme: "light",
    colors: {
      bg: "#f4f4f2",
      surface: "#ffffff",
      border: "#d9dad6",
      idle: "#c4c6c2",
      ink: "#1b1c1f",
      ink2: "#45484e",
      brand: "#1b1c1f",
      brand2: "#45484e",
      muted: "#5e636c",
      success: "#2c7548",
      warn: "#94650c",
      danger: "#b5352d",
      human: "#2c5aa0",
      successFill: "#e5f0e9",
      warnFill: "#f5edda",
      dangerFill: "#f7e3e1",
      humanFill: "#e3eaf6",
    },
    redGreen: {
      success: "#2368b5",
      warn: "#7a6800",
      danger: "#7a2a00",
      human: "#2d1f66",
      successFill: "#e1ebf5",
      warnFill: "#f3eed6",
      dangerFill: "#f7e6da",
      humanFill: "#e7e4f3",
    },
  },
  contraste: {
    scheme: "dark",
    colors: {
      bg: "#000000",
      surface: "#0c0c0d",
      border: "#5b5e64",
      idle: "#6b6e74",
      ink: "#ffffff",
      ink2: "#e2e2e2",
      brand: "#ffffff",
      brand2: "#e2e2e2",
      muted: "#c3c6cc",
      success: "#72d492",
      warn: "#ffc54d",
      danger: "#ff6e61",
      human: "#8cc0ff",
      successFill: "#0d2416",
      warnFill: "#2b2108",
      dangerFill: "#2e0f0c",
      humanFill: "#0c1a2e",
    },
    redGreen: {
      success: "#4fb0ff",
      warn: "#fff04d",
      danger: "#f08a2a",
      human: "#f2ecff",
      successFill: "#0b1d2e",
      warnFill: "#2b2808",
      dangerFill: "#2e1a08",
      humanFill: "#1c1a24",
    },
  },
  // The AgentForge identity: charcoal, steel, brass, copper, green patina,
  // rust. Brass, copper and patina are the site's values; the rust and the
  // grey are lifted to reach AA on the steel panels.
  forge: {
    scheme: "dark",
    colors: {
      bg: "#0e1116",      // charcoal
      surface: "#181c24", // steel
      border: "#2b303b",  // damask edge
      idle: "#3a404c",
      ink: "#e8e2d5",
      ink2: "#b6b2a8",
      muted: "#858b99",
      brand: "#d4a373",   // brass
      brand2: "#c08552",  // copper
      success: "#86b06c", // green patina
      warn: "#e8c547",    // light ochre, apart from the brass
      danger: "#e0645a",  // rust
      human: "#8fb3dc",   // blued steel
      successFill: "#1a2418",
      warnFill: "#2a2512",
      dangerFill: "#2c1817",
      humanFill: "#172030",
    },
    redGreen: {
      success: "#4aa3e8",
      warn: "#f0e050",
      // Raspberry, not orange: orange reads as the copper brand without red-green.
      danger: "#e05080",
      human: "#e6dcff",
      successFill: "#14212d",
      warnFill: "#2a2714",
      dangerFill: "#2d1520",
      humanFill: "#24222e",
    },
  },
  // Slate and khaki: a charcoal pulled toward blue, and a military green as
  // brand couple. The khaki is yellowish and dull, so success moves to a jade
  // green, bluer and brighter: done never reads as "active".
  ardoise: {
    scheme: "dark",
    colors: {
      bg: "#0d151e",      // slate
      surface: "#14202c",
      border: "#253442",
      idle: "#35485a",
      ink: "#e3e8ec",
      ink2: "#b0bac4",
      muted: "#8796a5",
      brand: "#aab47c",   // light khaki
      brand2: "#8d9a68",  // army green
      success: "#4fb594", // jade, far from the khaki
      warn: "#e0a443",
      danger: "#e5675e",
      human: "#74a6ec",
      successFill: "#12241f",
      warnFill: "#2a2216",
      dangerFill: "#2c1819",
      humanFill: "#142134",
    },
    redGreen: {
      success: "#3d9be9",
      warn: "#f0e050",
      // Raspberry, not orange: orange reads as the khaki without red-green.
      danger: "#e85a88",
      human: "#e6dcff",
      successFill: "#13202d",
      warnFill: "#2a2714",
      dangerFill: "#2d1520",
      humanFill: "#24222e",
    },
  },
  // Azur: a light theme around a social-network blue, made ours. A cool
  // grey-blue ground with white panels; the blue is deeper than the usual
  // #1877f2 so the ground's color reads on it (AA). The blue being the
  // brand, "a person must act" moves to violet.
  azur: {
    scheme: "light",
    colors: {
      bg: "#eef1f6",
      surface: "#ffffff",
      border: "#d6dce5",
      idle: "#b8c1cd",
      ink: "#141a24",
      ink2: "#3b4454",
      muted: "#5a6474",
      brand: "#1a62d6",   // azure
      brand2: "#0e3a80",  // navy
      success: "#1d7a48",
      warn: "#8f5f00",
      danger: "#bf2f2a",
      human: "#7a3cc8",   // violet, far from the brand blue
      successFill: "#e3f1e8",
      warnFill: "#f6edd9",
      dangerFill: "#f9e4e2",
      humanFill: "#efe6fa",
    },
    redGreen: {
      // Teal, not blue: blue is the brand here.
      success: "#00757a",
      warn: "#7a6800",
      danger: "#7a2a00",
      human: "#9a3fa0",
      successFill: "#dff0f0",
      warnFill: "#f3eed6",
      dangerFill: "#f7e6da",
      humanFill: "#f5e6f5",
    },
  },
};

/** The colors of a theme as the person sees them. */
export function resolvePalette(theme: ThemeName, vision: ColorVision = COLOR_VISION.standard): Palette {
  const def = THEMES[theme];
  return vision === COLOR_VISION.redGreen ? { ...def.colors, ...def.redGreen } : def.colors;
}

export function resolveTheme(choice: ThemeChoice): ThemeName {
  if (choice !== "system") return choice;
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? THEME.graphite : THEME.clair;
}

/** A choice kept by an older console: "light" and "dark" were the two themes it had. */
export function readChoice(kept: string | null): ThemeChoice {
  if (kept === "light") return THEME.clair;
  if (kept === "dark") return THEME.graphite;
  return (THEME_CHOICES as string[]).includes(kept ?? "") ? (kept as ThemeChoice) : "system";
}

const channels = (hex: string) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16)).join(" ");

export function applyTheme(choice: ThemeChoice, vision: ColorVision = COLOR_VISION.standard): ThemeName {
  const name = resolveTheme(choice);
  const root = document.documentElement;
  for (const [key, hex] of Object.entries(resolvePalette(name, vision))) root.style.setProperty(`--lab-${key}`, channels(hex));
  root.dataset.theme = name;
  root.style.colorScheme = THEMES[name].scheme;
  return name;
}
