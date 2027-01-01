import { describe, expect, it } from "vitest";
import { contrast, deltaE, simulate, type Deficiency } from "./colorCheck";
import { COLOR_VISION, STATE_TOKENS, THEME, THEMES, readChoice, resolvePalette, type ColorVision, type ThemeName } from "./theme";

const isLightTheme = (theme: ThemeName) => THEMES[theme].scheme === "light";

// The palette is checked by code: a theme that fails here would put an unreadable word or two
// look-alike states on a screen where someone decides. The checks and their thresholds are those of
// AgentForge (frontend/src/lib/palette.test.ts), with the values.

const themes = Object.keys(THEMES) as ThemeName[];
const visions = Object.values(COLOR_VISION) as ColorVision[];
const pairs = <T,>(xs: readonly T[]) => xs.flatMap((a, i) => xs.slice(i + 1).map((b) => [a, b] as const));

describe.each(themes)("theme %s", (theme) => {
  const high = theme === THEME.contraste;

  it.each(visions)("text is readable on both grounds (%s)", (vision) => {
    const p = resolvePalette(theme, vision);
    for (const ground of [p.bg, p.surface]) {
      expect(contrast(p.ink, ground)).toBeGreaterThanOrEqual(high ? 15 : 12);
      expect(contrast(p.ink2, ground)).toBeGreaterThanOrEqual(high ? 10 : 7);
      expect(contrast(p.muted, ground)).toBeGreaterThanOrEqual(high ? 7 : 4.5);
    }
  });

  it.each(visions)("a state color reads as text, and under its fill (%s)", (vision) => {
    const p = resolvePalette(theme, vision);
    for (const token of STATE_TOKENS) {
      for (const ground of [p.bg, p.surface]) {
        expect(contrast(p[token], ground), `${token} on ground`).toBeGreaterThanOrEqual(high ? 7 : 4.5);
      }
      // Counters: the ground's color written on the state color.
      expect(contrast(p.bg, p[token]), `bg on ${token}`).toBeGreaterThanOrEqual(4.5);
      expect(contrast(p[token], p[`${token}Fill`]), `${token} on its fill`).toBeGreaterThanOrEqual(3);
    }
  });

  it("the four meanings are plainly different colors", () => {
    const p = resolvePalette(theme, COLOR_VISION.standard);
    for (const [a, b] of pairs(STATE_TOKENS)) {
      expect(deltaE(p[a], p[b]), `${a} / ${b}`).toBeGreaterThanOrEqual(20);
    }
  });

  it.each<Deficiency>(["deuteranopia", "protanopia"])("red-green vision keeps them apart (%s)", (deficiency) => {
    const p = resolvePalette(theme, COLOR_VISION.redGreen);
    for (const [a, b] of pairs(STATE_TOKENS)) {
      expect(deltaE(simulate(p[a], deficiency), simulate(p[b], deficiency)), `${a} / ${b}`).toBeGreaterThanOrEqual(15);
    }
  });

  it.each(visions)("the brand couple reads as text and carries the ground's color (%s)", (vision) => {
    const p = resolvePalette(theme, vision);
    for (const token of ["brand", "brand2"] as const) {
      for (const ground of [p.bg, p.surface]) {
        expect(contrast(p[token], ground), `${token} on ground`).toBeGreaterThanOrEqual(high ? 7 : 4.5);
      }
      // Primary action: the ground's color written on the brand.
      expect(contrast(p.bg, p[token]), `bg on ${token}`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it.each(visions)("a brand color never reads as a state (%s)", (vision) => {
    const p = resolvePalette(theme, vision);
    // A warning must not look like "active", a failure like the secondary brand.
    expect(deltaE(p.warn, p.brand), "warn / brand").toBeGreaterThanOrEqual(20);
    expect(deltaE(p.danger, p.brand2), "danger / brand2").toBeGreaterThanOrEqual(20);
    if (vision === COLOR_VISION.redGreen) {
      for (const d of ["deuteranopia", "protanopia"] as const) {
        expect(deltaE(simulate(p.warn, d), simulate(p.brand, d)), `warn / brand, ${d}`).toBeGreaterThanOrEqual(12);
        expect(deltaE(simulate(p.danger, d), simulate(p.brand2, d)), `danger / brand2, ${d}`).toBeGreaterThanOrEqual(12);
      }
    }
  });

  it("no state looks like the brand couple", () => {
    // A green brand (Ardoise) must not read as "done", a blue one as "a person must act".
    const p = resolvePalette(theme, COLOR_VISION.standard);
    for (const brand of ["brand", "brand2"] as const) {
      for (const token of STATE_TOKENS) {
        expect(deltaE(p[brand], p[token]), `${brand} / ${token}`).toBeGreaterThanOrEqual(20);
      }
    }
  });

  it("an idle mark stays visible, a border stays quiet", () => {
    const p = resolvePalette(theme);
    expect(contrast(p.idle, p.bg)).toBeGreaterThanOrEqual(1.5);
    expect(contrast(p.border, p.surface)).toBeLessThan(contrast(p.muted, p.surface));
  });
});

describe("themes", () => {
  it("give every theme and every vision the same tokens", () => {
    const keys = Object.keys(resolvePalette(THEME.graphite)).sort();
    for (const theme of themes) {
      for (const vision of visions) expect(Object.keys(resolvePalette(theme, vision)).sort()).toEqual(keys);
    }
  });

  it("read light or dark from the theme, not from its name", () => {
    expect(isLightTheme(THEME.clair)).toBe(true);
    expect(isLightTheme(THEME.graphite)).toBe(false);
    for (const theme of themes) {
      const p = resolvePalette(theme);
      expect(contrast(p.bg, "#ffffff") < contrast(p.bg, "#000000")).toBe(isLightTheme(theme));
    }
  });

  it("keep the choice of an older console, and fall back to the machine", () => {
    expect([readChoice("light"), readChoice("dark"), readChoice("forge"), readChoice("system")]).toEqual(["clair", "graphite", "forge", "system"]);
    expect([readChoice(null), readChoice("neon")]).toEqual(["system", "system"]);
  });

  it("red-green vision changes the state colors only", () => {
    for (const theme of themes) {
      const standard = resolvePalette(theme);
      const rg = resolvePalette(theme, COLOR_VISION.redGreen);
      for (const key of ["bg", "surface", "border", "idle", "ink", "ink2", "muted", "brand", "brand2"] as const) {
        expect(rg[key]).toBe(standard[key]);
      }
    }
  });
});
