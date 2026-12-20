// SPDX-License-Identifier: Apache-2.0
/*
 * SafeAreaBus.ets - Four-Edge Cutout/Safe-Area & OLED Dark Theme Bus
 * (zero functions stored in AppStorage; strict es2abc TypeScript module).
 */
declare const px2vp: any;

let currentTopVp: number = 28;
let currentBottomVp: number = 16;
let currentLeftVp: number = 0;
let currentRightVp: number = 0;
let currentDarkMode: boolean = true;
let userThemeOverride: boolean = false;
let lastSystemColorMode: number | undefined = undefined;
let lastAppliedAppColorMode: number | undefined = undefined;
let pendingSelfColorMode: number | undefined = undefined;
let registeredMainWin: any = undefined;
let registeredAppCtx: any = undefined;

const safeListeners: Array<(topVp: number, botVp: number, leftVp: number, rightVp: number) => void> = [];
const darkListeners: Array<(dark: boolean) => void> = [];

export interface ThemePalette {
  pageBg: string;
  headerBg: string;
  cardBg: string;
  surfaceBg: string;
  tabBarBg: string;
  pillInactiveBg: string;
  cardBorder: string;
  divider: string;
  textPrimary: string;
  textSecondary: string;
  textMuted: string;
  accent: string;
  accentSoft: string;
  success: string;
  successSoft: string;
  warn: string;
  warnSoft: string;
  warnSolid: string;
  permActiveBg: string;
  permActiveFg: string;
  danger: string;
  dangerSoft: string;
  sysBarContent: string;
}

export interface AvoidAreaMetrics {
  topVp: number;
  botVp: number;
  leftVp: number;
  rightVp: number;
  hasAvoidApi: boolean;
}

export interface AvoidAreaOptions {
  fullScreenActive: boolean;
  fallbackTopVp: number;
  fallbackBotVp: number;
}

const OLED_DARK_THEME: ThemePalette = {
  pageBg: "#000000",
  headerBg: "#000000",
  cardBg: "#14161A",
  surfaceBg: "#1E2228",
  tabBarBg: "#0B0D10",
  pillInactiveBg: "#1E2228",
  cardBorder: "#00000000",
  divider: "#1F232B",
  textPrimary: "#F2F4F7",
  textSecondary: "#9AA3B2",
  textMuted: "#768091",
  accent: "#3B82F6",
  accentSoft: "#16243D",
  success: "#10B981",
  successSoft: "#0E2920",
  warn: "#FFB74D",
  warnSoft: "#332100",
  warnSolid: "#332100",
  permActiveBg: "#332100",
  permActiveFg: "#FFB74D",
  danger: "#EF4444",
  dangerSoft: "#361418",
  sysBarContent: "#FFFFFF"
};

const LIGHT_THEME: ThemePalette = {
  pageBg: "#F2F4F7",
  headerBg: "#F2F4F7",
  cardBg: "#FFFFFF",
  surfaceBg: "#ECEFF4",
  tabBarBg: "#F7F8FA",
  pillInactiveBg: "#E6EAF0",
  cardBorder: "#00000000",
  divider: "#E2E6EC",
  textPrimary: "#182431",
  textSecondary: "#5A6577",
  textMuted: "#7A8699",
  accent: "#0A59F7",
  accentSoft: "#E6EEFF",
  success: "#10A37F",
  successSoft: "#E6F6F1",
  warn: "#C25E00",
  warnSoft: "#FFF3E0",
  warnSolid: "#FFF3E0",
  permActiveBg: "#FFF3E0",
  permActiveFg: "#C25E00",
  danger: "#D93025",
  dangerSoft: "#FDECEC",
  sysBarContent: "#182431"
};

export function getThemePalette(dark: boolean): ThemePalette {
  return dark ? OLED_DARK_THEME : LIGHT_THEME;
}

export function getDarkMode(): boolean {
  return currentDarkMode;
}

export function hasUserThemeOverride(): boolean {
  return userThemeOverride;
}

export function resetThemeStateForSystem(): void {
  userThemeOverride = false;
  lastSystemColorMode = undefined;
  lastAppliedAppColorMode = undefined;
  pendingSelfColorMode = undefined;
}

export function registerAppContext(appCtx: any): void {
  registeredAppCtx = appCtx || undefined;
  if (!registeredAppCtx) {
    lastAppliedAppColorMode = undefined;
    pendingSelfColorMode = undefined;
  }
}

export function applyAppColorMode(dark: boolean): void {
  /* HarmonyOS ConfigurationConstant.ColorMode: DARK=0, LIGHT=1 */
  const targetMode = dark ? 0 : 1;
  if (!registeredAppCtx || typeof registeredAppCtx.setColorMode !== "function") {
    return;
  }
  if (lastAppliedAppColorMode === targetMode) {
    return;
  }
  try {
    lastAppliedAppColorMode = targetMode;
    pendingSelfColorMode = targetMode;
    registeredAppCtx.setColorMode(targetMode);
  } catch (_e) {
    pendingSelfColorMode = undefined;
  }
}

export function registerMainWindow(mainWin: any): void {
  registeredMainWin = mainWin || undefined;
  if (registeredMainWin) {
    applyWindowThemeColors(registeredMainWin, currentDarkMode);
  }
}

export function setDarkMode(dark: boolean, fromUser: boolean = false): void {
  const next = Boolean(dark);
  if (fromUser) {
    userThemeOverride = true;
    applyAppColorMode(next);
  }
  currentDarkMode = next;
  if (registeredMainWin) {
    applyWindowThemeColors(registeredMainWin, next);
  }
  for (let i = 0; i < darkListeners.length; ++i) {
    try {
      darkListeners[i](next);
    } catch (_e) {
    }
  }
}

export function addDarkModeListener(fn: (dark: boolean) => void): void {
  if (typeof fn !== "function") return;
  if (darkListeners.indexOf(fn) < 0) {
    darkListeners.push(fn);
  }
}

export function removeDarkModeListener(fn: ((dark: boolean) => void) | undefined): void {
  if (typeof fn !== "function") return;
  const idx = darkListeners.indexOf(fn);
  if (idx >= 0) {
    darkListeners.splice(idx, 1);
  }
}

export function syncColorModeFromConfig(cfg: any, forceIfUnchanged: boolean = true): boolean {
  try {
    if (cfg && typeof cfg.colorMode === "number") {
      /* HarmonyOS ConfigurationConstant.ColorMode: DARK=0, LIGHT=1, NOT_SET=-1 */
      if (cfg.colorMode === 0 || cfg.colorMode === 1) {
        if (userThemeOverride && pendingSelfColorMode !== undefined && cfg.colorMode === pendingSelfColorMode) {
          pendingSelfColorMode = undefined;
          return currentDarkMode;
        }
        const changed = lastSystemColorMode !== cfg.colorMode;
        lastSystemColorMode = cfg.colorMode;
        if (forceIfUnchanged || !userThemeOverride || changed) {
          userThemeOverride = false;
          pendingSelfColorMode = undefined;
          lastAppliedAppColorMode = cfg.colorMode;
          const nextDark = cfg.colorMode === 0;
          setDarkMode(nextDark, false);
          return nextDark;
        }
      }
    }
  } catch (_e) {
  }
  return currentDarkMode;
}

export function pxToVpCeil(pxVal: number): number {
  if (!pxVal || !Number.isFinite(pxVal) || pxVal <= 0) return 0;
  let vp = 0;
  try {
    vp = (typeof px2vp === "function") ? Number(px2vp(pxVal)) : (pxVal / 4.0);
  } catch (_e) {
    vp = pxVal / 4.0;
  }
  if (!Number.isFinite(vp) || vp <= 0) {
    vp = pxVal / 4.0;
  }
  return Math.ceil(vp);
}

export function computeSafeVp(pxVal: number, minVp: number, extraVp: number): number {
  if (!pxVal || !Number.isFinite(pxVal) || pxVal <= 0) return minVp;
  const res = pxToVpCeil(pxVal) + extraVp;
  return res > minVp ? res : minVp;
}

function clampVp(v: number, lo: number, hi: number): number {
  if (!Number.isFinite(v) || v < lo) return lo;
  return v > hi ? hi : v;
}

export function readAvoidAreaMetrics(mainWin: any, opts: AvoidAreaOptions): AvoidAreaMetrics {
  let topPx = 0;
  let botPx = 0;
  let leftPx = 0;
  let rightPx = 0;
  let hasAvoidApi = false;

  if (mainWin && typeof mainWin.getWindowAvoidArea === "function") {
    try {
      const sysArea = mainWin.getWindowAvoidArea(0);
      hasAvoidApi = true;
      if (sysArea && sysArea.visible !== false) {
        if (sysArea.topRect) {
          const t = Number(sysArea.topRect.height || 0);
          if (Number.isFinite(t) && t > topPx) topPx = t;
        }
        if (sysArea.bottomRect) {
          const b = Number(sysArea.bottomRect.height || 0);
          if (Number.isFinite(b) && b > botPx) botPx = b;
        }
        if (sysArea.leftRect) {
          const l = Number(sysArea.leftRect.width || 0);
          if (Number.isFinite(l) && l > leftPx) leftPx = l;
        }
        if (sysArea.rightRect) {
          const r = Number(sysArea.rightRect.width || 0);
          if (Number.isFinite(r) && r > rightPx) rightPx = r;
        }
      }
    } catch (_e0) {
    }
    try {
      const cutArea = mainWin.getWindowAvoidArea(1);
      hasAvoidApi = true;
      if (cutArea && cutArea.visible !== false) {
        if (cutArea.topRect) {
          const cutH = Number(cutArea.topRect.height || 0);
          const cutTop = Number(cutArea.topRect.top || 0);
          if (Number.isFinite(cutH) && cutH > 0) {
            const cutEnd = (Number.isFinite(cutTop) && cutTop > 0 ? cutTop : 0) + cutH;
            if (cutEnd > topPx) topPx = cutEnd;
          }
        }
        if (cutArea.bottomRect) {
          const cb = Number(cutArea.bottomRect.height || 0);
          if (Number.isFinite(cb) && cb > botPx) botPx = cb;
        }
        if (cutArea.leftRect) {
          const clW = Number(cutArea.leftRect.width || 0);
          const clL = Number(cutArea.leftRect.left || 0);
          if (Number.isFinite(clW) && clW > 0) {
            const clEnd = (Number.isFinite(clL) && clL > 0 ? clL : 0) + clW;
            if (clEnd > leftPx) leftPx = clEnd;
          }
        }
        if (cutArea.rightRect) {
          const crW = Number(cutArea.rightRect.width || 0);
          if (Number.isFinite(crW) && crW > rightPx) rightPx = crW;
        }
      }
    } catch (_e1) {
    }
    try {
      const navArea = mainWin.getWindowAvoidArea(4);
      hasAvoidApi = true;
      if (navArea && navArea.visible !== false && navArea.bottomRect) {
        const nb = Number(navArea.bottomRect.height || 0);
        if (Number.isFinite(nb) && nb > botPx) botPx = nb;
      }
    } catch (_e4) {
    }
  }

  let topVp: number;
  let botVp: number;
  if (!opts.fullScreenActive && hasAvoidApi && topPx <= 0) {
    topVp = 8;
    botVp = botPx > 0 ? Math.max(pxToVpCeil(botPx) + 4, 12) : 12;
  } else {
    topVp = computeSafeVp(topPx, opts.fallbackTopVp, 2);
    botVp = computeSafeVp(botPx, opts.fallbackBotVp, 4);
  }

  const leftVp = leftPx > 0 ? (pxToVpCeil(leftPx) + 4) : 0;
  const rightVp = rightPx > 0 ? (pxToVpCeil(rightPx) + 4) : 0;

  return {
    topVp: clampVp(topVp, 0, 120),
    botVp: clampVp(botVp, 0, 80),
    leftVp: clampVp(leftVp, 0, 80),
    rightVp: clampVp(rightVp, 0, 80),
    hasAvoidApi: hasAvoidApi
  };
}

export function applyWindowThemeColors(mainWin: any, dark: boolean): void {
  if (!mainWin) return;
  const th = getThemePalette(dark);
  try {
    if (typeof mainWin.setWindowBackgroundColor === "function") {
      mainWin.setWindowBackgroundColor(th.pageBg);
    }
  } catch (_eBg) {
  }
  try {
    if (typeof mainWin.setWindowSystemBarProperties === "function") {
      /* Per @ohos.window.d.ts:463, statusBarContentColor supersedes the legacy light-icon flag.
       * Use pure #FFFFFF for dark mode (StatusBarVMV2 dropped/ignored non-pure #F2F5FA
       * when app colorMode stayed light) and #182431 for light mode. */
      const barContentColor = dark ? "#FFFFFF" : "#182431";
      const p = mainWin.setWindowSystemBarProperties({
        statusBarColor: th.headerBg,
        navigationBarColor: th.tabBarBg,
        statusBarContentColor: barContentColor,
        navigationBarContentColor: barContentColor
      });
      if (p && typeof p.catch === "function") {
        p.catch(() => {});
      }
    }
  } catch (_eBar) {
  }
}

export function configureStandaloneWindow(
  mainWin: any,
  onFullScreenResult?: (active: boolean) => void,
  skipInitialThemeApply: boolean = false
): void {
  if (!mainWin) return;
  if (!skipInitialThemeApply) {
    applyWindowThemeColors(mainWin, currentDarkMode);
  }
  try {
    if (typeof mainWin.setWindowLayoutFullScreen === "function") {
      const res = mainWin.setWindowLayoutFullScreen(true);
      if (res && typeof res.then === "function") {
        res.then(() => {
          applyWindowThemeColors(mainWin, currentDarkMode);
          if (typeof onFullScreenResult === "function") onFullScreenResult(true);
        }).catch(() => {
          applyWindowThemeColors(mainWin, currentDarkMode);
          if (typeof onFullScreenResult === "function") onFullScreenResult(false);
        });
      } else {
        applyWindowThemeColors(mainWin, currentDarkMode);
        if (typeof onFullScreenResult === "function") onFullScreenResult(true);
      }
    }
  } catch (_eFs) {
    if (typeof onFullScreenResult === "function") onFullScreenResult(false);
  }
}

export function getSafeTopVp(): number {
  return currentTopVp;
}

export function getSafeBottomVp(): number {
  return currentBottomVp;
}

export function getSafeLeftVp(): number {
  return currentLeftVp;
}

export function getSafeRightVp(): number {
  return currentRightVp;
}

export function updateSafeArea(topVp: number, botVp: number, leftVp: number = 0, rightVp: number = 0): void {
  currentTopVp = topVp;
  currentBottomVp = botVp;
  currentLeftVp = leftVp;
  currentRightVp = rightVp;
  for (let i = 0; i < safeListeners.length; ++i) {
    try {
      safeListeners[i](topVp, botVp, leftVp, rightVp);
    } catch (_e) {
    }
  }
}

export function addSafeAreaListener(
  fn: (topVp: number, botVp: number, leftVp: number, rightVp: number) => void
): void {
  if (typeof fn !== "function") return;
  if (safeListeners.indexOf(fn) < 0) {
    safeListeners.push(fn);
  }
}

export function removeSafeAreaListener(
  fn: ((topVp: number, botVp: number, leftVp: number, rightVp: number) => void) | undefined
): void {
  if (typeof fn !== "function") return;
  const idx = safeListeners.indexOf(fn);
  if (idx >= 0) {
    safeListeners.splice(idx, 1);
  }
}
