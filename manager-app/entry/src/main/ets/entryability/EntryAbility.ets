// SPDX-License-Identifier: Apache-2.0
/*
 * EntryAbility.ets - HarmonyOS NEXT Stage EntryAbility for OmniSU Manager
 * with immersive OLED dark window setup and four-edge cutout safe-area tracking.
 */
import UIAbility from "@ohos:app.ability.UIAbility";
import hilog from "@ohos:hilog";
import {
  updateSafeArea,
  readAvoidAreaMetrics,
  configureStandaloneWindow,
  applyWindowThemeColors,
  applyAppColorMode,
  registerAppContext,
  registerMainWindow,
  syncColorModeFromConfig,
  resetThemeStateForSystem,
  getDarkMode,
  setDarkMode
} from "../model/SafeAreaBus";

declare const AppStorage: any;

const LOG_DOMAIN: number = 0x4F4D;
const LOG_TAG: string = "OmniSUManager";

export default class EntryAbility extends UIAbility {
  private mainWinRef: any = undefined;
  private windowStageRef: any = undefined;
  private stageEventCb: ((ev: number) => void) | undefined = undefined;
  private avoidChangeCb: (() => void) | undefined = undefined;
  private fullScreenActive: boolean = true;
  private windowReady: boolean = false;
  private contentLoaded: boolean = false;

  private updateAvoidArea(mainWin: any): void {
    try {
      const m = readAvoidAreaMetrics(mainWin, {
        fullScreenActive: this.fullScreenActive,
        fallbackTopVp: 28,
        fallbackBotVp: 16
      });
      if (typeof AppStorage !== "undefined" && typeof AppStorage.setOrCreate === "function") {
        AppStorage.setOrCreate("safeTopVp", m.topVp);
        AppStorage.setOrCreate("safeBottomVp", m.botVp);
      }
      updateSafeArea(m.topVp, m.botVp, m.leftVp, m.rightVp);
    } catch (_e) {
    }
  }

  private detachAvoidListener(): void {
    try {
      if (this.mainWinRef && typeof this.mainWinRef.off === "function") {
        if (this.avoidChangeCb) {
          this.mainWinRef.off("avoidAreaChange", this.avoidChangeCb);
        } else {
          this.mainWinRef.off("avoidAreaChange");
        }
      }
    } catch (_e) {
    }
    this.avoidChangeCb = undefined;
    this.mainWinRef = undefined;
    registerMainWindow(undefined);
  }

  private detachStageEventListener(): void {
    try {
      if (this.windowStageRef && typeof this.windowStageRef.off === "function") {
        if (this.stageEventCb) {
          this.windowStageRef.off("windowStageEvent", this.stageEventCb);
        } else {
          this.windowStageRef.off("windowStageEvent");
        }
      }
    } catch (_e) {
    }
    this.stageEventCb = undefined;
    this.windowStageRef = undefined;
  }

  onCreate(_want: any, _launchParam: any): void {
    /* Follow explicit system colorMode (0=DARK, 1=LIGHT); default to OLED dark when unset. */
    resetThemeStateForSystem();
    const ctx = (this as any).context;
    try {
      if (ctx && typeof ctx.getApplicationContext === "function") {
        registerAppContext(ctx.getApplicationContext());
      } else {
        registerAppContext(undefined);
      }
    } catch (_eCtx) {
      registerAppContext(undefined);
    }
    const ctxCfg = ctx ? ctx.config : undefined;
    if (ctxCfg && typeof ctxCfg.colorMode === "number" &&
        (ctxCfg.colorMode === 0 || ctxCfg.colorMode === 1)) {
      syncColorModeFromConfig(ctxCfg, true);
    } else {
      setDarkMode(true, false);
      applyAppColorMode(true);
    }
    if (typeof AppStorage !== "undefined" && typeof AppStorage.setOrCreate === "function") {
      AppStorage.setOrCreate("safeTopVp", 28);
      AppStorage.setOrCreate("safeBottomVp", 16);
    }
    updateSafeArea(28, 16, 0, 0);
    hilog.info(LOG_DOMAIN, LOG_TAG, "OmniSU Stage Manager EntryAbility onCreate (API 26)");
  }

  onForeground(): void {
    const ctxCfg = (this as any).context ? (this as any).context.config : undefined;
    const prevDark = getDarkMode();
    /* Preserve manual in-app theme toggle across background/biometric dialogs unless OS colorMode changed. */
    const dark = (ctxCfg && typeof ctxCfg.colorMode === "number" &&
                  (ctxCfg.colorMode === 0 || ctxCfg.colorMode === 1))
      ? syncColorModeFromConfig(ctxCfg, false)
      : prevDark;
    /* setDarkMode() already syncs registeredMainWin; only re-push when mode was unchanged. */
    if (this.mainWinRef && dark === prevDark) {
      applyWindowThemeColors(this.mainWinRef, dark);
    }
  }

  onConfigurationUpdate(newConfig: any): void {
    const hasExplicitMode = Boolean(
      newConfig && typeof newConfig.colorMode === "number" &&
      (newConfig.colorMode === 0 || newConfig.colorMode === 1)
    );
    const dark = syncColorModeFromConfig(newConfig, true);
    if (!hasExplicitMode && this.mainWinRef) {
      applyWindowThemeColors(this.mainWinRef, dark);
    }
  }

  onWindowStageRestore(windowStage: any): void {
    this.windowStageRef = windowStage;
    if (this.mainWinRef) {
      applyWindowThemeColors(this.mainWinRef, getDarkMode());
      return;
    }
    try {
      if (windowStage && typeof windowStage.getMainWindow === "function") {
        windowStage.getMainWindow((wErr: any, mainWin: any) => {
          if (!wErr && mainWin) {
            this.mainWinRef = mainWin;
            /* registerMainWindow() invokes applyWindowThemeColors() once. */
            registerMainWindow(mainWin);
          }
        });
      }
    } catch (_e) {
    }
  }

  onWindowStageCreate(windowStage: any): void {
    hilog.info(LOG_DOMAIN, LOG_TAG, "Loading OmniSU Stage Manager UI (API 26)");
    this.windowReady = false;
    this.contentLoaded = false;
    this.detachStageEventListener();
    this.windowStageRef = windowStage;
    try {
      if (windowStage && typeof windowStage.on === "function") {
        /* WindowStageEventType: SHOWN=1, ACTIVE=2, RESUMED=5 */
        this.stageEventCb = (ev: number) => {
          if ((ev === 1 || ev === 2 || ev === 5) && this.mainWinRef) {
            applyWindowThemeColors(this.mainWinRef, getDarkMode());
          }
        };
        windowStage.on("windowStageEvent", this.stageEventCb);
      }
    } catch (_eSt) {
    }
    try {
      if (windowStage && typeof windowStage.getMainWindow === "function") {
        windowStage.getMainWindow((wErr: any, mainWin: any) => {
          if (!wErr && mainWin) {
            this.detachAvoidListener();
            this.mainWinRef = mainWin;
            /* registerMainWindow() applies initial bar colors once; fullscreen callback re-applies once. */
            registerMainWindow(mainWin);
            this.fullScreenActive = true;
            configureStandaloneWindow(mainWin, (active: boolean) => {
              if (this.mainWinRef !== mainWin) return;
              this.fullScreenActive = active;
              this.updateAvoidArea(mainWin);
            }, true);
            this.updateAvoidArea(mainWin);
            try {
              if (typeof mainWin.on === "function") {
                this.avoidChangeCb = () => { this.updateAvoidArea(mainWin); };
                mainWin.on("avoidAreaChange", this.avoidChangeCb);
              }
            } catch (_e2) {
            }
            this.windowReady = true;
          }
        });
      }
    } catch (_e1) {
    }

    windowStage.loadContent("pages/Index", (err: any) => {
      if (err && err.code) {
        hilog.error(LOG_DOMAIN, LOG_TAG, "Failed to load Index page: %{public}d", Number(err.code));
      } else {
        this.contentLoaded = true;
      }
    });
  }

  onWindowStageDestroy(): void {
    this.windowReady = false;
    this.contentLoaded = false;
    this.detachStageEventListener();
    this.detachAvoidListener();
  }

  onDestroy(): void {
    this.windowReady = false;
    this.contentLoaded = false;
    registerAppContext(undefined);
    this.detachStageEventListener();
    this.detachAvoidListener();
  }
}
