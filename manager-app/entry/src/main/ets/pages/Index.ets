// SPDX-License-Identifier: Apache-2.0
/*
 * Index.ets - Four-Tab HarmonyOS NEXT Stage UI (ArkUI ViewPU) for OmniSU,
 * Spawnisk & ArkPosed:
 *   Tab 0: 总览与 4 档 HDC 直通 Root 控制（ATL3 生物识别保护）
 *   Tab 1: 应用权限配置（SU / 隔离 / 能力）
 *   Tab 2: 无痕模块管理
 *   Tab 3: ArkPosed 作用域隔离
 *
 * Pure es2abc-compilable ArkUI ViewPU using real If/ForEach incremental updates,
 * zero hardcoded mock lists, OLED dark immersion, and ellipsis-safe layout.
 */
import mgrNapi from "@app:org.omnisu.manager/entry/omnisu_mgr_napi";
import { BiometricGate, AuthCancelToken, DEFAULT_AUTH_TIMEOUT_MS } from "../security/BiometricGate";
import type { AuthStatus } from "../security/BiometricGate";
import {
  getSafeTopVp,
  getSafeBottomVp,
  getSafeLeftVp,
  getSafeRightVp,
  getDarkMode,
  setDarkMode,
  getThemePalette,
  addSafeAreaListener,
  removeSafeAreaListener,
  addDarkModeListener,
  removeDarkModeListener
} from "../model/SafeAreaBus";
import type { ThemePalette } from "../model/SafeAreaBus";

declare const ViewPU: any;
declare const ObservedPropertySimplePU: any;
declare const SubscriberManager: any;
declare const Column: any;
declare const Row: any;
declare const Scroll: any;
declare const Text: any;
declare const Button: any;
declare const Divider: any;
declare const SymbolGlyph: any;
declare const If: any;
declare const ForEach: any;
declare const SafeAreaType: any;
declare const SafeAreaEdge: any;
declare const HorizontalAlign: any;
declare const VerticalAlign: any;
declare const FlexAlign: any;
declare const FontWeight: any;
declare const Visibility: any;
declare const ButtonType: any;
declare const TextOverflow: any;
declare const WordBreak: any;
declare const Alignment: any;
declare const BarState: any;
declare const EdgeEffect: any;
declare const registerNamedRoute: any;

if (typeof ViewPU !== "undefined" && !("finalizeConstruction" in ViewPU.prototype)) {
  Reflect.set(ViewPU.prototype, "finalizeConstruction", function () {});
}

export type StatusQueryState = "ok" | "error" | "stale";
export type ScopeLoadState = "loaded" | "absent" | "load_failed";
export type ScopeEditIntent = "enable" | "disable";

export interface StatusSnapshot {
  ok?: boolean;
  status?: string;
  error_code?: number;
  error_stage?: string;
  mounts_available?: boolean;
  abi_version: number;
  kmod_flags: number;
  active_profiles: number;
  active_mounts: number | null;
  hdc_mode: string;
  hdc_remaining_ms: number;
  safe_mode: number;
  audit_count: number;
  profiles?: AppProfileItem[];
  modules?: ModuleItem[];
}

interface PersistedScopeReadResult {
  available: boolean;
  ok: boolean;
  exists: boolean;
  lines: string[];
  errorCode: number;
}

export interface AppProfileItem {
  uid: number;
  bundleName: string;
  allowSu: boolean;
  unmountModules: boolean;
  capsHex: string;
}

export interface ModuleItem {
  id: string;
  kind: string;
  enabled: boolean;
}

export interface ScopeEntry {
  bundleName: string;
  enabled: boolean;
}

const OMNISU_KMOD_PATH: string = "/vendor_dlkm/lib/modules/omnisu.ko";
const ARKPOSED_SCOPE_MODULE_ID: string = "arkposed_core";
const ARKPOSED_SCOPE_CONF_PATH: string = "/data/omnisu/modules/arkposed_core/spawnisk/scope.conf";

const HARD_EXCLUDED_SERVICES: string[] = [
  "init",
  "samgr",
  "accesstoken_service",
  "storage_daemon"
];

const HDC_MODE_ITEMS: Array<{ mode: number; ttlSec: number; label: string; shortLabel: string }> = [
  { mode: 0, ttlSec: 0, label: "关闭", shortLabel: "关闭" },
  { mode: 1, ttlSec: 900, label: "15 分钟", shortLabel: "15 分钟" },
  { mode: 2, ttlSec: 0, label: "本次开机", shortLabel: "本次开机" },
  { mode: 3, ttlSec: 0, label: "永久", shortLabel: "永久" }
];

/* Verified .130 SP10 SystemResources.hap symbol IDs (type 40000) */
const OMNISU_SYMBOL = {
  checkmark_shield: 125832260,
  checkmark_shield_fill: 125832261,
  key_shield: 125832267,
  key_shield_fill: 125832268,
  square_stack_3d: 125831453,
  square_stack_3d_fill: 125831317,
  puzzle: 125831320,
  puzzle_fill: 125831325,
  arrow_clockwise: 125831551,
  sun_max_fill: 125831497,
  moon_fill: 125831541,
  exclamationmark_triangle_fill: 125832995
} as const;

const TAB_SPECS: Array<{ idx: number; icon: string; title: string }> = [
  { idx: 0, icon: "shield", title: "总览" },
  { idx: 1, icon: "key", title: "授权" },
  { idx: 2, icon: "stack", title: "模块" },
  { idx: 3, icon: "puzzle", title: "ArkPosed" }
];

const TOAST_DURATION_MS: number = 3200;

function omnisuSysSymbol(id: number): { id: number; type: number; params: any[]; bundleName: string; moduleName: string } {
  return {
    id: id,
    type: 40000,
    params: [],
    bundleName: "org.omnisu.manager",
    moduleName: "entry"
  };
}

function navSymbolId(iconKind: string, active: boolean): number {
  if (iconKind === "shield") {
    return active ? OMNISU_SYMBOL.checkmark_shield_fill : OMNISU_SYMBOL.checkmark_shield;
  }
  if (iconKind === "key") {
    return active ? OMNISU_SYMBOL.key_shield_fill : OMNISU_SYMBOL.key_shield;
  }
  if (iconKind === "stack") {
    return active ? OMNISU_SYMBOL.square_stack_3d_fill : OMNISU_SYMBOL.square_stack_3d;
  }
  return active ? OMNISU_SYMBOL.puzzle_fill : OMNISU_SYMBOL.puzzle;
}

function defaultSnapshot(): StatusSnapshot {
  return {
    abi_version: 0,
    kmod_flags: 0,
    active_profiles: 0,
    active_mounts: 0,
    hdc_mode: "off",
    hdc_remaining_ms: 0,
    safe_mode: 0,
    audit_count: 0
  };
}

function authFailureMessage(status: AuthStatus): string {
  if (status === "not_enrolled") {
    return "开启前请先在系统设置中设置锁屏密码或指纹（ATL3）";
  }
  if (status === "locked") {
    return "生物识别已暂时锁定，请稍后再试";
  }
  if (status === "timeout") {
    return "生物识别 ATL3 验证超时";
  }
  if (status === "error") {
    return "生物识别 ATL3 校验失败，请确认已设置锁屏密码或指纹";
  }
  return "生物识别 ATL3 验证已取消";
}

function hdcModeLabel(mode: string): string {
  if (mode === "off") return "关闭";
  if (mode === "ttl") return "限时";
  if (mode === "boot") return "本次开机";
  if (mode === "permanent") return "永久";
  return "未知";
}

export function formatHdcRemainingSuffix(mode: string, remainingMs: number): string {
  if (mode !== "ttl") {
    return "";
  }
  const ms = Number(remainingMs);
  /* Only TTL carries a bounded duration (<= 31536000000 ms). Permanent/boot return
   * UINT64_MAX (~0ULL); reject non-positive or >= Number.MAX_SAFE_INTEGER sentinels
   * (covers UINT64_MAX, UINT64_MAX/2, and UINT64_MAX/1000) to avoid IEEE-754 overflow. */
  if (!Number.isFinite(ms) || ms <= 0 || ms >= Number.MAX_SAFE_INTEGER) {
    return "";
  }
  const remSec = Math.floor(ms / 1000);
  if (!Number.isFinite(remSec) || remSec <= 0) {
    return "";
  }
  return "（剩余 " + String(remSec) + " 秒）";
}

function errorStageLabel(stage: string): string {
  if (stage === "open_ctl") return "打开控制节点失败（open_ctl）";
  if (stage === "get_info") return "读取状态失败（get_info）";
  if (stage === "get_mount_at") return "读取挂载失败（get_mount_at）";
  if (stage === "bridge_unavailable") return "控制桥不可用（bridge_unavailable）";
  if (stage === "empty_response") return "响应为空（empty_response）";
  if (stage === "incomplete_snapshot") return "快照不完整（incomplete_snapshot）";
  if (stage === "parse_error") return "响应解析失败（parse_error）";
  if (stage === "load_scope") return "读取作用域文件失败（load_scope）";
  if (stage === "not_loaded") return "尚未加载（not_loaded）";
  if (stage === "query_failed") return "状态查询失败（query_failed）";
  return stage.length > 0 ? stage : "未知阶段";
}

function profileStableKey(item: AppProfileItem): string {
  return item.bundleName + ":" + String(item.uid);
}

function isHardExcludedTarget(name: string): boolean {
  const clean = name.trim();
  if (clean.length === 0) return true;
  for (let i = 0; i < HARD_EXCLUDED_SERVICES.length; ++i) {
    if (HARD_EXCLUDED_SERVICES[i] === clean) {
      return true;
    }
  }
  return false;
}

function parseScopeRuleBundle(trimmedLine: string): string | null {
  if (trimmedLine.length === 0 || trimmedLine.startsWith("#")) {
    return null;
  }
  if (trimmedLine.startsWith("bundle:")) {
    const val = trimmedLine.slice(7).trim();
    if (val.length === 0 || val === "*") {
      return null;
    }
    return val;
  }
  if (trimmedLine.indexOf(":") >= 0 || trimmedLine === "*") {
    return null;
  }
  return trimmedLine;
}

function isPositiveScopeLine(trimmedLine: string): boolean {
  if (trimmedLine.length === 0 || trimmedLine.startsWith("#")) {
    return false;
  }
  if (trimmedLine.startsWith("deny_bundle:") || trimmedLine.startsWith("deny_uid:")) {
    return false;
  }
  const bn = parseScopeRuleBundle(trimmedLine);
  if (bn !== null) {
    return !isHardExcludedTarget(bn);
  }
  return true;
}

function isFiniteNum(v: any): boolean {
  return typeof v === "number" && Number.isFinite(v);
}

function parseProfilesPayload(rawList: any): AppProfileItem[] | null {
  if (!Array.isArray(rawList)) return null;
  const out: AppProfileItem[] = [];
  for (let i = 0; i < rawList.length; ++i) {
    const item = rawList[i];
    if (!item || typeof item !== "object") continue;
    const uidVal = Number(item.uid);
    const bn = typeof item.bundleName === "string" ? item.bundleName.trim() : "";
    if (!Number.isFinite(uidVal) || uidVal < 0 || bn.length === 0) continue;
    const caps = (typeof item.capsHex === "string" && item.capsHex.trim().length > 0)
      ? item.capsHex.trim()
      : "0x0";
    out.push({
      uid: Math.floor(uidVal),
      bundleName: bn,
      allowSu: Boolean(item.allowSu),
      unmountModules: Boolean(item.unmountModules),
      capsHex: caps
    });
  }
  return out;
}

function parseModulesPayload(rawList: any): ModuleItem[] | null {
  if (!Array.isArray(rawList)) return null;
  const out: ModuleItem[] = [];
  for (let i = 0; i < rawList.length; ++i) {
    const item = rawList[i];
    if (!item || typeof item !== "object") continue;
    const id = typeof item.id === "string" ? item.id.trim() : "";
    if (id.length === 0) continue;
    const kind = (typeof item.kind === "string" && item.kind.trim().length > 0)
      ? item.kind.trim()
      : "无痕模块";
    out.push({
      id: id,
      kind: kind,
      enabled: Boolean(item.enabled)
    });
  }
  return out;
}

export class Index extends ViewPU {
  private obsList: any[];
  private safeAreaCb: ((topVp: number, botVp: number, leftVp: number, rightVp: number) => void) | undefined = undefined;
  private darkModeCb: ((dark: boolean) => void) | undefined = undefined;

  private pageAlive: boolean = true;
  private pageDeleted: boolean = false;
  private pageEpoch: number = 1;
  private activeAuthToken: AuthCancelToken | undefined = undefined;
  private activeAuthSeq: number = 0;
  private authTimeoutMs: number = DEFAULT_AUTH_TIMEOUT_MS;
  private hasValidSnapshot: boolean = false;

  private __safeTopVp: any;
  private __safeBottomVp: any;
  private __safeLeftVp: any;
  private __safeRightVp: any;
  private __darkMode: any;

  private __currentTab: any;
  private __statusText: any;
  private __toastVisible: any;
  private toastTimer: any = undefined;
  private __techExpanded: any;
  private __profileHintExpanded: any;
  private __scopePathExpanded: any;
  private __queryErrorText: any;
  private __statusState: any;
  private __statusErrorCode: any;
  private __statusErrorDetail: any;
  private __mountsAvailable: any;
  private __bridgeVer: any;
  private __abiVersion: any;
  private __kmodFlags: any;
  private __activeProfiles: any;
  private __activeMounts: any;
  private __hdcMode: any;
  private __hdcRemainingMs: any;
  private __safeMode: any;
  private __auditCount: any;
  private __authBusy: any;

  /* Immutable observable arrays for safe ViewPU ForEach incremental updates (no stale index obs[]). */
  private profilesData: AppProfileItem[];
  private __profilesList: any;

  private modulesData: ModuleItem[];
  private __modulesList: any;

  private scopeData: ScopeEntry[];
  private __scopeList: any;
  private __extraScopeCount: any;
  private __scopeLoadState: any;
  private __scopeLoadErrorCode: any;
  private __scopeLoadErrorText: any;
  private userEditedScopeEntries: Record<string, ScopeEditIntent>;
  private scopeLoadState: ScopeLoadState;
  private scopeLoadErrorCode: number;
  private persistedScopeLines: string[];

  constructor(
    parent: any,
    params: any,
    __localStorage?: any,
    elmtId: number = -1,
    paramsLambda?: any,
    extraInfo?: any
  ) {
    super(parent, __localStorage, elmtId, extraInfo);
    if (typeof paramsLambda === "function") {
      (this as any).paramsGenerator_ = paramsLambda;
    }

    this.obsList = [];
    this.__safeTopVp = this.mkObs(getSafeTopVp(), "safeTopVp");
    this.__safeBottomVp = this.mkObs(getSafeBottomVp(), "safeBottomVp");
    this.__safeLeftVp = this.mkObs(getSafeLeftVp(), "safeLeftVp");
    this.__safeRightVp = this.mkObs(getSafeRightVp(), "safeRightVp");
    this.__darkMode = this.mkObs(getDarkMode(), "darkMode");

    this.__currentTab = this.mkObs(0, "currentTab");
    this.__statusText = this.mkObs("", "statusText");
    this.__toastVisible = this.mkObs(false, "toastVisible");
    this.__techExpanded = this.mkObs(false, "techExpanded");
    this.__profileHintExpanded = this.mkObs(false, "profileHintExpanded");
    this.__scopePathExpanded = this.mkObs(false, "scopePathExpanded");
    this.__queryErrorText = this.mkObs("", "queryErrorText");
    this.__statusState = this.mkObs("error", "statusState");
    this.__statusErrorCode = this.mkObs(0, "statusErrorCode");
    this.__statusErrorDetail = this.mkObs("not_loaded", "statusErrorDetail");
    this.__mountsAvailable = this.mkObs(false, "mountsAvailable");

    let bVer = "unavailable";
    try {
      if (mgrNapi && typeof mgrNapi.getStatusJson === "function" &&
          typeof mgrNapi.bridgeVersion === "string" && mgrNapi.bridgeVersion.length > 0) {
        bVer = mgrNapi.bridgeVersion;
      }
    } catch (_eVer) {
    }
    this.__bridgeVer = this.mkObs(bVer, "bridgeVer");

    const snap = defaultSnapshot();
    this.__abiVersion = this.mkObs(snap.abi_version, "abiVersion");
    this.__kmodFlags = this.mkObs(snap.kmod_flags, "kmodFlags");
    this.__activeProfiles = this.mkObs(snap.active_profiles, "activeProfiles");
    this.__activeMounts = this.mkObs(snap.active_mounts, "activeMounts");
    this.__hdcMode = this.mkObs(snap.hdc_mode, "hdcMode");
    this.__hdcRemainingMs = this.mkObs(snap.hdc_remaining_ms, "hdcRemainingMs");
    this.__safeMode = this.mkObs(snap.safe_mode, "safeMode");
    this.__auditCount = this.mkObs(snap.audit_count, "auditCount");
    this.__authBusy = this.mkObs(false, "authBusy");

    /* Zero hardcoded mock entries: lists remain empty until real backend data arrives. */
    this.profilesData = [];
    this.__profilesList = this.mkObs([], "profilesList");

    this.modulesData = [];
    this.__modulesList = this.mkObs([], "modulesList");

    this.scopeData = [];
    this.__scopeList = this.mkObs([], "scopeList");
    this.__extraScopeCount = this.mkObs(0, "extraScopeCount");
    this.__scopeLoadState = this.mkObs("load_failed", "scopeLoadState");
    this.__scopeLoadErrorCode = this.mkObs(0, "scopeLoadErrorCode");
    this.__scopeLoadErrorText = this.mkObs("", "scopeLoadErrorText");
    this.userEditedScopeEntries = {};
    this.scopeLoadState = "load_failed";
    this.scopeLoadErrorCode = 0;
    this.persistedScopeLines = [];

    this.safeAreaCb = (topVp: number, botVp: number, leftVp: number, rightVp: number) => {
      if (!this.pageAlive || this.pageDeleted) return;
      this.__safeTopVp.set(topVp);
      this.__safeBottomVp.set(botVp);
      this.__safeLeftVp.set(leftVp);
      this.__safeRightVp.set(rightVp);
    };
    addSafeAreaListener(this.safeAreaCb);

    this.darkModeCb = (dark: boolean) => {
      if (!this.pageAlive || this.pageDeleted) return;
      this.__darkMode.set(dark);
    };
    addDarkModeListener(this.darkModeCb);

    this.setInitiallyProvidedValue(params);
    if (typeof (this as any).finalizeConstruction === "function") {
      (this as any).finalizeConstruction();
    }
  }

  private mkObs(initVal: any, name: string): any {
    const p = new ObservedPropertySimplePU(initVal, this, name);
    this.obsList.push(p);
    return p;
  }

  private replaceProfiles(items: AppProfileItem[]): void {
    const next: AppProfileItem[] = [];
    for (let i = 0; i < items.length; ++i) {
      next.push({
        uid: items[i].uid,
        bundleName: items[i].bundleName,
        allowSu: Boolean(items[i].allowSu),
        unmountModules: Boolean(items[i].unmountModules),
        capsHex: items[i].capsHex
      });
    }
    this.profilesData = next;
    this.__profilesList.set(next);
  }

  private replaceModules(items: ModuleItem[]): void {
    const next: ModuleItem[] = [];
    for (let j = 0; j < items.length; ++j) {
      next.push({
        id: items[j].id,
        kind: items[j].kind,
        enabled: Boolean(items[j].enabled)
      });
    }
    this.modulesData = next;
    this.__modulesList.set(next);
  }

  private replaceScope(items: ScopeEntry[]): void {
    const next: ScopeEntry[] = [];
    for (let k = 0; k < items.length; ++k) {
      next.push({
        bundleName: items[k].bundleName,
        enabled: Boolean(items[k].enabled)
      });
    }
    this.scopeData = next;
    this.__scopeList.set(next);
  }

  private findProfileByKey(key: string): AppProfileItem | null {
    const list = this.__profilesList.get() as AppProfileItem[];
    for (let i = 0; i < list.length; ++i) {
      if (profileStableKey(list[i]) === key) {
        return list[i];
      }
    }
    return null;
  }

  private findModuleById(id: string): ModuleItem | null {
    const list = this.__modulesList.get() as ModuleItem[];
    for (let i = 0; i < list.length; ++i) {
      if (list[i].id === id) {
        return list[i];
      }
    }
    return null;
  }

  private findScopeByBundle(bundleName: string): ScopeEntry | null {
    const list = this.__scopeList.get() as ScopeEntry[];
    for (let i = 0; i < list.length; ++i) {
      if (list[i].bundleName === bundleName) {
        return list[i];
      }
    }
    return null;
  }

  private bridgeDisplayText(): string {
    const bVerStr = String(this.__bridgeVer.get());
    return bVerStr === "unavailable" ? "离线" : ("v" + bVerStr);
  }

  private pal(): ThemePalette {
    return getThemePalette(Boolean(this.__darkMode.get()));
  }

  setInitiallyProvidedValue(_params: any): void {}
  updateStateVars(_params: any): void {}

  purgeVariableDependenciesOnElmtId(rmElmtId: number): void {
    for (let i = 0; i < this.obsList.length; ++i) {
      this.obsList[i].purgeDependencyOnElmtId(rmElmtId);
    }
  }

  public setAuthTimeoutMs(timeoutMs: number): void {
    if (typeof timeoutMs === "number" && Number.isFinite(timeoutMs) && timeoutMs > 0) {
      this.authTimeoutMs = timeoutMs;
    }
  }

  private cleanupActiveAuthAndListeners(isDeleting: boolean): void {
    this.pageAlive = false;
    if (isDeleting) {
      this.pageDeleted = true;
    }
    this.pageEpoch += 1;
    this.clearToast();
    removeSafeAreaListener(this.safeAreaCb);
    removeDarkModeListener(this.darkModeCb);
    if (this.activeAuthToken) {
      const tok = this.activeAuthToken;
      this.activeAuthToken = undefined;
      tok.cancel();
    }
    if (!isDeleting) {
      this.__authBusy.set(false);
    }
  }

  private cancelToastTimer(): void {
    if (this.toastTimer !== undefined) {
      clearTimeout(this.toastTimer);
      this.toastTimer = undefined;
    }
  }

  public clearToast(): void {
    this.cancelToastTimer();
    this.__toastVisible.set(false);
  }

  private showToast(msg: string): void {
    if (this.pageDeleted) return;
    this.__statusText.set(msg);
    if (msg.length === 0) {
      this.clearToast();
      return;
    }
    this.__toastVisible.set(true);
    this.cancelToastTimer();
    this.toastTimer = setTimeout(() => {
      this.toastTimer = undefined;
      if (!this.pageDeleted && this.pageAlive) {
        this.__toastVisible.set(false);
      }
    }, TOAST_DURATION_MS);
  }

  public switchTab(idx: number): void {
    if (this.pageDeleted) return;
    this.clearToast();
    this.__currentTab.set(idx);
  }

  public canSyncArkPosedScope(): boolean {
    if (String(this.__scopeLoadState.get()) === "load_failed") {
      return false;
    }
    const listLen = (this.__scopeList.get() as ScopeEntry[]).length;
    const editedCount = Object.keys(this.userEditedScopeEntries).length;
    return listLen > 0 || editedCount > 0;
  }

  aboutToAppear(): void {
    if (this.pageDeleted) return;
    this.pageAlive = true;
    this.pageEpoch += 1;
    if (this.safeAreaCb) {
      addSafeAreaListener(this.safeAreaCb);
    }
    if (this.darkModeCb) {
      addDarkModeListener(this.darkModeCb);
    }
    this.refreshStatus();
    const scopeOk = this.loadArkPosedScope();
    if (!scopeOk && this.scopeLoadState === "load_failed") {
      this.__scopeLoadErrorText.set(
        "ArkPosed 作用域加载失败（错误 " + String(this.scopeLoadErrorCode) + "），请先重新加载"
      );
    }
  }

  aboutToDisappear(): void {
    this.cleanupActiveAuthAndListeners(false);
  }

  aboutToBeDeleted(): void {
    this.cleanupActiveAuthAndListeners(true);
    for (let i = 0; i < this.obsList.length; ++i) {
      this.obsList[i].aboutToBeDeleted();
    }
    if (typeof SubscriberManager !== "undefined" && SubscriberManager.Get) {
      SubscriberManager.Get().delete(this.id__());
    }
    this.aboutToBeDeletedInternal();
  }

  rerender(): void {
    this.updateDirtyElements();
  }

  private markStatusQueryFailed(errCode: number, errDetail: string, msg?: string): void {
    if (this.pageDeleted) return;
    const nextState: StatusQueryState = this.hasValidSnapshot ? "stale" : "error";
    if (nextState === "error") {
      this.replaceProfiles([]);
      this.replaceModules([]);
    }
    this.__statusState.set(nextState);
    this.__statusErrorCode.set(errCode);
    this.__statusErrorDetail.set(errDetail);
    if (msg && msg.length > 0) {
      this.__queryErrorText.set(msg);
    } else if (nextState === "stale") {
      this.__queryErrorText.set(
        "状态查询失败（" + errorStageLabel(errDetail) + "，错误 " + String(errCode) + "），当前显示缓存快照"
      );
    } else {
      this.__queryErrorText.set("内核策略节点离线或未授权");
    }
  }

  public refreshAll(): void {
    this.refreshStatus();
    this.loadArkPosedScope();
  }

  public refreshStatus(_preserveStatusOnError: boolean = false): void {
    if (this.pageDeleted) return;
    try {
      if (!mgrNapi || typeof mgrNapi.getStatusJson !== "function") {
        this.__bridgeVer.set("unavailable");
        this.markStatusQueryFailed(
          -38,
          "bridge_unavailable",
          this.hasValidSnapshot ? "原生控制桥不可用（当前显示缓存快照）" : "原生控制桥不可用"
        );
        return;
      }
      const raw = String(mgrNapi.getStatusJson() || "");
      if (raw.length > 2) {
        const parsed = JSON.parse(raw) as Partial<StatusSnapshot>;
        if (parsed && typeof parsed === "object") {
          if (parsed.ok === false || parsed.status === "error") {
            const code = isFiniteNum(parsed.error_code) ? Number(parsed.error_code) : -5;
            const stage = (typeof parsed.error_stage === "string" && parsed.error_stage.length > 0)
              ? parsed.error_stage
              : "query_failed";
            if (parsed.mounts_available === false) {
              this.__mountsAvailable.set(false);
            }
            this.markStatusQueryFailed(code, stage);
            return;
          }
          const complete =
            isFiniteNum(parsed.abi_version) &&
            isFiniteNum(parsed.kmod_flags) &&
            isFiniteNum(parsed.active_profiles) &&
            isFiniteNum(parsed.active_mounts) &&
            typeof parsed.hdc_mode === "string" && parsed.hdc_mode.length > 0 &&
            isFiniteNum(parsed.hdc_remaining_ms) &&
            isFiniteNum(parsed.safe_mode) &&
            isFiniteNum(parsed.audit_count) &&
            parsed.mounts_available !== false;
          if (complete) {
            if (typeof mgrNapi.bridgeVersion === "string" && mgrNapi.bridgeVersion.length > 0) {
              this.__bridgeVer.set(mgrNapi.bridgeVersion);
            }
            this.__abiVersion.set(Number(parsed.abi_version));
            this.__kmodFlags.set(Number(parsed.kmod_flags));
            this.__activeProfiles.set(Number(parsed.active_profiles));
            this.__activeMounts.set(Number(parsed.active_mounts));
            this.__hdcMode.set(String(parsed.hdc_mode));
            this.__hdcRemainingMs.set(Number(parsed.hdc_remaining_ms));
            this.__safeMode.set(Number(parsed.safe_mode));
            this.__auditCount.set(Number(parsed.audit_count));
            const nextProfs = parsed.profiles !== undefined ? parseProfilesPayload(parsed.profiles) : null;
            this.replaceProfiles(nextProfs !== null ? nextProfs : []);
            const nextMods = parsed.modules !== undefined ? parseModulesPayload(parsed.modules) : null;
            this.replaceModules(nextMods !== null ? nextMods : []);
            this.hasValidSnapshot = true;
            this.__mountsAvailable.set(true);
            this.__statusState.set("ok");
            this.__statusErrorCode.set(0);
            this.__statusErrorDetail.set("");
            this.__queryErrorText.set("");
            return;
          }
          this.markStatusQueryFailed(-74, "incomplete_snapshot");
          return;
        }
      }
      this.markStatusQueryFailed(-5, "empty_response");
    } catch (_e) {
      this.markStatusQueryFailed(-5, "parse_error");
    }
  }

  public async switchHdcMode(mode: number, ttlSec: number, label: string): Promise<void> {
    if (!this.pageAlive || this.pageDeleted) return;
    if (this.__authBusy.get() || this.activeAuthToken !== undefined) return;
    if (mode !== 0) {
      const token = new AuthCancelToken();
      const reqEpoch = this.pageEpoch;
      const reqSeq = ++this.activeAuthSeq;
      let authStatus: AuthStatus = "canceled";
      this.activeAuthToken = token;
      this.__authBusy.set(true);
      let passed = false;
      try {
        passed = await BiometricGate.authenticateForPrivilegedAction(
          "确认开启 HDC 直通 Root（" + label + "）",
          {
            timeoutMs: this.authTimeoutMs,
            cancelToken: token,
            onStatus: (st: AuthStatus) => { authStatus = st; }
          }
        );
      } catch (_eAuth) {
        passed = false;
        authStatus = "error";
      }
      if (this.activeAuthToken === token) {
        this.activeAuthToken = undefined;
      }
      const stillValid = this.pageAlive && !this.pageDeleted &&
                         this.pageEpoch === reqEpoch && this.activeAuthSeq === reqSeq &&
                         !token.isCanceled();
      if (!stillValid) {
        return;
      }
      this.__authBusy.set(false);
      if (!passed) {
        this.showToast(authFailureMessage(authStatus));
        return;
      }
    }
    if (!this.pageAlive || this.pageDeleted) return;
    try {
      const rc = mgrNapi.setHdcMode(mode, ttlSec, 0);
      this.showToast(
        rc === 0 ? ("HDC 模式已更新：" + label) : ("HDC 模式切换失败：" + String(rc))
      );
    } catch (_eSet) {
      this.showToast("HDC 模式 IPC 调用失败");
    }
    this.refreshStatus(true);
  }

  public toggleProfileSuByKey(key: string): void {
    if (!this.pageAlive || this.pageDeleted) return;
    if (this.__authBusy.get() || this.activeAuthToken !== undefined) return;
    const next: AppProfileItem[] = [];
    let changed = false;
    for (let i = 0; i < this.profilesData.length; ++i) {
      const src = this.profilesData[i];
      if (profileStableKey(src) === key) {
        changed = true;
        next.push({
          uid: src.uid,
          bundleName: src.bundleName,
          allowSu: !Boolean(src.allowSu),
          unmountModules: src.unmountModules,
          capsHex: src.capsHex
        });
      } else {
        next.push(src);
      }
    }
    if (changed) {
      this.profilesData = next;
      this.__profilesList.set(next);
    }
  }

  public toggleProfileUmountByKey(key: string): void {
    if (!this.pageAlive || this.pageDeleted) return;
    if (this.__authBusy.get() || this.activeAuthToken !== undefined) return;
    const next: AppProfileItem[] = [];
    let changed = false;
    for (let i = 0; i < this.profilesData.length; ++i) {
      const src = this.profilesData[i];
      if (profileStableKey(src) === key) {
        changed = true;
        next.push({
          uid: src.uid,
          bundleName: src.bundleName,
          allowSu: src.allowSu,
          unmountModules: !Boolean(src.unmountModules),
          capsHex: src.capsHex
        });
      } else {
        next.push(src);
      }
    }
    if (changed) {
      this.profilesData = next;
      this.__profilesList.set(next);
    }
  }

  public async applyProfileByKey(key: string): Promise<void> {
    if (!this.pageAlive || this.pageDeleted) return;
    if (this.__authBusy.get() || this.activeAuthToken !== undefined) return;
    let item: AppProfileItem | null = null;
    for (let i = 0; i < this.profilesData.length; ++i) {
      if (profileStableKey(this.profilesData[i]) === key) {
        item = this.profilesData[i];
        break;
      }
    }
    if (!item) return;
    const allowSu = Boolean(item.allowSu);
    const unmountModules = Boolean(item.unmountModules);

    if (allowSu) {
      const token = new AuthCancelToken();
      const reqEpoch = this.pageEpoch;
      const reqSeq = ++this.activeAuthSeq;
      let authStatus: AuthStatus = "canceled";
      this.activeAuthToken = token;
      this.__authBusy.set(true);
      let passed = false;
      try {
        passed = await BiometricGate.authenticateForPrivilegedAction(
          "确认授权 SU：" + item.bundleName,
          {
            timeoutMs: this.authTimeoutMs,
            cancelToken: token,
            onStatus: (st: AuthStatus) => { authStatus = st; }
          }
        );
      } catch (_eAuth) {
        passed = false;
        authStatus = "error";
      }
      if (this.activeAuthToken === token) {
        this.activeAuthToken = undefined;
      }
      const stillValid = this.pageAlive && !this.pageDeleted &&
                         this.pageEpoch === reqEpoch && this.activeAuthSeq === reqSeq &&
                         !token.isCanceled();
      if (!stillValid) {
        return;
      }
      this.__authBusy.set(false);
      if (!passed) {
        this.showToast(authFailureMessage(authStatus));
        return;
      }
    }
    if (!this.pageAlive || this.pageDeleted) return;
    try {
      const rc = mgrNapi.upsertProfile(item.uid, item.bundleName, allowSu, unmountModules, item.capsHex);
      this.showToast(
        rc === 0 ? ("配置已更新：" + item.bundleName) : ("配置更新失败：" + String(rc))
      );
    } catch (_eProf) {
      this.showToast("配置 IPC 调用失败");
    }
    this.refreshStatus(true);
  }

  public toggleProfileSu(idx: number): void {
    if (idx < 0 || idx >= this.profilesData.length) return;
    this.toggleProfileSuByKey(profileStableKey(this.profilesData[idx]));
  }

  public toggleProfileUmount(idx: number): void {
    if (idx < 0 || idx >= this.profilesData.length) return;
    this.toggleProfileUmountByKey(profileStableKey(this.profilesData[idx]));
  }

  public async applyProfile(idx: number): Promise<void> {
    if (idx < 0 || idx >= this.profilesData.length) return;
    await this.applyProfileByKey(profileStableKey(this.profilesData[idx]));
  }

  public toggleModuleById(moduleId: string, nextState: boolean): void {
    if (this.pageDeleted) return;
    let found = false;
    for (let i = 0; i < this.modulesData.length; ++i) {
      if (this.modulesData[i].id === moduleId) {
        found = true;
        break;
      }
    }
    if (!found) return;
    try {
      const rc = mgrNapi.setModuleEnabled(moduleId, nextState);
      if (rc === 0) {
        const next: ModuleItem[] = [];
        for (let i = 0; i < this.modulesData.length; ++i) {
          const src = this.modulesData[i];
          next.push(src.id === moduleId ? { id: src.id, kind: src.kind, enabled: nextState } : src);
        }
        this.modulesData = next;
        this.__modulesList.set(next);
        this.showToast(
          "模块 " + moduleId + "：" + (nextState ? "已启用" : "已禁用（重启后生效）")
        );
      } else {
        this.showToast("模块切换失败：" + String(rc));
      }
    } catch (_eMod) {
      this.showToast("模块切换 IPC 调用失败");
    }
  }

  public toggleModule(idx: number, nextState: boolean): void {
    if (idx < 0 || idx >= this.modulesData.length) return;
    this.toggleModuleById(this.modulesData[idx].id, nextState);
  }

  private readPersistedScopeFromBridge(): PersistedScopeReadResult {
    try {
      if (!mgrNapi || typeof mgrNapi.getModuleScope !== "function") {
        /* Fail-closed: never overwrite persisted scope without loading real existing rules first */
        return { available: false, ok: false, exists: false, lines: [], errorCode: -38 };
      }
      const raw = String(mgrNapi.getModuleScope(ARKPOSED_SCOPE_MODULE_ID) || "");
      if (raw.length === 0) {
        return { available: true, ok: false, exists: false, lines: [], errorCode: -5 };
      }
      const parsed = JSON.parse(raw) as { ok?: boolean; exists?: boolean; error_code?: number; scope_text?: string };
      if (!parsed || typeof parsed !== "object" || parsed.ok !== true) {
        const code = (parsed && isFiniteNum(parsed.error_code)) ? Number(parsed.error_code) : -5;
        return { available: true, ok: false, exists: false, lines: [], errorCode: code };
      }
      if (!parsed.exists) {
        return { available: true, ok: true, exists: false, lines: [], errorCode: 0 };
      }
      const txt = typeof parsed.scope_text === "string" ? parsed.scope_text : "";
      const split = txt.split(/\r?\n/);
      const lines: string[] = [];
      for (let i = 0; i < split.length; ++i) {
        const trimmed = split[i].trim();
        if (trimmed.length > 0) {
          lines.push(trimmed);
        }
      }
      return { available: true, ok: true, exists: true, lines, errorCode: 0 };
    } catch (_eRead) {
      return { available: true, ok: false, exists: false, lines: [], errorCode: -5 };
    }
  }

  private countExtraPersistedRules(lines: string[]): number {
    const known: Record<string, boolean> = {};
    for (let i = 0; i < this.scopeData.length; ++i) {
      known[this.scopeData[i].bundleName] = true;
    }
    let extra = 0;
    for (let i = 0; i < lines.length; ++i) {
      const trimmed = lines[i].trim();
      if (trimmed.length === 0 || trimmed.startsWith("#")) continue;
      const bn = parseScopeRuleBundle(trimmed);
      if (bn === null || !known[bn]) {
        extra += 1;
      }
    }
    return extra;
  }

  public loadArkPosedScope(): boolean {
    if (this.pageDeleted) return false;
    const disk = this.readPersistedScopeFromBridge();
    if (!disk.ok) {
      this.scopeLoadState = "load_failed";
      this.scopeLoadErrorCode = disk.errorCode;
      this.__scopeLoadState.set("load_failed");
      this.__scopeLoadErrorCode.set(disk.errorCode);
      this.__scopeLoadErrorText.set(
        "ArkPosed 作用域加载失败（错误 " + String(disk.errorCode) + "），请先重新加载"
      );
      this.replaceScope([]);
      this.__extraScopeCount.set(0);
      return false;
    }
    this.scopeLoadErrorCode = 0;
    this.__scopeLoadErrorCode.set(0);
    this.__scopeLoadErrorText.set("");
    this.persistedScopeLines = disk.lines.slice();

    const enabledOnDisk: Record<string, boolean> = {};
    const orderedBundles: string[] = [];
    const seenBundles: Record<string, boolean> = {};

    if (disk.exists) {
      for (let i = 0; i < disk.lines.length; ++i) {
        const bn = parseScopeRuleBundle(disk.lines[i]);
        if (bn !== null && !isHardExcludedTarget(bn)) {
          enabledOnDisk[bn] = true;
          if (!seenBundles[bn]) {
            orderedBundles.push(bn);
            seenBundles[bn] = true;
          }
        }
      }
    }

    const editedKeys = Object.keys(this.userEditedScopeEntries);
    for (let e = 0; e < editedKeys.length; ++e) {
      const ebn = editedKeys[e];
      if (!isHardExcludedTarget(ebn) && !seenBundles[ebn]) {
        orderedBundles.push(ebn);
        seenBundles[ebn] = true;
      }
    }

    const nextScope: ScopeEntry[] = [];
    for (let j = 0; j < orderedBundles.length; ++j) {
      const bn = orderedBundles[j];
      const hasEdit = Object.prototype.hasOwnProperty.call(this.userEditedScopeEntries, bn);
      const eff = hasEdit
        ? (this.userEditedScopeEntries[bn] === "enable")
        : Boolean(enabledOnDisk[bn]);
      nextScope.push({ bundleName: bn, enabled: eff });
    }
    this.replaceScope(nextScope);
    this.__extraScopeCount.set(disk.exists ? this.countExtraPersistedRules(disk.lines) : 0);

    if (!disk.exists) {
      this.scopeLoadState = "absent";
      this.__scopeLoadState.set("absent");
      return true;
    }
    this.scopeLoadState = "loaded";
    this.__scopeLoadState.set("loaded");
    return true;
  }

  public toggleScopeEntryByBundle(bundleName: string): void {
    if (this.pageDeleted) return;
    if (isHardExcludedTarget(bundleName)) return;
    const next: ScopeEntry[] = [];
    let nextEnabled = false;
    let found = false;
    for (let i = 0; i < this.scopeData.length; ++i) {
      const src = this.scopeData[i];
      if (src.bundleName === bundleName) {
        found = true;
        nextEnabled = !Boolean(src.enabled);
        next.push({ bundleName: src.bundleName, enabled: nextEnabled });
      } else {
        next.push(src);
      }
    }
    if (!found) return;
    this.scopeData = next;
    this.__scopeList.set(next);
    this.userEditedScopeEntries[bundleName] = nextEnabled ? "enable" : "disable";
  }

  public toggleScopeEntry(idx: number): void {
    if (idx < 0 || idx >= this.scopeData.length) return;
    this.toggleScopeEntryByBundle(this.scopeData[idx].bundleName);
  }

  public setScopeEntryIntent(bundleName: string, enabled: boolean): boolean {
    if (this.pageDeleted) return false;
    const clean = bundleName.trim();
    if (clean.length === 0 || isHardExcludedTarget(clean)) {
      return false;
    }
    this.userEditedScopeEntries[clean] = enabled ? "enable" : "disable";
    const next: ScopeEntry[] = [];
    let updated = false;
    for (let i = 0; i < this.scopeData.length; ++i) {
      const src = this.scopeData[i];
      if (src.bundleName === clean) {
        next.push({ bundleName: clean, enabled: enabled });
        updated = true;
      } else {
        next.push(src);
      }
    }
    if (!updated) {
      next.push({ bundleName: clean, enabled: enabled });
    }
    this.scopeData = next;
    this.__scopeList.set(next);
    return true;
  }

  public syncArkPosedScope(): void {
    if (this.pageDeleted) return;
    if (!mgrNapi || typeof mgrNapi.mergeModuleScope !== "function") {
      this.showToast("ArkPosed 作用域控制桥不可用");
      return;
    }

    if (this.scopeLoadState === "load_failed") {
      const errMsg = "ArkPosed 作用域加载失败（错误 " + String(this.scopeLoadErrorCode) + "），请先重新加载";
      this.__scopeLoadErrorText.set(errMsg);
      this.showToast(errMsg);
      return;
    }

    const enableList: string[] = [];
    const disableList: string[] = [];
    const seenEnable: Record<string, boolean> = {};
    const seenDisable: Record<string, boolean> = {};

    /*
     * Submit strictly user-edited intent deltas in both 'loaded' and 'absent' states.
     * No built-in sample bundles exist, so concurrent scope.conf changes are never clobbered.
     */
    const editedKeys = Object.keys(this.userEditedScopeEntries);
    for (let i = 0; i < editedKeys.length; ++i) {
      const bn = editedKeys[i];
      const intent = this.userEditedScopeEntries[bn];
      if (intent === "enable") {
        if (!isHardExcludedTarget(bn) && !seenEnable[bn]) {
          enableList.push(bn);
          seenEnable[bn] = true;
        }
      } else if (intent === "disable" && !seenDisable[bn]) {
        disableList.push(bn);
        seenDisable[bn] = true;
      }
    }

    if (this.scopeLoadState === "absent") {
      if (enableList.length === 0) {
        this.showToast("作用域至少需保留 1 个非系统应用（或在模块页禁用）");
        return;
      }
    } else if (enableList.length === 0 && disableList.length === 0) {
      this.showToast("ArkPosed 作用域已是最新");
      return;
    }

    const enablePayload = enableList.length > 0 ? (enableList.join("\n") + "\n") : "";
    const disablePayload = disableList.length > 0 ? (disableList.join("\n") + "\n") : "";
    try {
      /*
       * Delegate read + differential merge + atomic commit into a single
       * flock-serialized native N-API transaction (spawnisk/scope.conf).
       */
      const rc = mgrNapi.mergeModuleScope(ARKPOSED_SCOPE_MODULE_ID, enablePayload, disablePayload);
      if (rc === 0) {
        this.userEditedScopeEntries = {};
        const reloaded = this.loadArkPosedScope();
        if (!reloaded) {
          this.showToast(
            "ArkPosed 作用域已保存，但重新加载失败（错误 " + String(this.scopeLoadErrorCode) + "）"
          );
          return;
        }
        let syncedPos = 0;
        for (let i = 0; i < this.persistedScopeLines.length; ++i) {
          if (isPositiveScopeLine(this.persistedScopeLines[i])) {
            syncedPos += 1;
          }
        }
        if (syncedPos === 0) {
          syncedPos = enableList.length;
        }
        this.showToast("ArkPosed 作用域已同步（" + String(syncedPos) + " 项）");
      } else {
        this.showToast("ArkPosed 作用域保存失败：" + String(rc));
      }
    } catch (_eScope) {
      this.showToast("ArkPosed 作用域 IPC 调用失败");
    }
  }

  public verifyPackageIntegrity(
    hapPath: string,
    rootCaPath: string,
    requireRootCa: boolean,
    nowEpoch: number
  ): string {
    try {
      if (mgrNapi && typeof mgrNapi.verifyHap === "function") {
        return String(mgrNapi.verifyHap(hapPath, rootCaPath, requireRootCa, nowEpoch) || "{\"ok\":false}");
      }
    } catch (_eVer) {
    }
    return "{\"ok\":false}";
  }

  private renderPillButton(
    labelGetter: () => string,
    bgGetter: () => string,
    fgGetter: () => string,
    onClick: () => void,
    useWeight: boolean,
    minW: number = 0,
    padH: number = 6,
    fullWidth: boolean = false,
    enabledGetter?: () => boolean
  ): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Button.createWithChild({ type: ButtonType.Normal });
      if (fullWidth) {
        Button.width("100%");
      } else if (useWeight) {
        Button.layoutWeight(1);
      } else {
        Button.flexShrink(0);
      }
      if (minW > 0) {
        Button.constraintSize({ minWidth: minW });
      }
      Button.height(34);
      Button.padding({ left: padH, right: padH, top: 0, bottom: 0 });
      Button.backgroundColor(bgGetter());
      Button.borderRadius(17);
      if (enabledGetter) {
        Button.enabled(enabledGetter());
        Button.opacity(enabledGetter() ? 1.0 : 0.38);
      }
      Button.onClick(() => {
        if (enabledGetter && !enabledGetter()) {
          return;
        }
        onClick();
      });
    }, Button);
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(labelGetter());
      Text.fontSize(12);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(fgGetter());
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.maxFontScale(1.15);
    }, Text);
    Text.pop();
    Button.pop();
  }

  private renderSymbolIcon(
    symbolIdFn: () => number,
    sizeVp: number,
    colorFn: () => string
  ): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      SymbolGlyph.create(omnisuSysSymbol(symbolIdFn()));
      SymbolGlyph.fontSize(sizeVp);
      SymbolGlyph.fontColor([colorFn()]);
      if (typeof SymbolGlyph.draggable === "function") {
        SymbolGlyph.draggable(false);
      }
      if (typeof SymbolGlyph.maxFontScale === "function") {
        SymbolGlyph.maxFontScale(1.0);
      }
      if (typeof SymbolGlyph.flexShrink === "function") {
        SymbolGlyph.flexShrink(0);
      }
    }, SymbolGlyph);
    /* Leaf component in .130 SP10 ArkUI: intentionally NO SymbolGlyph.pop() */
  }

  private renderRowDivider(indentLeft: number = 0): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Divider.create();
      if (typeof Divider.vertical === "function") {
        Divider.vertical(false);
      }
      Divider.strokeWidth(0.5);
      Divider.color(this.pal().divider);
      Divider.margin({ left: indentLeft, right: 0 });
    }, Divider);
    /* Leaf component in .130 SP10 ArkUI: intentionally NO Divider.pop() */
  }

  private renderIconCircleButton(
    symbolIdFn: () => number,
    labelFn: () => string,
    onClick: () => void
  ): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Button.createWithChild({ type: ButtonType.Normal });
      Button.width(40);
      Button.height(40);
      Button.padding(0);
      Button.flexShrink(0);
      Button.backgroundColor(this.pal().surfaceBg);
      Button.borderRadius(20);
      if (typeof Button.accessibilityText === "function") {
        Button.accessibilityText(labelFn());
      }
      Button.onClick(() => { onClick(); });
    }, Button);
    this.renderSymbolIcon(symbolIdFn, 20, () => this.pal().textPrimary);
    Button.pop();
  }

  private renderTextLinkButton(
    labelFn: () => string,
    colorFn: () => string,
    onClick: () => void
  ): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Button.createWithChild({ type: ButtonType.Normal });
      Button.flexShrink(0);
      Button.height(32);
      Button.padding({ left: 10, right: 10, top: 0, bottom: 0 });
      Button.backgroundColor("#00000000");
      Button.borderRadius(10);
      Button.onClick(() => { onClick(); });
    }, Button);
    this.observeComponentCreation2((_tlId: number, _tlInit: boolean) => {
      Text.create(labelFn());
      Text.fontSize(13);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(colorFn());
      Text.maxLines(1);
      Text.maxFontScale(1.15);
    }, Text);
    Text.pop();
    Button.pop();
  }

  private renderTabHeaderCard(title: string, subtitle: string): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 4 });
      Column.width("100%");
      Column.padding({ left: 4, right: 4, top: 2, bottom: 2 });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(title);
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
      Text.maxFontScale(1.2);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(subtitle);
      Text.fontSize(12);
      Text.fontColor(this.pal().textSecondary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    Column.pop();
  }

  private renderMetricTile(
    label: string,
    valueGetter: () => string,
    colorGetter: () => string
  ): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 4 });
      Column.layoutWeight(1);
      Column.padding({ left: 12, right: 12, top: 10, bottom: 10 });
      Column.backgroundColor(this.pal().surfaceBg);
      Column.borderRadius(14);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(label);
      Text.fontSize(12);
      Text.fontColor(this.pal().textMuted);
      Text.maxLines(1);
      Text.maxFontScale(1.15);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(valueGetter());
      Text.fontSize(22);
      Text.fontWeight(600);
      if (typeof Text.fontFeature === "function") {
        Text.fontFeature("\"tnum\" 1");
      }
      Text.fontColor(colorGetter());
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.maxFontScale(1.15);
    }, Text);
    Text.pop();

    Column.pop();
  }

  private renderSegmentedHdcControl(): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Row.create({ space: 3 });
      Row.width("100%");
      Row.height(40);
      Row.padding(3);
      Row.backgroundColor(this.pal().surfaceBg);
      Row.borderRadius(12);
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    for (let m = 0; m < HDC_MODE_ITEMS.length; ++m) {
      const spec = HDC_MODE_ITEMS[m];
      const matchName = spec.mode === 0 ? "off" : (spec.mode === 1 ? "ttl" : (spec.mode === 2 ? "boot" : "permanent"));
      this.observeComponentCreation2((_sbId: number, _sbInit: boolean) => {
        const isCur = String(this.__statusState.get()) !== "error" &&
                      String(this.__hdcMode.get()) === matchName;
        const segBg = !isCur
          ? "#00000000"
          : (spec.mode === 3
            ? this.pal().permActiveBg
            : (spec.mode === 0 ? this.pal().cardBg : this.pal().accent));
        Button.createWithChild({ type: ButtonType.Normal });
        Button.layoutWeight(1);
        Button.height(34);
        Button.padding({ left: 2, right: 2, top: 0, bottom: 0 });
        Button.backgroundColor(segBg);
        Button.borderRadius(9);
        Button.onClick(() => { this.switchHdcMode(spec.mode, spec.ttlSec, spec.label); });
      }, Button);
      this.observeComponentCreation2((_stId: number, _stInit: boolean) => {
        const isCur = String(this.__statusState.get()) !== "error" &&
                      String(this.__hdcMode.get()) === matchName;
        const segFg = !isCur
          ? this.pal().textSecondary
          : (spec.mode === 3
            ? this.pal().permActiveFg
            : (spec.mode === 0 ? this.pal().textPrimary : "#FFFFFF"));
        Text.create(spec.shortLabel);
        Text.fontSize(12);
        Text.fontWeight(isCur ? FontWeight.Medium : FontWeight.Normal);
        Text.fontColor(segFg);
        Text.maxLines(1);
        Text.textOverflow({ overflow: TextOverflow.Ellipsis });
        Text.maxFontScale(1.15);
      }, Text);
      Text.pop();
      Button.pop();
    }

    Row.pop();
  }

  private renderDiagnosticBody(
    titleFn: () => string,
    reasonFn: () => string,
    pathFn: () => string,
    detailFn: () => string,
    retryLabelFn: () => string,
    onRetry: () => void
  ): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.alignItems(VerticalAlign.Center);
    }, Row);
    this.renderSymbolIcon(
      () => OMNISU_SYMBOL.exclamationmark_triangle_fill,
      18,
      () => this.pal().danger
    );
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(titleFn());
      Text.layoutWeight(1);
      Text.fontSize(14);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(this.pal().danger);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();
    Row.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(reasonFn());
      Text.fontSize(12);
      Text.fontColor(this.pal().textSecondary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(pathFn());
      Text.fontSize(12);
      Text.fontColor(this.pal().textPrimary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(detailFn());
      Text.fontSize(12);
      Text.fontColor(this.pal().textMuted);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.renderTextLinkButton(retryLabelFn, () => this.pal().accent, onRetry);
  }

  private renderDiagnosticCard(
    titleFn: () => string,
    reasonFn: () => string,
    pathFn: () => string,
    detailFn: () => string,
    retryLabelFn: () => string,
    onRetry: () => void
  ): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor(this.pal().dangerSoft);
      Column.borderRadius(20);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.renderDiagnosticBody(titleFn, reasonFn, pathFn, detailFn, retryLabelFn, onRetry);

    Column.pop();
  }

  private renderEmptyStateInline(
    symbolId: number,
    titleFn: () => string,
    descFn: () => string,
    actionLabel: string,
    onAction: () => void
  ): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 6 });
      Column.width("100%");
      Column.padding({ left: 12, right: 12, top: 20, bottom: 16 });
      Column.alignItems(HorizontalAlign.Center);
    }, Column);

    this.renderSymbolIcon(() => symbolId, 28, () => this.pal().textMuted);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(titleFn());
      Text.fontSize(14);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(this.pal().textPrimary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(descFn());
      Text.fontSize(12);
      Text.fontColor(this.pal().textMuted);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.renderTextLinkButton(() => actionLabel, () => this.pal().accent, onAction);

    Column.pop();
  }

  private renderEmptyStateCard(
    symbolId: number,
    titleFn: () => string,
    descFn: () => string,
    showRetry: boolean
  ): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 6 });
      Column.width("100%");
      Column.padding({ left: 16, right: 16, top: 24, bottom: 20 });
      Column.backgroundColor(this.pal().cardBg);
      Column.borderRadius(20);
      Column.alignItems(HorizontalAlign.Center);
    }, Column);

    this.renderSymbolIcon(() => symbolId, 28, () => this.pal().textMuted);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(titleFn());
      Text.fontSize(14);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(this.pal().textPrimary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(descFn());
      Text.fontSize(12);
      Text.fontColor(this.pal().textMuted);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    if (showRetry) {
      this.renderTextLinkButton(() => "刷新状态", () => this.pal().accent, () => { this.refreshAll(); });
    }

    Column.pop();
  }

  private renderNavTab(idx: number, iconKind: string, title: string): void {
    const isSel = (): boolean => this.__currentTab.get() === idx;

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Button.createWithChild({ type: ButtonType.Normal });
      Button.layoutWeight(1);
      Button.height(52);
      Button.padding({ left: 2, right: 2, top: 4, bottom: 4 });
      Button.backgroundColor("#00000000");
      Button.borderRadius(0);
      Button.onClick(() => {
        this.switchTab(idx);
      });
    }, Button);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 3 });
      Column.width("100%");
      Column.alignItems(HorizontalAlign.Center);
    }, Column);

    this.renderSymbolIcon(
      () => navSymbolId(iconKind, isSel()),
      22,
      () => (isSel() ? this.pal().accent : this.pal().textMuted)
    );

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(title);
      Text.fontSize(11);
      Text.fontWeight(isSel() ? FontWeight.Medium : FontWeight.Normal);
      Text.fontColor(isSel() ? this.pal().accent : this.pal().textSecondary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.maxFontScale(1.15);
    }, Text);
    Text.pop();

    Column.pop();
    Button.pop();
  }

  private renderKernelDiagnosticBranch(): void {
    this.renderDiagnosticCard(
      () => "内核模块未加载或控制通道不可达",
      () => "当前无法连接 OmniSU 内核策略节点，已隐藏所有演示占位数据。请确认内核模块已加载后重试。",
      () => ("模块路径：" + OMNISU_KMOD_PATH),
      () => (
        "桥接状态：" + this.bridgeDisplayText() +
        "（错误 " + String(this.__statusErrorCode.get()) +
        "，" + errorStageLabel(String(this.__statusErrorDetail.get())) + "）"
      ),
      () => "重新检测",
      () => { this.refreshAll(); }
    );
  }

  private renderOverviewTab(): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 12 });
      Column.width("100%");
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(this.__currentTab.get() === 0 ? Visibility.Visible : Visibility.None);
    }, Column);

    /* Kernel Governance Hero Card (Borderless, Elevation via Luminance) */
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 12 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor(this.pal().cardBg);
      Column.borderRadius(20);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create("OmniSU 内核治理");
      Text.layoutWeight(1);
      Text.flexShrink(1);
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.maxFontScale(1.2);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      const st = String(this.__statusState.get());
      const badgeBg = st === "ok"
        ? this.pal().successSoft
        : (st === "stale" ? this.pal().warnSoft : this.pal().dangerSoft);
      Column.create();
      Column.padding({ left: 10, right: 10, top: 4, bottom: 4 });
      Column.backgroundColor(badgeBg);
      Column.borderRadius(12);
    }, Column);
    this.observeComponentCreation2((_btId: number, _btInit: boolean) => {
      const st = String(this.__statusState.get());
      const badgeLabel = st === "ok" ? "已连接" : (st === "stale" ? "缓存数据" : "不可用");
      const badgeFg = st === "ok"
        ? this.pal().success
        : (st === "stale" ? this.pal().warn : this.pal().danger);
      Text.create(badgeLabel);
      Text.fontSize(11);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(badgeFg);
      Text.maxLines(1);
    }, Text);
    Text.pop();
    Column.pop();

    Row.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      const st = String(this.__statusState.get());
      const errCode = Number(this.__statusErrorCode.get());
      const errDetail = errorStageLabel(String(this.__statusErrorDetail.get()));
      const stateMsg = st === "ok"
        ? "内核策略通道运行正常"
        : (st === "stale"
          ? ("状态查询异常（错误 " + String(errCode) + "，" + errDetail + "），当前显示缓存快照")
          : ("状态：不可用（错误 " + String(errCode) + "，" + errDetail + "）"));
      Text.create(stateMsg);
      Text.fontSize(12);
      Text.fontColor(
        st === "ok" ? this.pal().textSecondary : (st === "stale" ? this.pal().warn : this.pal().danger)
      );
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    /* 2x2 Readable Status Grid (no raw bitmasks or 0/1 flags) */
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Row.create({ space: 8 });
      Row.width("100%");
    }, Row);

    this.renderMetricTile(
      "应用授权",
      () => (String(this.__statusState.get()) === "error"
        ? "不可用"
        : (String(this.__activeProfiles.get()) + " 项")),
      () => (String(this.__statusState.get()) === "error" ? this.pal().danger : this.pal().textPrimary)
    );

    this.renderMetricTile(
      "模块挂载",
      () => ((String(this.__statusState.get()) === "error" || !Boolean(this.__mountsAvailable.get()))
        ? "不可用"
        : (String(this.__activeMounts.get()) + " 处")),
      () => ((String(this.__statusState.get()) === "error" || !Boolean(this.__mountsAvailable.get()))
        ? this.pal().danger
        : this.pal().textPrimary)
    );

    Row.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Row.create({ space: 8 });
      Row.width("100%");
    }, Row);

    this.renderMetricTile(
      "安全模式",
      () => (String(this.__statusState.get()) === "error"
        ? "不可用"
        : (Number(this.__safeMode.get()) > 0 ? "开启" : "关闭")),
      () => (String(this.__statusState.get()) === "error"
        ? this.pal().danger
        : (Number(this.__safeMode.get()) > 0 ? this.pal().warn : this.pal().success))
    );

    this.renderMetricTile(
      "审计记录",
      () => (String(this.__statusState.get()) === "error"
        ? "不可用"
        : (String(this.__auditCount.get()) + " 条")),
      () => (String(this.__statusState.get()) === "error" ? this.pal().danger : this.pal().textPrimary)
    );

    Row.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      const st = String(this.__statusState.get());
      const mode = String(this.__hdcMode.get());
      const remSuffix = formatHdcRemainingSuffix(mode, Number(this.__hdcRemainingMs.get()));
      const hdcLine = st === "error"
        ? "HDC 直通 Root：不可用"
        : ("HDC 直通 Root：" + hdcModeLabel(mode) +
           remSuffix +
           (st === "stale" ? " [缓存]" : ""));
      Text.create(hdcLine);
      Text.fontSize(13);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(
        st === "error"
          ? this.pal().danger
          : (st === "stale"
            ? this.pal().warn
            : (mode === "off" ? this.pal().success : this.pal().warn))
      );
    }, Text);
    Text.pop();

    Column.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      If.create();
      if (String(this.__statusState.get()) === "error") {
        this.ifElseBranchUpdateFunction(0, () => {
          this.renderKernelDiagnosticBranch();
        });
      } else {
        this.ifElseBranchUpdateFunction(1, () => {});
      }
    }, If);
    If.pop();

    /* 4-Mode HDC Direct Root Control Card (Segmented Control, ATL3 Protected) */
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor(this.pal().cardBg);
      Column.borderRadius(20);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create("HDC 直通 Root 控制");
      Text.fontSize(15);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create("开启非关闭档位需通过硬件指纹或锁屏密码（ATL3）鉴权，未设置锁屏密码时无法开启。");
      Text.fontSize(12);
      Text.fontColor(this.pal().textSecondary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.renderSegmentedHdcControl();

    Column.pop();

    /* Collapsible Technical Details Card (keeps debug masks off the default overview) */
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor(this.pal().cardBg);
      Column.borderRadius(20);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create("技术信息");
      Text.layoutWeight(1);
      Text.fontSize(14);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(this.pal().textPrimary);
    }, Text);
    Text.pop();

    this.renderTextLinkButton(
      () => (Boolean(this.__techExpanded.get()) ? "收起" : "展开"),
      () => this.pal().accent,
      () => { this.__techExpanded.set(!Boolean(this.__techExpanded.get())); }
    );

    Row.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      If.create();
      if (Boolean(this.__techExpanded.get())) {
        this.ifElseBranchUpdateFunction(0, () => {
          this.observeComponentCreation2((_dId: number, _dInit: boolean) => {
            Column.create({ space: 4 });
            Column.width("100%");
            Column.alignItems(HorizontalAlign.Start);
          }, Column);

          this.observeComponentCreation2((_t1: number, _t1Init: boolean) => {
            const st = String(this.__statusState.get());
            const bDisp = this.bridgeDisplayText();
            const line = st === "error"
              ? ("ABI 版本：不可用｜内核标志：不可用｜控制桥：" + bDisp + " [不可用]")
              : ("ABI 版本：v" + String(this.__abiVersion.get()) +
                 "｜内核标志：0x" + Number(this.__kmodFlags.get()).toString(16) +
                 "｜控制桥：" + bDisp + (st === "stale" ? " [缓存]" : ""));
            Text.create(line);
            Text.fontSize(12);
            Text.fontColor(this.pal().textSecondary);
            Text.wordBreak(WordBreak.BREAK_WORD);
          }, Text);
          Text.pop();

          this.observeComponentCreation2((_t2: number, _t2Init: boolean) => {
            Text.create("模块路径：" + OMNISU_KMOD_PATH);
            Text.fontSize(12);
            Text.fontColor(this.pal().textMuted);
            Text.wordBreak(WordBreak.BREAK_WORD);
          }, Text);
          Text.pop();

          Column.pop();
        });
      } else {
        this.ifElseBranchUpdateFunction(1, () => {});
      }
    }, If);
    If.pop();

    Column.pop();
    Column.pop();
  }

  private renderProfilesTab(): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(this.__currentTab.get() === 1 ? Visibility.Visible : Visibility.None);
    }, Column);

    this.renderTabHeaderCard(
      "应用权限配置",
      "管理单个应用的 SU 提权与无痕模块隔离策略。"
    );

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      If.create();
      if (String(this.__statusState.get()) === "error") {
        this.ifElseBranchUpdateFunction(0, () => {
          this.renderDiagnosticCard(
            () => "无法读取应用权限配置",
            () => "OmniSU 内核模块未加载或控制节点不可达，不会显示任何占位应用列表。",
            () => ("模块路径：" + OMNISU_KMOD_PATH),
            () => (
              "桥接状态：" + this.bridgeDisplayText() +
              "（错误 " + String(this.__statusErrorCode.get()) +
              "，" + errorStageLabel(String(this.__statusErrorDetail.get())) + "）"
            ),
            () => "重新检测",
            () => { this.refreshAll(); }
          );
        });
      } else if ((this.__profilesList.get() as AppProfileItem[]).length === 0) {
        this.ifElseBranchUpdateFunction(1, () => {
          this.observeComponentCreation2((_ecId: number, _ecInit: boolean) => {
            Column.create({ space: 6 });
            Column.width("100%");
            Column.padding({ left: 16, right: 16, top: 24, bottom: 16 });
            Column.backgroundColor(this.pal().cardBg);
            Column.borderRadius(20);
            Column.alignItems(HorizontalAlign.Center);
          }, Column);

          this.renderSymbolIcon(() => OMNISU_SYMBOL.key_shield, 28, () => this.pal().textMuted);

          this.observeComponentCreation2((_etId: number, _etInit: boolean) => {
            const cnt = Number(this.__activeProfiles.get());
            Text.create(cnt > 0 ? ("已登记 " + String(cnt) + " 条授权配置") : "暂无应用授权配置");
            Text.fontSize(14);
            Text.fontWeight(FontWeight.Medium);
            Text.fontColor(this.pal().textPrimary);
            Text.wordBreak(WordBreak.BREAK_WORD);
          }, Text);
          Text.pop();

          this.observeComponentCreation2((_edId: number, _edInit: boolean) => {
            const cnt = Number(this.__activeProfiles.get());
            Text.create(
              cnt > 0
                ? "内核中已存在授权规则，当前控制桥尚未同步明细列表。"
                : "当前内核中尚未配置任何应用授权条目。"
            );
            Text.fontSize(12);
            Text.fontColor(this.pal().textMuted);
            Text.wordBreak(WordBreak.BREAK_WORD);
          }, Text);
          Text.pop();

          this.observeComponentCreation2((_arId: number, _arInit: boolean) => {
            Row.create({ space: 12 });
            Row.justifyContent(FlexAlign.Center);
          }, Row);

          this.renderTextLinkButton(() => "重新检测", () => this.pal().accent, () => { this.refreshAll(); });
          this.renderTextLinkButton(
            () => (Boolean(this.__profileHintExpanded.get()) ? "收起提示" : "排查提示"),
            () => this.pal().textSecondary,
            () => { this.__profileHintExpanded.set(!Boolean(this.__profileHintExpanded.get())); }
          );

          Row.pop();

          this.observeComponentCreation2((_hiIf: number, _hiInit: boolean) => {
            If.create();
            if (Boolean(this.__profileHintExpanded.get())) {
              this.ifElseBranchUpdateFunction(0, () => {
                this.observeComponentCreation2((_htId: number, _htInit: boolean) => {
                  Text.create("进阶排查：可通过命令行 omnisu profile get --uid <UID> 按 UID 查询单条规则。");
                  Text.fontSize(11.5);
                  Text.fontColor(this.pal().textMuted);
                  Text.wordBreak(WordBreak.BREAK_WORD);
                }, Text);
                Text.pop();
              });
            } else {
              this.ifElseBranchUpdateFunction(1, () => {});
            }
          }, If);
          If.pop();

          Column.pop();
        });
      } else {
        this.ifElseBranchUpdateFunction(2, () => {
          this.observeComponentCreation2((feElmtId: number, _feInit: boolean) => {
            ForEach.create();
            const forEachItemGenFunction = (item: AppProfileItem) => {
              const pKey = profileStableKey(item);
              this.observeComponentCreation2((_cId: number, _cInit: boolean) => {
                Column.create({ space: 8 });
                Column.width("100%");
                Column.padding(16);
                Column.backgroundColor(this.pal().cardBg);
                Column.borderRadius(20);
                Column.alignItems(HorizontalAlign.Start);
              }, Column);

              this.observeComponentCreation2((_tId: number, _tInit: boolean) => {
                const cur = this.findProfileByKey(pKey);
                Text.create(cur ? cur.bundleName : "");
                Text.width("100%");
                Text.fontSize(14);
                Text.fontWeight(FontWeight.Medium);
                Text.fontColor(this.pal().textPrimary);
                Text.maxLines(1);
                Text.textOverflow({ overflow: TextOverflow.Ellipsis });
                Text.wordBreak(WordBreak.NORMAL);
              }, Text);
              Text.pop();

              this.observeComponentCreation2((_mId: number, _mInit: boolean) => {
                const cur = this.findProfileByKey(pKey);
                const meta = cur
                  ? ("UID " + String(cur.uid) +
                     "｜SU：" + (cur.allowSu ? "开启" : "关闭") +
                     "｜模块隔离：" + (cur.unmountModules ? "开启" : "关闭"))
                  : "";
                Text.create(meta);
                Text.fontSize(12);
                Text.fontColor(this.pal().textSecondary);
                Text.wordBreak(WordBreak.BREAK_WORD);
              }, Text);
              Text.pop();

              this.observeComponentCreation2((_rId: number, _rInit: boolean) => {
                Row.create({ space: 5 });
                Row.width("100%");
              }, Row);

              this.renderPillButton(
                () => {
                  const cur = this.findProfileByKey(pKey);
                  return (cur && cur.allowSu) ? "SU：开启" : "SU：关闭";
                },
                () => {
                  const cur = this.findProfileByKey(pKey);
                  return (cur && cur.allowSu) ? this.pal().dangerSoft : this.pal().pillInactiveBg;
                },
                () => {
                  const cur = this.findProfileByKey(pKey);
                  return (cur && cur.allowSu) ? this.pal().danger : this.pal().textSecondary;
                },
                () => { this.toggleProfileSuByKey(pKey); },
                true,
                0,
                4
              );

              this.renderPillButton(
                () => {
                  const cur = this.findProfileByKey(pKey);
                  return (cur && cur.unmountModules) ? "隔离：开启" : "隔离：关闭";
                },
                () => {
                  const cur = this.findProfileByKey(pKey);
                  return (cur && cur.unmountModules) ? this.pal().accentSoft : this.pal().pillInactiveBg;
                },
                () => {
                  const cur = this.findProfileByKey(pKey);
                  return (cur && cur.unmountModules) ? this.pal().accent : this.pal().textSecondary;
                },
                () => { this.toggleProfileUmountByKey(pKey); },
                true,
                0,
                4
              );

              this.renderPillButton(
                () => "应用",
                () => this.pal().accent,
                () => "#FFFFFF",
                () => { this.applyProfileByKey(pKey); },
                false,
                56,
                8
              );

              Row.pop();
              Column.pop();
            };
            this.forEachUpdateFunction(
              feElmtId,
              this.__profilesList.get(),
              forEachItemGenFunction,
              (item: AppProfileItem) => profileStableKey(item),
              false,
              false
            );
          }, ForEach);
          ForEach.pop();
        });
      }
    }, If);
    If.pop();

    Column.pop();
  }

  private renderModulesTab(): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(this.__currentTab.get() === 2 ? Visibility.Visible : Visibility.None);
    }, Column);

    this.renderTabHeaderCard(
      "无痕模块管理",
      "启用或禁用系统无痕挂载模块，变更在重启后生效。"
    );

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      If.create();
      if (String(this.__statusState.get()) === "error") {
        this.ifElseBranchUpdateFunction(0, () => {
          this.renderDiagnosticCard(
            () => "无法读取无痕模块列表",
            () => "OmniSU 内核模块未加载或控制节点不可达，不会显示任何占位模块条目。",
            () => ("模块路径：" + OMNISU_KMOD_PATH),
            () => (
              "桥接状态：" + this.bridgeDisplayText() +
              "（错误 " + String(this.__statusErrorCode.get()) +
              "，" + errorStageLabel(String(this.__statusErrorDetail.get())) + "）"
            ),
            () => "重新检测",
            () => { this.refreshAll(); }
          );
        });
      } else if ((this.__modulesList.get() as ModuleItem[]).length === 0) {
        this.ifElseBranchUpdateFunction(1, () => {
          this.renderEmptyStateCard(
            OMNISU_SYMBOL.square_stack_3d,
            () => "暂无可显示的模块",
            () => {
              const mCnt = Boolean(this.__mountsAvailable.get()) ? Number(this.__activeMounts.get()) : 0;
              return mCnt > 0
                ? ("内核报告存在 " + String(mCnt) + " 处活跃挂载，当前控制桥未返回模块明细列表。")
                : "当前未检测到已安装的无痕模块。";
            },
            true
          );
        });
      } else {
        this.ifElseBranchUpdateFunction(2, () => {
          this.observeComponentCreation2((feElmtId: number, _feInit: boolean) => {
            ForEach.create();
            const forEachItemGenFunction = (mod: ModuleItem) => {
              const modId = mod.id;
              this.observeComponentCreation2((_rId: number, _rInit: boolean) => {
                Row.create({ space: 10 });
                Row.width("100%");
                Row.padding(16);
                Row.backgroundColor(this.pal().cardBg);
                Row.borderRadius(20);
                Row.alignItems(VerticalAlign.Center);
              }, Row);

              this.observeComponentCreation2((_cId: number, _cInit: boolean) => {
                Column.create({ space: 4 });
                Column.layoutWeight(1);
                Column.flexShrink(1);
                Column.constraintSize({ minWidth: 0 });
                Column.alignItems(HorizontalAlign.Start);
              }, Column);

              this.observeComponentCreation2((_tId: number, _tInit: boolean) => {
                const cur = this.findModuleById(modId);
                Text.create(cur ? cur.id : "");
                Text.width("100%");
                Text.fontSize(14);
                Text.fontWeight(FontWeight.Medium);
                Text.fontColor(this.pal().textPrimary);
                Text.maxLines(1);
                Text.textOverflow({ overflow: TextOverflow.Ellipsis });
                Text.wordBreak(WordBreak.NORMAL);
              }, Text);
              Text.pop();

              this.observeComponentCreation2((_kId: number, _kInit: boolean) => {
                const cur = this.findModuleById(modId);
                Text.create(cur ? cur.kind : "");
                Text.fontSize(12);
                Text.fontColor(this.pal().textSecondary);
                Text.maxLines(1);
                Text.textOverflow({ overflow: TextOverflow.Ellipsis });
              }, Text);
              Text.pop();

              Column.pop();

              this.renderPillButton(
                () => {
                  const cur = this.findModuleById(modId);
                  return (cur && cur.enabled) ? "已启用" : "已禁用";
                },
                () => {
                  const cur = this.findModuleById(modId);
                  return (cur && cur.enabled) ? this.pal().success : this.pal().pillInactiveBg;
                },
                () => {
                  const cur = this.findModuleById(modId);
                  return (cur && cur.enabled) ? "#FFFFFF" : this.pal().textSecondary;
                },
                () => {
                  const cur = this.findModuleById(modId);
                  if (cur) {
                    this.toggleModuleById(modId, !Boolean(cur.enabled));
                  }
                },
                false,
                72
              );

              Row.pop();
            };
            this.forEachUpdateFunction(
              feElmtId,
              this.__modulesList.get(),
              forEachItemGenFunction,
              (mod: ModuleItem) => mod.id,
              false,
              false
            );
          }, ForEach);
          ForEach.pop();
        });
      }
    }, If);
    If.pop();

    Column.pop();
  }

  private renderArkPosedTab(): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.alignItems(HorizontalAlign.Start);
      Column.visibility(this.__currentTab.get() === 3 ? Visibility.Visible : Visibility.None);
    }, Column);

    /* Always show kernel offline diagnostic & retry card when kmod is offline, even if scope.conf is ENOENT. */
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      If.create();
      if (String(this.__statusState.get()) === "error") {
        this.ifElseBranchUpdateFunction(0, () => {
          this.renderKernelDiagnosticBranch();
        });
      } else {
        this.ifElseBranchUpdateFunction(1, () => {});
      }
    }, If);
    If.pop();

    this.renderTabHeaderCard(
      "ArkPosed 作用域隔离",
      "核心系统服务（init、samgr、accesstoken_service、storage_daemon）已硬性排除。"
    );

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding(16);
      Column.backgroundColor(this.pal().cardBg);
      Column.borderRadius(20);
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      const extraCnt = Number(this.__extraScopeCount.get());
      Text.create(
        extraCnt > 0
          ? ("已保留外部持久化规则：" + String(extraCnt) + " 条（差量合并生效中）")
          : "差量合并会自动保留当前列表之外的已有规则。"
      );
      Text.fontSize(12);
      Text.fontColor(this.pal().textMuted);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      const sErr = String(this.__scopeLoadErrorText.get());
      Text.create(sErr);
      Text.width("100%");
      Text.fontSize(12);
      Text.fontColor(this.pal().danger);
      Text.wordBreak(WordBreak.BREAK_WORD);
      Text.visibility(sErr.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      If.create();
      if (String(this.__scopeLoadState.get()) === "load_failed" &&
          (this.__scopeList.get() as ScopeEntry[]).length === 0) {
        this.ifElseBranchUpdateFunction(0, () => {
          this.renderDiagnosticBody(
            () => "未能读取 ArkPosed 作用域配置",
            () => "无法访问作用域规则文件，不会显示任何占位应用。",
            () => ("规则文件：" + ARKPOSED_SCOPE_CONF_PATH),
            () => (
              "桥接状态：" + this.bridgeDisplayText() +
              "（错误 " + String(this.__scopeLoadErrorCode.get()) +
              "，" + errorStageLabel("load_scope") + "）"
            ),
            () => "重新加载",
            () => { this.refreshAll(); }
          );
        });
      } else if ((this.__scopeList.get() as ScopeEntry[]).length === 0) {
        this.ifElseBranchUpdateFunction(1, () => {
          this.renderEmptyStateInline(
            OMNISU_SYMBOL.puzzle,
            () => "暂无作用域应用",
            () => "添加作用域规则并同步后生效。",
            "刷新状态",
            () => { this.refreshAll(); }
          );
        });
      } else {
        this.ifElseBranchUpdateFunction(2, () => {
          this.observeComponentCreation2((feElmtId: number, _feInit: boolean) => {
            ForEach.create();
            const forEachItemGenFunction = (entry: ScopeEntry) => {
              const bn = entry.bundleName;
              this.renderRowDivider(0);
              this.observeComponentCreation2((_rId: number, _rInit: boolean) => {
                Row.create({ space: 8 });
                Row.width("100%");
                Row.padding({ top: 10, bottom: 10 });
                Row.alignItems(VerticalAlign.Center);
              }, Row);

              this.observeComponentCreation2((_cId: number, _cInit: boolean) => {
                Column.create({ space: 2 });
                Column.layoutWeight(1);
                Column.flexShrink(1);
                Column.constraintSize({ minWidth: 0 });
                Column.alignItems(HorizontalAlign.Start);
              }, Column);

              this.observeComponentCreation2((_lId: number, _lInit: boolean) => {
                Text.create("作用域应用");
                Text.fontSize(11);
                Text.fontColor(this.pal().textMuted);
                Text.maxLines(1);
              }, Text);
              Text.pop();

              this.observeComponentCreation2((_bId: number, _bInit: boolean) => {
                const cur = this.findScopeByBundle(bn);
                Text.create(cur ? cur.bundleName : "");
                Text.width("100%");
                Text.fontSize(13);
                Text.fontColor(this.pal().textPrimary);
                Text.maxLines(1);
                Text.textOverflow({ overflow: TextOverflow.Ellipsis });
                Text.wordBreak(WordBreak.NORMAL);
              }, Text);
              Text.pop();

              Column.pop();

              this.renderPillButton(
                () => {
                  const cur = this.findScopeByBundle(bn);
                  return (cur && cur.enabled) ? "已纳入" : "已排除";
                },
                () => {
                  const cur = this.findScopeByBundle(bn);
                  return (cur && cur.enabled) ? this.pal().accentSoft : this.pal().pillInactiveBg;
                },
                () => {
                  const cur = this.findScopeByBundle(bn);
                  return (cur && cur.enabled) ? this.pal().accent : this.pal().textMuted;
                },
                () => { this.toggleScopeEntryByBundle(bn); },
                false,
                72
              );

              Row.pop();
            };
            this.forEachUpdateFunction(
              feElmtId,
              this.__scopeList.get(),
              forEachItemGenFunction,
              (entry: ScopeEntry) => entry.bundleName,
              false,
              false
            );
          }, ForEach);
          ForEach.pop();
        });
      }
    }, If);
    If.pop();

    this.renderPillButton(
      () => "同步作用域至 Spawnisk",
      () => (this.canSyncArkPosedScope() ? this.pal().accent : this.pal().surfaceBg),
      () => (this.canSyncArkPosedScope() ? "#FFFFFF" : this.pal().textSecondary),
      () => { this.syncArkPosedScope(); },
      false,
      0,
      10,
      true,
      () => this.canSyncArkPosedScope()
    );

    this.observeComponentCreation2((_spRow: number, _spInit: boolean) => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2((_spLbl: number, _spLblInit: boolean) => {
      Text.create("规则文件路径");
      Text.layoutWeight(1);
      Text.fontSize(12);
      Text.fontColor(this.pal().textMuted);
    }, Text);
    Text.pop();

    this.renderTextLinkButton(
      () => (Boolean(this.__scopePathExpanded.get()) ? "收起" : "查看"),
      () => this.pal().textSecondary,
      () => { this.__scopePathExpanded.set(!Boolean(this.__scopePathExpanded.get())); }
    );

    Row.pop();

    this.observeComponentCreation2((_spIf: number, _spIfInit: boolean) => {
      If.create();
      if (Boolean(this.__scopePathExpanded.get())) {
        this.ifElseBranchUpdateFunction(0, () => {
          this.observeComponentCreation2((_spTxt: number, _spTxtInit: boolean) => {
            Text.create(ARKPOSED_SCOPE_CONF_PATH);
            Text.fontSize(11.5);
            Text.fontColor(this.pal().textMuted);
            Text.wordBreak(WordBreak.BREAK_WORD);
          }, Text);
          Text.pop();
        });
      } else {
        this.ifElseBranchUpdateFunction(1, () => {});
      }
    }, If);
    If.pop();

    Column.pop();
    Column.pop();
  }

  initialRender(): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create();
      Column.width("100%");
      Column.height("100%");
      Column.backgroundColor(this.pal().pageBg);
      Column.expandSafeArea([SafeAreaType.SYSTEM], [SafeAreaEdge.TOP, SafeAreaEdge.BOTTOM]);
    }, Column);

    /* 1. Compact Native 56vp Header Bar (Zero hard bottom divider, dual icon buttons) */
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 4 });
      Column.width("100%");
      Column.flexShrink(0);
      Column.padding({
        top: this.__safeTopVp.get(),
        left: 16 + this.__safeLeftVp.get(),
        right: 16 + this.__safeRightVp.get(),
        bottom: 0
      });
      Column.backgroundColor(this.pal().headerBg);
    }, Column);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Row.create({ space: 8 });
      Row.width("100%");
      Row.height(56);
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.renderSymbolIcon(
      () => OMNISU_SYMBOL.checkmark_shield_fill,
      24,
      () => this.pal().accent
    );

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create("OmniSU 管理器");
      Text.layoutWeight(1);
      Text.flexShrink(1);
      Text.fontSize(20);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.maxFontScale(1.15);
    }, Text);
    Text.pop();

    this.renderIconCircleButton(
      () => OMNISU_SYMBOL.arrow_clockwise,
      () => "刷新状态",
      () => { this.refreshAll(); }
    );

    this.renderIconCircleButton(
      () => (this.__darkMode.get() ? OMNISU_SYMBOL.sun_max_fill : OMNISU_SYMBOL.moon_fill),
      () => (this.__darkMode.get() ? "切换为浅色" : "切换为深色"),
      () => { setDarkMode(!Boolean(this.__darkMode.get()), true); }
    );

    Row.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      const qErr = String(this.__queryErrorText.get());
      Text.create(qErr);
      Text.width("100%");
      Text.fontSize(12);
      Text.fontColor(String(this.__statusState.get()) === "stale" ? this.pal().warn : this.pal().danger);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.maxFontScale(1.2);
      Text.visibility(qErr.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();

    Column.pop();

    /* 2. Scrollable 4-Tab Content Workspace (Clipped Under Header) */
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Scroll.create();
      Scroll.layoutWeight(1);
      Scroll.width("100%");
      Scroll.align(Alignment.TopStart);
      Scroll.clip(true);
      Scroll.scrollBar(BarState.Off);
      Scroll.edgeEffect(EdgeEffect.Spring);
    }, Scroll);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 12 });
      Column.width("100%");
      Column.alignItems(HorizontalAlign.Start);
      Column.padding({
        top: 12,
        bottom: 16,
        left: 16 + this.__safeLeftVp.get(),
        right: 16 + this.__safeRightVp.get()
      });
    }, Column);

    this.renderOverviewTab();
    this.renderProfilesTab();
    this.renderModulesTab();
    this.renderArkPosedTab();

    Column.pop();
    Scroll.pop();

    /* 2b. Transient Feedback Toast Banner (auto-dismissed & cleared on tab switch) */
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      const tMsg = String(this.__statusText.get());
      const show = Boolean(this.__toastVisible.get()) && tMsg.length > 0;
      Row.create({ space: 8 });
      Row.width("100%");
      Row.flexShrink(0);
      Row.padding({
        top: 6,
        bottom: 6,
        left: 14 + this.__safeLeftVp.get(),
        right: 14 + this.__safeRightVp.get()
      });
      Row.backgroundColor(this.pal().cardBg);
      Row.border({ width: { top: 0.5 }, color: this.pal().divider });
      Row.alignItems(VerticalAlign.Center);
      Row.visibility(show ? Visibility.Visible : Visibility.None);
    }, Row);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(String(this.__statusText.get()));
      Text.layoutWeight(1);
      Text.fontSize(12);
      Text.fontColor(this.pal().textPrimary);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.maxFontScale(1.15);
    }, Text);
    Text.pop();

    this.renderTextLinkButton(
      () => "知道了",
      () => this.pal().accent,
      () => { this.clearToast(); }
    );

    Row.pop();

    /* 3. Bottom 4-Tab Native Navigation Bar (Verified SystemResources SymbolGlyphs) */
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Row.create({ space: 4 });
      Row.width("100%");
      Row.flexShrink(0);
      Row.padding({
        top: 6,
        bottom: Math.max(8, Number(this.__safeBottomVp.get())),
        left: 8 + this.__safeLeftVp.get(),
        right: 8 + this.__safeRightVp.get()
      });
      Row.backgroundColor(this.pal().tabBarBg);
      Row.border({ width: { top: 0.5 }, color: this.pal().divider });
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    for (let t = 0; t < TAB_SPECS.length; ++t) {
      const ts = TAB_SPECS[t];
      this.renderNavTab(ts.idx, ts.icon, ts.title);
    }

    Row.pop();
    Column.pop();
  }
}

registerNamedRoute(() => new Index(undefined, {}), "", {
  bundleName: "org.omnisu.manager",
  moduleName: "entry",
  pagePath: "pages/Index",
  pageFullPath: "entry/src/main/ets/pages/Index",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
