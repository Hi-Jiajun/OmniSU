#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * Executable ArkUI ViewPU (with real dependency tracking, If/ForEach lifecycle,
 * and incremental rerender() -> updateDirtyElements()) + Box-Model Layout +
 * BiometricGate ATL3 + EntryAbility async race + N-API IPC + P0-9 Regression Suite
 * for OmniSUManager.hap (org.omnisu.manager).
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { registerHooks } from "node:module";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const args = process.argv.slice(2);
function getArg(flag, fallback = "") {
  const idx = args.indexOf(flag);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : fallback;
}

const ETS_ROOT = path.resolve(
  getArg("--ets-root", path.resolve(__dirname, "../manager-app/entry/src/main/ets"))
);
const RES_ROOT = path.resolve(ETS_ROOT, "../resources");
assert.ok(fs.existsSync(ETS_ROOT), `Missing ets root: ${ETS_ROOT}`);

/* ==================== Global Mock Runtime State ==================== */

const mockRt = {
  authResultCode: 12500000,
  authThrow: false,
  authStartThrow: false,
  authDefer: false,
  authNeverResolve: false,
  pendingAuthResolver: null,
  authMissingApi: false,
  authRequests: [],
  cryptoThrow: false,
  hilogLines: [],
  napiCalls: [],
  statusOverrideRaw: null,
  persistedScopeText: null,
  persistedScopeErrorCode: 0,
  staleBridge: false,
  partialBridgeVer: null,
  napiState: {
    ok: true,
    status: "ok",
    error_code: 0,
    mounts_available: true,
    abi_version: 2,
    kmod_flags: 15,
    active_profiles: 0,
    active_mounts: 0,
    hdc_mode: "off",
    hdc_remaining_ms: 0,
    safe_mode: 0,
    audit_count: 7,
  },
  napiRc: 0,
  namedRoutes: [],
};

function resetMocks() {
  mockRt.authResultCode = 12500000;
  mockRt.authThrow = false;
  mockRt.authStartThrow = false;
  mockRt.authDefer = false;
  mockRt.authNeverResolve = false;
  mockRt.pendingAuthResolver = null;
  mockRt.authMissingApi = false;
  mockRt.authRequests.length = 0;
  mockRt.cryptoThrow = false;
  mockRt.hilogLines.length = 0;
  mockRt.napiCalls.length = 0;
  mockRt.statusOverrideRaw = null;
  mockRt.persistedScopeText = null;
  mockRt.persistedScopeErrorCode = 0;
  mockRt.staleBridge = false;
  mockRt.partialBridgeVer = null;
  mockRt.napiRc = 0;
  mockRt.napiState = {
    ok: true,
    status: "ok",
    error_code: 0,
    mounts_available: true,
    abi_version: 2,
    kmod_flags: 15,
    active_profiles: 0,
    active_mounts: 0,
    hdc_mode: "off",
    hdc_remaining_ms: 0,
    safe_mode: 0,
    audit_count: 7,
  };
}

globalThis.__omnisuTestRt = mockRt;

const appStorageMap = new Map();
globalThis.AppStorage = {
  setOrCreate(k, v) { appStorageMap.set(k, v); },
  get(k) { return appStorageMap.get(k); },
};
globalThis.px2vp = (px) => px / 4.0;

/* ==================== Real ArkUI ViewPU Incremental Engine ==================== */

let nextElmtId = 1;
let activeView = null;
let activeElmtId = -1;
let activeUpdateNode = null;
let activeParentStack = [];
let activeRootList = [];
let activeCreatedIds = null;

const deletedIds = [];

function recordCreatedElmt(id) {
  if (activeCreatedIds) activeCreatedIds.push(id);
}

function attachCreatedNode(node) {
  node.elmtId = activeElmtId;
  if (activeParentStack.length > 0) {
    const parent = activeParentStack.at(-1);
    parent.children.push(node);
    node.parent = parent;
  } else {
    activeRootList.push(node);
    node.parent = null;
  }
  if (activeView && activeElmtId >= 0) {
    const rec = activeView.__elmtMap.get(activeElmtId);
    if (rec && !rec.node) rec.node = node;
  }
  activeParentStack.push(node);
}

function getTargetNode(expectedKind) {
  if (activeUpdateNode) {
    assert.equal(activeUpdateNode.kind, expectedKind, `Update node mismatch: ${activeUpdateNode.kind} vs ${expectedKind}`);
    return activeUpdateNode;
  }
  const top = activeParentStack.at(-1);
  assert.ok(top && top.kind === expectedKind, `Expected top node ${expectedKind}, got ${top ? top.kind : "none"}`);
  return top;
}

function makeContainerProxy(kind) {
  return {
    create(opts) {
      if (activeUpdateNode) {
        activeUpdateNode.opts = opts || {};
        return;
      }
      attachCreatedNode({ kind, opts: opts || {}, props: {}, children: [], onClick: null });
    },
    createWithChild(opts) {
      if (activeUpdateNode) {
        activeUpdateNode.opts = opts || {};
        return;
      }
      attachCreatedNode({ kind, opts: opts || {}, props: {}, children: [], onClick: null });
    },
    pop() {
      if (activeUpdateNode) return;
      const top = activeParentStack.pop();
      assert.ok(top, `Underflow pop() for ${kind}`);
      assert.equal(top.kind, kind, `Mismatched pop(): expected ${top.kind}, got ${kind}`);
    },
    width(v) { getTargetNode(kind).props.width = v; },
    height(v) { getTargetNode(kind).props.height = v; },
    padding(v) { getTargetNode(kind).props.padding = v; },
    backgroundColor(v) { getTargetNode(kind).props.backgroundColor = v; },
    border(v) { getTargetNode(kind).props.border = v; },
    borderRadius(v) { getTargetNode(kind).props.borderRadius = v; },
    alignItems(v) { getTargetNode(kind).props.alignItems = v; },
    justifyContent(v) { getTargetNode(kind).props.justifyContent = v; },
    layoutWeight(v) { getTargetNode(kind).props.layoutWeight = v; },
    flexShrink(v) { getTargetNode(kind).props.flexShrink = v; },
    constraintSize(v) { getTargetNode(kind).props.constraintSize = v; },
    visibility(v) { getTargetNode(kind).props.visibility = v; },
    enabled(v) { getTargetNode(kind).props.enabled = Boolean(v); },
    opacity(v) { getTargetNode(kind).props.opacity = Number(v); },
    expandSafeArea(types, edges) { getTargetNode(kind).props.expandSafeArea = { types, edges }; },
    align(v) { getTargetNode(kind).props.align = v; },
    clip(v) { getTargetNode(kind).props.clip = Boolean(v); },
    scrollBar(v) { getTargetNode(kind).props.scrollBar = v; },
    edgeEffect(v) { getTargetNode(kind).props.edgeEffect = v; },
    accessibilityText(v) { getTargetNode(kind).props.accessibilityText = String(v); },
    onClick(fn) { getTargetNode(kind).onClick = fn; },
  };
}

function attachLeafNode(node) {
  node.elmtId = activeElmtId;
  if (activeParentStack.length > 0) {
    const parent = activeParentStack.at(-1);
    parent.children.push(node);
    node.parent = parent;
  } else {
    activeRootList.push(node);
    node.parent = null;
  }
  if (activeView && activeElmtId >= 0) {
    const rec = activeView.__elmtMap.get(activeElmtId);
    if (rec && !rec.node) rec.node = node;
  }
}

globalThis.SymbolGlyph = {
  create(res) {
    if (activeUpdateNode) {
      activeUpdateNode.res = res;
      return;
    }
    attachLeafNode({ kind: "SymbolGlyph", res, props: {}, children: [] });
  },
  pop() {
    throw new Error("Forbidden SymbolGlyph.pop() on leaf component in .130 SP10 ArkUI");
  },
  fontSize(v) {
    const t = activeUpdateNode || activeParentStack.at(-1)?.children?.at(-1);
    assert.ok(t && t.kind === "SymbolGlyph");
    t.props.fontSize = v;
  },
  fontColor(v) {
    const t = activeUpdateNode || activeParentStack.at(-1)?.children?.at(-1);
    assert.ok(t && t.kind === "SymbolGlyph");
    t.props.fontColor = v;
  },
  draggable(v) {
    const t = activeUpdateNode || activeParentStack.at(-1)?.children?.at(-1);
    if (t && t.kind === "SymbolGlyph") t.props.draggable = Boolean(v);
  },
  maxFontScale(v) {
    const t = activeUpdateNode || activeParentStack.at(-1)?.children?.at(-1);
    if (t && t.kind === "SymbolGlyph") t.props.maxFontScale = v;
  },
  flexShrink(v) {
    const t = activeUpdateNode || activeParentStack.at(-1)?.children?.at(-1);
    if (t && t.kind === "SymbolGlyph") t.props.flexShrink = v;
  },
};

globalThis.Divider = {
  create() {
    if (activeUpdateNode) return;
    attachLeafNode({ kind: "Divider", props: {}, children: [] });
  },
  pop() {
    throw new Error("Forbidden Divider.pop() on leaf component in .130 SP10 ArkUI");
  },
  vertical(v) {
    const t = activeUpdateNode || activeParentStack.at(-1)?.children?.at(-1);
    if (t && t.kind === "Divider") t.props.vertical = Boolean(v);
  },
  strokeWidth(v) {
    const t = activeUpdateNode || activeParentStack.at(-1)?.children?.at(-1);
    if (t && t.kind === "Divider") t.props.strokeWidth = v;
  },
  color(v) {
    const t = activeUpdateNode || activeParentStack.at(-1)?.children?.at(-1);
    if (t && t.kind === "Divider") t.props.color = v;
  },
  margin(v) {
    const t = activeUpdateNode || activeParentStack.at(-1)?.children?.at(-1);
    if (t && t.kind === "Divider") t.props.margin = v;
  },
};

globalThis.Column = makeContainerProxy("Column");
globalThis.Row = makeContainerProxy("Row");
globalThis.Scroll = makeContainerProxy("Scroll");
globalThis.Button = makeContainerProxy("Button");
globalThis.Text = {
  create(val) {
    if (activeUpdateNode) {
      activeUpdateNode.text = String(val);
      return;
    }
    attachCreatedNode({ kind: "Text", text: String(val), props: {}, children: [] });
  },
  pop() {
    if (activeUpdateNode) return;
    const top = activeParentStack.pop();
    assert.ok(top && top.kind === "Text", `Mismatched Text.pop(), top=${top ? top.kind : "none"}`);
  },
  width(v) { getTargetNode("Text").props.width = v; },
  layoutWeight(v) { getTargetNode("Text").props.layoutWeight = v; },
  flexShrink(v) { getTargetNode("Text").props.flexShrink = v; },
  fontSize(v) { getTargetNode("Text").props.fontSize = v; },
  fontWeight(v) { getTargetNode("Text").props.fontWeight = v; },
  fontColor(v) { getTargetNode("Text").props.fontColor = v; },
  maxLines(v) { getTargetNode("Text").props.maxLines = v; },
  textOverflow(v) { getTargetNode("Text").props.textOverflow = v; },
  maxFontScale(v) { getTargetNode("Text").props.maxFontScale = v; },
  wordBreak(v) { getTargetNode("Text").props.wordBreak = v; },
  fontFeature(v) { getTargetNode("Text").props.fontFeature = String(v); },
  visibility(v) { getTargetNode("Text").props.visibility = v; },
};

globalThis.If = {
  create() {
    if (activeUpdateNode) {
      assert.equal(activeUpdateNode.kind, "If");
      return;
    }
    attachCreatedNode({
      kind: "If",
      props: {},
      children: [],
      branchId: -1,
      branchSubtreeIds: [],
    });
  },
  branchId(id) {
    const node = activeUpdateNode || activeParentStack.at(-1);
    assert.ok(node && node.kind === "If");
    node.branchId = id;
  },
  pop() {
    if (activeUpdateNode) return;
    const top = activeParentStack.pop();
    assert.ok(top && top.kind === "If", `Mismatched If.pop(), top=${top ? top.kind : "none"}`);
  },
};

globalThis.ForEach = {
  create() {
    if (activeUpdateNode) {
      assert.equal(activeUpdateNode.kind, "ForEach");
      return;
    }
    attachCreatedNode({
      kind: "ForEach",
      props: {},
      children: [],
      itemsByKey: new Map(),
      subtreeIdsByKey: new Map(),
    });
  },
  pop() {
    if (activeUpdateNode) return;
    const top = activeParentStack.pop();
    assert.ok(top && top.kind === "ForEach", `Mismatched ForEach.pop(), top=${top ? top.kind : "none"}`);
  },
};

globalThis.SafeAreaType = { SYSTEM: 0, CUTOUT: 1, KEYBOARD: 2 };
globalThis.SafeAreaEdge = { TOP: 0, BOTTOM: 1, START: 2, END: 3 };
globalThis.HorizontalAlign = { Start: 0, Center: 1, End: 2 };
globalThis.VerticalAlign = { Top: 0, Center: 1, Bottom: 2 };
globalThis.FlexAlign = { Start: 0, Center: 1, End: 2, SpaceBetween: 3 };
globalThis.FontWeight = { Normal: 400, Medium: 500, Bold: 700 };
globalThis.Visibility = { Visible: 0, Hidden: 1, None: 2 };
globalThis.ButtonType = { Capsule: 0, Circle: 1, Normal: 2 };
globalThis.TextOverflow = { None: 0, Clip: 1, Ellipsis: 2 };
globalThis.WordBreak = { NORMAL: 0, BREAK_ALL: 1, BREAK_WORD: 2 };
globalThis.Alignment = { TopStart: 0, Top: 1, Center: 4 };
globalThis.BarState = { Off: 0, Auto: 1, On: 2 };
globalThis.EdgeEffect = { Spring: 0, Fade: 1, None: 2 };

globalThis.SubscriberManager = {
  Get() {
    return {
      delete(id) { deletedIds.push(id); },
    };
  },
};

globalThis.ObservedPropertySimplePU = class ObservedPropertySimplePU {
  constructor(val, owner, name) {
    this._val = val;
    this._owner = owner;
    this._name = name;
    this._subscribers = new Set();
  }
  get() {
    if (activeView && activeView === this._owner && activeElmtId >= 0) {
      this._subscribers.add(activeElmtId);
      const rec = activeView.__elmtMap.get(activeElmtId);
      if (rec) rec.deps.add(this);
    }
    return this._val;
  }
  set(v) {
    if (Object.is(this._val, v)) return;
    this._val = v;
    if (this._owner && this._owner.__dirtyElmtIds) {
      for (const id of this._subscribers) {
        if (this._owner.__elmtMap.has(id)) {
          this._owner.__dirtyElmtIds.add(id);
        }
      }
    }
  }
  purgeDependencyOnElmtId(id) {
    this._subscribers.delete(id);
  }
  aboutToBeDeleted() {
    this._subscribers.clear();
  }
};

function collectSubtreeElmtIds(node, out) {
  if (!node) return;
  if (typeof node.elmtId === "number" && node.elmtId >= 0) out.add(node.elmtId);
  for (const ch of (node.children || [])) {
    collectSubtreeElmtIds(ch, out);
  }
}

globalThis.ViewPU = class ViewPU {
  constructor(parent, localStorage, elmtId = -1, extraInfo = undefined) {
    this.__parent = parent;
    this.__localStorage = localStorage;
    this.__id = elmtId >= 0 ? elmtId : nextElmtId++;
    this.__extraInfo = extraInfo;
    this.__finalized = false;
    this.__elmtMap = new Map();
    this.__dirtyElmtIds = new Set();
    this.__roots = [];
    this.__initialRenderCalled = false;
  }
  id__() { return this.__id; }
  finalizeConstruction() { this.__finalized = true; }
  __purgeElmtIds(idList) {
    for (const id of idList) {
      this.__dirtyElmtIds.delete(id);
      const rec = this.__elmtMap.get(id);
      if (rec) {
        for (const dep of rec.deps) {
          dep.purgeDependencyOnElmtId(id);
        }
        rec.deps.clear();
        this.__elmtMap.delete(id);
      }
      if (typeof this.purgeVariableDependenciesOnElmtId === "function") {
        this.purgeVariableDependenciesOnElmtId(id);
      }
    }
  }
  observeComponentCreation2(fn, ctor) {
    const id = nextElmtId++;
    const rec = { id, fn, ctor, node: null, deps: new Set() };
    this.__elmtMap.set(id, rec);
    recordCreatedElmt(id);

    const prevView = activeView;
    const prevId = activeElmtId;
    const prevUpdate = activeUpdateNode;
    activeView = this;
    activeElmtId = id;
    activeUpdateNode = null;
    try {
      fn(id, true);
    } finally {
      activeView = prevView;
      activeElmtId = prevId;
      activeUpdateNode = prevUpdate;
    }
  }
  ifElseBranchUpdateFunction(branchId, branchFn) {
    const ifNode = activeUpdateNode || activeParentStack.at(-1);
    assert.ok(ifNode && ifNode.kind === "If", "ifElseBranchUpdateFunction called outside If");
    if (ifNode.branchId === branchId && !activeUpdateNode) {
      return;
    }
    if (activeUpdateNode && ifNode.branchId === branchId) {
      return;
    }
    // Destroy previous branch subtree and purge all dependent elmtIds before creating new branch
    const oldIds = new Set(ifNode.branchSubtreeIds || []);
    for (const ch of ifNode.children) collectSubtreeElmtIds(ch, oldIds);
    this.__purgeElmtIds(oldIds);
    ifNode.children = [];
    ifNode.branchId = branchId;

    const newIds = [];
    const prevStack = activeParentStack;
    const prevCreated = activeCreatedIds;
    const prevUpdate = activeUpdateNode;
    const prevElmtId = activeElmtId;
    activeParentStack = [ifNode];
    activeCreatedIds = newIds;
    activeUpdateNode = null;
    activeElmtId = -1;
    try {
      branchFn();
    } finally {
      activeParentStack = prevStack;
      activeCreatedIds = prevCreated;
      activeUpdateNode = prevUpdate;
      activeElmtId = prevElmtId;
    }
    ifNode.branchSubtreeIds = newIds;
  }
  forEachUpdateFunction(feElmtId, arr, itemGenFunc, idGenFunc) {
    const rec = this.__elmtMap.get(feElmtId);
    assert.ok(rec && rec.node && rec.node.kind === "ForEach", `Missing ForEach node ${feElmtId}`);
    const feNode = rec.node;
    const list = Array.isArray(arr) ? arr : [];
    const nextKeys = list.map((item, idx) => (
      typeof idGenFunc === "function" ? String(idGenFunc(item, idx)) : String(idx)
    ));
    const nextKeySet = new Set(nextKeys);

    // Purge removed keys FIRST (exact ArkUI ViewPU contract)
    for (const [oldKey, oldNodes] of feNode.itemsByKey.entries()) {
      if (!nextKeySet.has(oldKey)) {
        const dropIds = new Set(feNode.subtreeIdsByKey.get(oldKey) || []);
        for (const n of oldNodes) collectSubtreeElmtIds(n, dropIds);
        this.__purgeElmtIds(dropIds);
        feNode.itemsByKey.delete(oldKey);
        feNode.subtreeIdsByKey.delete(oldKey);
      }
    }

    const newChildren = [];
    for (let i = 0; i < list.length; ++i) {
      const item = list[i];
      const key = nextKeys[i];
      if (feNode.itemsByKey.has(key)) {
        for (const n of feNode.itemsByKey.get(key)) {
          newChildren.push(n);
        }
      } else {
        const bucket = { kind: "__Bucket", children: [] };
        const created = [];
        const prevStack = activeParentStack;
        const prevCreated = activeCreatedIds;
        const prevUpdate = activeUpdateNode;
        const prevElmtId = activeElmtId;
        activeParentStack = [bucket];
        activeCreatedIds = created;
        activeUpdateNode = null;
        activeElmtId = -1;
        try {
          itemGenFunc(item, i);
        } finally {
          activeParentStack = prevStack;
          activeCreatedIds = prevCreated;
          activeUpdateNode = prevUpdate;
          activeElmtId = prevElmtId;
        }
        for (const n of bucket.children) {
          n.parent = feNode;
          newChildren.push(n);
        }
        feNode.itemsByKey.set(key, bucket.children);
        feNode.subtreeIdsByKey.set(key, created);
      }
    }
    feNode.children = newChildren;
  }
  updateDirtyElements() {
    let guard = 0;
    while (this.__dirtyElmtIds.size > 0) {
      guard += 1;
      assert.ok(guard <= 32, "ViewPU updateDirtyElements loop did not converge");
      const batch = Array.from(this.__dirtyElmtIds).sort((a, b) => a - b);
      this.__dirtyElmtIds.clear();
      for (const id of batch) {
        const rec = this.__elmtMap.get(id);
        if (!rec || !rec.node) continue;
        // Re-collect dependencies cleanly for this element
        for (const dep of rec.deps) {
          dep.purgeDependencyOnElmtId(id);
        }
        rec.deps.clear();

        const prevView = activeView;
        const prevId = activeElmtId;
        const prevUpdate = activeUpdateNode;
        activeView = this;
        activeElmtId = id;
        activeUpdateNode = rec.node;
        try {
          rec.fn(id, false);
        } finally {
          activeView = prevView;
          activeElmtId = prevId;
          activeUpdateNode = prevUpdate;
        }
      }
    }
  }
  aboutToBeDeletedInternal() {
    this.__elmtMap.clear();
    this.__dirtyElmtIds.clear();
    this.__roots = [];
  }
};

function mountPage(page) {
  assert.equal(page.__initialRenderCalled, false, "initialRender() must only be called once per ViewPU lifecycle");
  page.__initialRenderCalled = true;
  const prevStack = activeParentStack;
  const prevRoots = activeRootList;
  const prevCreated = activeCreatedIds;
  activeParentStack = [];
  activeRootList = [];
  activeCreatedIds = null;
  try {
    page.initialRender();
    assert.equal(activeParentStack.length, 0, "Unclosed ArkUI component stack after initialRender()");
    page.__roots = activeRootList;
  } finally {
    activeParentStack = prevStack;
    activeRootList = prevRoots;
    activeCreatedIds = prevCreated;
  }
  assert.equal(page.__roots.length, 1, "Expected single root node");
  return page.__roots[0];
}

function getLiveRoot(page) {
  assert.equal(page.__roots.length, 1, "Page has no mounted root");
  return page.__roots[0];
}

globalThis.registerNamedRoute = (builder, _name, spec) => {
  mockRt.namedRoutes.push({ builder, spec });
};

/* ==================== Tree Inspection & Box-Model Helpers ==================== */

function flattenVisibleChildren(node) {
  const out = [];
  for (const ch of (node.children || [])) {
    if (ch.kind === "If" || ch.kind === "ForEach" || ch.kind === "__Bucket") {
      if (ch.props && ch.props.visibility === globalThis.Visibility.None) continue;
      out.push(...flattenVisibleChildren(ch));
    } else if (!ch.props || ch.props.visibility !== globalThis.Visibility.None) {
      out.push(ch);
    }
  }
  return out;
}

function collectTexts(node) {
  const out = [];
  (function walk(n) {
    if (!n) return;
    if (n.props && n.props.visibility === globalThis.Visibility.None) return;
    if (n.kind === "Text") out.push(n.text);
    for (const c of (n.children || [])) walk(c);
  })(node);
  return out;
}

function collectTextsAll(node) {
  const out = [];
  (function walk(n) {
    if (!n) return;
    if (n.kind === "Text") out.push(n.text);
    for (const c of (n.children || [])) walk(c);
  })(node);
  return out;
}

function collectTextNodes(node) {
  const out = [];
  (function walk(n) {
    if (!n) return;
    if (n.props && n.props.visibility === globalThis.Visibility.None) return;
    if (n.kind === "Text") out.push(n);
    for (const c of (n.children || [])) walk(c);
  })(node);
  return out;
}

function findButtons(root) {
  const out = [];
  (function walk(n) {
    if (!n) return;
    if (n.kind === "Button") out.push(n);
    for (const c of (n.children || [])) walk(c);
  })(root);
  return out;
}

function findVisibleButtonByAccessibility(root, accText) {
  let found = null;
  (function walk(n) {
    if (!n || found) return;
    if (n.props && n.props.visibility === globalThis.Visibility.None) return;
    if (n.kind === "Button" && n.props && n.props.accessibilityText === accText) {
      found = n;
      return;
    }
    for (const c of (n.children || [])) walk(c);
  })(root);
  return found;
}

function findVisibleButtonByText(root, label) {
  let found = null;
  (function walk(n) {
    if (!n || found) return;
    if (n.props && n.props.visibility === globalThis.Visibility.None) return;
    if (n.kind === "Button") {
      const texts = collectTexts(n);
      if (texts.includes(label)) {
        found = n;
        return;
      }
    }
    for (const c of (n.children || [])) walk(c);
  })(root);
  return found;
}

function padObj(p) {
  if (typeof p === "number") return { left: p, right: p, top: p, bottom: p };
  if (p && typeof p === "object") {
    return {
      left: Number(p.left || 0),
      right: Number(p.right || 0),
      top: Number(p.top || 0),
      bottom: Number(p.bottom || 0),
    };
  }
  return { left: 0, right: 0, top: 0, bottom: 0 };
}

function borderH(b) {
  if (!b || typeof b !== "object") return 0;
  if (typeof b.width === "number") return b.width * 2;
  if (b.width && typeof b.width === "object") {
    return Number(b.width.left || 0) + Number(b.width.right || 0);
  }
  return 0;
}

function estimateTextWidthVp(node, sysFontScale) {
  const baseFp = Number(node.props.fontSize || 14);
  const maxSc = Number(node.props.maxFontScale || sysFontScale);
  const effFp = baseFp * Math.min(sysFontScale, maxSc);
  const weightMul = (node.props.fontWeight === globalThis.FontWeight.Bold)
    ? 0.59
    : (node.props.fontWeight === globalThis.FontWeight.Medium ? 0.56 : 0.53);
  let w = 0;
  for (const ch of String(node.text || "")) {
    w += ch.charCodeAt(0) > 0x7f ? effFp * 1.0 : effFp * weightMul;
  }
  return w;
}

function intrinsicButtonWidthVp(btn, sysFontScale) {
  if (typeof btn.props.width === "number" && btn.props.width > 0) {
    return btn.props.width;
  }
  const pad = padObj(btn.props.padding);
  const minW = Number(btn.props.constraintSize?.minWidth || 0);
  let inner = 0;
  for (const ch of flattenVisibleChildren(btn)) {
    if (ch.kind === "Text") {
      inner = Math.max(inner, estimateTextWidthVp(ch, sysFontScale));
    } else if (ch.kind === "SymbolGlyph") {
      inner = Math.max(inner, Number(ch.props.fontSize || 20));
    } else if (ch.kind === "Column") {
      for (const t of flattenVisibleChildren(ch)) {
        if (t.kind === "Text") inner = Math.max(inner, estimateTextWidthVp(t, sysFontScale));
      }
    }
  }
  return Math.max(minW, inner + pad.left + pad.right + borderH(btn.props.border));
}

function auditLayoutTree(node, availW, sysFontScale, defects, ctxPath) {
  if (node.props && node.props.visibility === globalThis.Visibility.None) return;
  if (node.kind === "If" || node.kind === "ForEach" || node.kind === "__Bucket") {
    for (const ch of flattenVisibleChildren(node)) {
      auditLayoutTree(ch, availW, sysFontScale, defects, ctxPath);
    }
    return;
  }
  const pad = padObj(node.props.padding);
  const bh = borderH(node.props.border);
  const innerW = Math.max(0, availW - pad.left - pad.right - bh);

  if (node.kind === "Button") {
    for (const ch of flattenVisibleChildren(node)) {
      if (ch.kind === "Text") {
        const tw = estimateTextWidthVp(ch, sysFontScale);
        if (tw > innerW + 0.5) {
          defects.push(`${ctxPath}: Button "${ch.text}" textWidth=${tw.toFixed(1)}vp > innerW=${innerW.toFixed(1)}vp`);
        }
      } else if (ch.kind === "Column") {
        for (const t of flattenVisibleChildren(ch)) {
          if (t.kind === "Text") {
            const tw = estimateTextWidthVp(t, sysFontScale);
            if (tw > innerW + 0.5) {
              defects.push(`${ctxPath}: NavButton "${t.text}" textWidth=${tw.toFixed(1)}vp > innerW=${innerW.toFixed(1)}vp`);
            }
          }
        }
      }
    }
    return;
  }

  if (node.kind === "Row") {
    const visChildren = flattenVisibleChildren(node);
    const space = Number(node.opts.space || 0);
    const gaps = visChildren.length > 1 ? space * (visChildren.length - 1) : 0;
    let fixedSum = 0;
    let totalWeight = 0;
    const widths = new Map();
    for (const ch of visChildren) {
      const lw = Number(ch.props.layoutWeight || 0);
      if (lw > 0) {
        totalWeight += lw;
      } else if (ch.kind === "Button") {
        const bw = intrinsicButtonWidthVp(ch, sysFontScale);
        widths.set(ch, bw);
        fixedSum += bw;
      } else if (ch.kind === "Text") {
        const tw = estimateTextWidthVp(ch, sysFontScale);
        widths.set(ch, tw);
        fixedSum += tw;
      } else if (ch.kind === "SymbolGlyph") {
        const sw = Number(ch.props.fontSize || 20);
        widths.set(ch, sw);
        fixedSum += sw;
      } else if (ch.kind === "Divider") {
        widths.set(ch, 0);
      } else if (ch.kind === "Column") {
        const cPad = padObj(ch.props.padding);
        const cBh = borderH(ch.props.border);
        let maxInner = 0;
        for (const sub of flattenVisibleChildren(ch)) {
          if (sub.kind === "Text") {
            maxInner = Math.max(maxInner, estimateTextWidthVp(sub, sysFontScale));
          }
        }
        const cwEst = maxInner > 0 ? (maxInner + cPad.left + cPad.right + cBh) : innerW;
        widths.set(ch, cwEst);
        fixedSum += cwEst;
      } else {
        widths.set(ch, innerW);
        fixedSum += innerW;
      }
    }
    const rem = innerW - gaps - fixedSum;
    if (rem < -0.5) {
      defects.push(`${ctxPath}: Row horizontal overflow (fixed+gaps=${(fixedSum + gaps).toFixed(1)}vp > innerW=${innerW.toFixed(1)}vp)`);
    }
    for (const ch of visChildren) {
      const lw = Number(ch.props.layoutWeight || 0);
      const cw = lw > 0 ? Math.max(0, (Math.max(0, rem) * lw) / totalWeight) : (widths.get(ch) || 0);
      if (ch.kind === "Text" && ch.props.maxLines === 1 && ch.text === "OmniSU 管理器") {
        const tw = estimateTextWidthVp(ch, sysFontScale);
        if (tw > cw + 0.5) {
          defects.push(`${ctxPath}: Header title "${ch.text}" truncated (need=${tw.toFixed(1)}vp > got=${cw.toFixed(1)}vp)`);
        }
      }
      auditLayoutTree(ch, cw, sysFontScale, defects, `${ctxPath}>${ch.kind}`);
    }
    return;
  }

  for (const ch of flattenVisibleChildren(node)) {
    auditLayoutTree(ch, innerW, sysFontScale, defects, `${ctxPath}>${ch.kind}`);
  }
}

/* ==================== Module Loader Hooks (.ets -> TS + @ohos/@app Mocks) ==================== */

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith("@ohos:") || specifier.startsWith("@app:")) {
      return { url: `mock://${encodeURIComponent(specifier)}`, shortCircuit: true };
    }
    if ((specifier.startsWith("./") || specifier.startsWith("../")) && context.parentURL?.startsWith("file://")) {
      const parentDir = path.dirname(fileURLToPath(context.parentURL));
      const base = path.resolve(parentDir, specifier);
      for (const ext of ["", ".ets", ".ts"]) {
        const cand = base + ext;
        if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
          return { url: pathToFileURL(cand).href, shortCircuit: true };
        }
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url.startsWith("mock://")) {
      const spec = decodeURIComponent(url.slice("mock://".length));
      if (spec === "@ohos:app.ability.UIAbility") {
        return {
          format: "module",
          shortCircuit: true,
          source: "export default class UIAbility { constructor() { this.context = { config: { colorMode: 0 } }; } }\n",
        };
      }
      if (spec === "@ohos:hilog") {
        return {
          format: "module",
          shortCircuit: true,
          source: `
            export default {
              info(d, t, m, ...a) { globalThis.__omnisuTestRt.hilogLines.push({ lvl: "I", d, t, m, a }); },
              error(d, t, m, ...a) { globalThis.__omnisuTestRt.hilogLines.push({ lvl: "E", d, t, m, a }); }
            };
          `,
        };
      }
      if (spec === "@ohos:userIAM.userAuth") {
        return {
          format: "module",
          shortCircuit: true,
          source: `
            export default {
              UserAuthType: { PIN: 1, FACE: 2, FINGERPRINT: 4 },
              AuthTrustLevel: { ATL1: 10000, ATL2: 20000, ATL3: 30000, ATL4: 40000 },
              UserAuthResultCode: { SUCCESS: 12500000, CANCELED: 12500003, LOCKED: 12500009, NOT_ENROLLED: 12500010, PIN_EXPIRED: 12500013 },
              getAvailableStatus(authType, trustLevel) {
                const rt = globalThis.__omnisuTestRt;
                if (typeof rt.authAvailableFn === "function") {
                  return rt.authAvailableFn(authType, trustLevel);
                }
              },
              getUserAuthInstance(authParam, widgetParam) {
                const rt = globalThis.__omnisuTestRt;
                if (rt.authMissingApi) return null;
                if (rt.authThrow) throw new Error("mock_userauth_throw");
                const entry = { authParam, widgetParam, offCalled: false, cancelCalled: false };
                rt.authRequests.push(entry);
                let cb = null;
                return {
                  on(ev, handler) { if (ev === "result") cb = handler; },
                  off(ev) { if (ev === "result") entry.offCalled = true; },
                  cancel() { entry.cancelCalled = true; },
                  start() {
                    if (rt.authStartThrowObj) throw rt.authStartThrowObj;
                    if (rt.authStartThrow) throw new Error("mock_start_throw");
                    if (rt.authNeverResolve || rt.authDefer) {
                      rt.pendingAuthResolver = () => {
                        if (cb && typeof cb.onResult === "function") cb.onResult({ result: rt.authResultCode });
                      };
                      return;
                    }
                    if (cb && typeof cb.onResult === "function") {
                      cb.onResult({ result: rt.authResultCode });
                    }
                  }
                };
              }
            };
          `,
        };
      }
      if (spec === "@ohos:security.cryptoFramework") {
        return {
          format: "module",
          shortCircuit: true,
          source: `
            export default {
              createRandom() {
                if (globalThis.__omnisuTestRt.cryptoThrow) throw new Error("mock_crypto_err");
                return {
                  generateRandomSync(len) {
                    const data = new Uint8Array(len);
                    for (let i = 0; i < len; i++) data[i] = (i * 13 + 7) & 0xff;
                    return { data };
                  }
                };
              }
            };
          `,
        };
      }
      if (spec === "@app:org.omnisu.manager/entry/omnisu_mgr_napi") {
        return {
          format: "module",
          shortCircuit: true,
          source: `
            const rt = globalThis.__omnisuTestRt;
            function validScopeText(txt) {
              if (!txt || txt.length > 2048) return false;
              const lines = txt.split(/\\r?\\n/).map((s) => s.trim()).filter((s) => s && !s.startsWith("#"));
              let hasPos = false;
              for (const l of lines) {
                if (l.startsWith("deny_bundle:")) {
                  const v = l.slice(12);
                  if (!/^[A-Za-z][A-Za-z0-9._-]{2,120}$/.test(v) || !v.includes(".")) return false;
                } else if (l.startsWith("deny_uid:")) {
                  if (!/^\\d+$/.test(l.slice(9))) return false;
                } else if (l.startsWith("bundle:")) {
                  const v = l.slice(7);
                  if (v !== "*" && (!/^[A-Za-z][A-Za-z0-9._-]{2,120}$/.test(v) || !v.includes("."))) return false;
                  hasPos = true;
                } else if (l.startsWith("uid:")) {
                  if (!/^\\d+$/.test(l.slice(4))) return false;
                  hasPos = true;
                } else if (l.startsWith("cert_sha256:")) {
                  if (!/^[0-9a-fA-F]{64}$/.test(l.slice(12))) return false;
                  hasPos = true;
                } else if (l.includes(":")) {
                  return false;
                } else if (l === "*") {
                  hasPos = true;
                } else if (/^[A-Za-z][A-Za-z0-9._-]{2,120}$/.test(l) && l.includes(".")) {
                  hasPos = true;
                } else {
                  return false;
                }
              }
              return hasPos;
            }
            export default {
              get bridgeVersion() {
                if (rt.partialBridgeVer !== null) return rt.partialBridgeVer;
                return rt.staleBridge ? undefined : "3.0.0";
              },
              get getStatusJson() {
                if (rt.staleBridge || rt.partialBridgeVer !== null) return undefined;
                return () => {
                  rt.napiCalls.push({ fn: "getStatusJson", args: [] });
                  if (rt.statusOverrideRaw !== null) return rt.statusOverrideRaw;
                  return JSON.stringify(rt.napiState);
                };
              },
              setHdcMode(mode, ttlSec, maxSessions) {
                rt.napiCalls.push({ fn: "setHdcMode", args: [mode, ttlSec, maxSessions] });
                if (rt.napiRc === 0) {
                  const names = ["off", "ttl", "boot", "permanent"];
                  rt.napiState.hdc_mode = names[mode] || "unknown";
                  rt.napiState.hdc_remaining_ms = ttlSec * 1000;
                }
                return rt.napiRc;
              },
              upsertProfile(uid, bundleName, allowSu, unmountModules, capsHex) {
                rt.napiCalls.push({ fn: "upsertProfile", args: [uid, bundleName, allowSu, unmountModules, capsHex] });
                if (rt.napiRc === 0) rt.napiState.active_profiles += 1;
                return rt.napiRc;
              },
              setModuleEnabled(moduleId, enabled) {
                rt.napiCalls.push({ fn: "setModuleEnabled", args: [moduleId, enabled] });
                return rt.napiRc;
              },
              getModuleScope(moduleId) {
                rt.napiCalls.push({ fn: "getModuleScope", args: [moduleId] });
                if (rt.persistedScopeErrorCode !== 0) {
                  return JSON.stringify({
                    ok: false,
                    exists: false,
                    error_code: rt.persistedScopeErrorCode,
                    scope_text: ""
                  });
                }
                if (rt.persistedScopeText === null) {
                  return JSON.stringify({ ok: true, exists: false, error_code: 0, scope_text: "" });
                }
                return JSON.stringify({
                  ok: true,
                  exists: true,
                  error_code: 0,
                  scope_text: rt.persistedScopeText
                });
              },
              mergeModuleScope(moduleId, enableBundles, disableBundles) {
                rt.napiCalls.push({ fn: "mergeModuleScope", args: [moduleId, enableBundles, disableBundles] });
                if (rt.persistedScopeErrorCode !== 0) return rt.persistedScopeErrorCode;
                if (rt.napiRc !== 0) return rt.napiRc;
                const hardEx = new Set(["init", "samgr", "accesstoken_service", "storage_daemon", "foundation", "ueventd", "param_watcher"]);
                const parseList = (txt, rejectHard) => {
                  const out = [];
                  for (const raw of String(txt || "").split(/\\r?\\n/)) {
                    const s = raw.trim();
                    if (!s) continue;
                    if (!/^[A-Za-z][A-Za-z0-9._-]{2,120}$/.test(s) || !s.includes(".")) return null;
                    if (rejectHard && hardEx.has(s)) return null;
                    out.push(s);
                  }
                  return out;
                };
                const enList = parseList(enableBundles, true);
                const disList = parseList(disableBundles, false);
                if (enList === null || disList === null) return -22;
                const disSet = new Set(disList);
                const seenSet = new Set();
                const outLines = [];
                if (rt.persistedScopeText !== null) {
                  for (const raw of String(rt.persistedScopeText).split(/\\r?\\n/)) {
                    const s = raw.trim();
                    if (!s) continue;
                    let bn = null;
                    if (!s.startsWith("#")) {
                      if (s.startsWith("bundle:") && s !== "bundle:*") bn = s.slice(7).trim();
                      else if (!s.includes(":") && s !== "*") bn = s;
                    }
                    if (bn !== null) {
                      if (hardEx.has(bn) || disSet.has(bn)) continue;
                      outLines.push(s);
                      seenSet.add(bn);
                    } else {
                      outLines.push(s);
                    }
                  }
                }
                for (const b of enList) {
                  if (disSet.has(b) || seenSet.has(b)) continue;
                  outLines.push(b);
                  seenSet.add(b);
                }
                const merged = outLines.length > 0 ? (outLines.join("\\n") + "\\n") : "";
                if (!validScopeText(merged)) return -22;
                rt.persistedScopeText = merged;
                return 0;
              },
              setModuleScope(moduleId, scopeText) {
                rt.napiCalls.push({ fn: "setModuleScope", args: [moduleId, scopeText] });
                if (!validScopeText(scopeText)) return -22;
                if (rt.napiRc === 0) rt.persistedScopeText = scopeText;
                return rt.napiRc;
              },
              verifyHap(hapPath, rootCaPath, requireRootCa, nowEpoch) {
                rt.napiCalls.push({ fn: "verifyHap", args: [hapPath, rootCaPath, requireRootCa, nowEpoch] });
                return JSON.stringify({ ok: Boolean(requireRootCa && rootCaPath), anchor_verified: true });
              }
            };
          `,
        };
      }
      throw new Error(`Unexpected external import: ${spec}`);
    }
    if (url.startsWith("file://") && url.endsWith(".ets")) {
      const src = fs.readFileSync(fileURLToPath(url), "utf-8");
      return { format: "module-typescript", shortCircuit: true, source: src };
    }
    return nextLoad(url, context);
  },
});

/* ==================== Test Execution ==================== */

const safeBus = await import(pathToFileURL(path.join(ETS_ROOT, "model/SafeAreaBus.ets")).href);
const bioMod = await import(pathToFileURL(path.join(ETS_ROOT, "security/BiometricGate.ets")).href);
const entryMod = await import(pathToFileURL(path.join(ETS_ROOT, "entryability/EntryAbility.ets")).href);
const indexMod = await import(pathToFileURL(path.join(ETS_ROOT, "pages/Index.ets")).href);

const { BiometricGate, AuthCancelToken } = bioMod;
const EntryAbility = entryMod.default;
const { Index } = indexMod;

let passed = 0;

async function runCase(name, fn) {
  resetMocks();
  safeBus.resetThemeStateForSystem();
  safeBus.setDarkMode(true, false);
  safeBus.updateSafeArea(48, 16, 0, 0);
  await fn();
  passed += 1;
  console.log(`[PASS] ${name}`);
}

const SAMPLE_RUNTIME_PROFILES = [
  {
    uid: 2000,
    bundleName: "com.runtime.terminal.host",
    allowSu: true,
    unmountModules: false,
    capsHex: "0x1ffffffffff",
  },
  {
    uid: 20020100,
    bundleName: "com.very.long.vendor.application.subsystem.target",
    allowSu: false,
    unmountModules: true,
    capsHex: "0x0",
  },
];

const SAMPLE_RUNTIME_MODULES = [
  { id: "runtime_overlay_sample_module", kind: "无痕挂载层", enabled: true },
  { id: "runtime_hook_extension_module_long_id", kind: "Spawnisk + ArkPosed", enabled: true },
];

await runCase("TEST_1_REGISTER_NAMED_ROUTE_EXPAND_SAFE_AREA_AND_OLED_DARK", async () => {
  assert.equal(mockRt.namedRoutes.length, 1);
  const route = mockRt.namedRoutes[0];
  assert.equal(route.spec.bundleName, "org.omnisu.manager");
  assert.equal(route.spec.moduleName, "entry");
  assert.equal(route.spec.pagePath, "pages/Index");
  assert.equal(route.spec.moduleType, "followWithHap");

  const page = route.builder();
  assert.ok(page instanceof Index);
  assert.equal(page.__localStorage, undefined);
  page.aboutToAppear();
  const root = mountPage(page);
  assert.equal(root.props.backgroundColor, "#000000");
  assert.deepEqual(root.props.expandSafeArea, { types: [0], edges: [0, 1] });
  assert.equal(root.children.length, 4);
  assert.equal(root.children[0].props.flexShrink, 0);
  const scrollNode = root.children[1];
  assert.equal(scrollNode.kind, "Scroll");
  assert.equal(scrollNode.props.clip, true);
  assert.equal(scrollNode.props.align, globalThis.Alignment.TopStart);
  assert.equal(root.children[2].props.flexShrink, 0);
  assert.equal(root.children[2].props.visibility, globalThis.Visibility.None);
  assert.equal(root.children[3].props.flexShrink, 0);
  assert.ok(findButtons(root).length >= 10);
  page.aboutToBeDeleted();
  assert.ok(deletedIds.includes(page.id__()));
});

await runCase("TEST_2_ENTRY_ABILITY_ASYNC_RACE_THEME_OVERRIDE_AND_OPAQUE_BARS", async () => {
  // 1. Reverse async race: loadContent completes BEFORE getMainWindow resolves
  const ab = new EntryAbility();
  let avoidCb = null;
  let offCalled = false;
  let bgApplied = "";
  let fullScreenCalled = false;
  const barCalls = [];
  let winCb = null;

  const mockWin = {
    setWindowLayoutFullScreen(v) { fullScreenCalled = v; return Promise.resolve(); },
    setWindowBackgroundColor(c) { bgApplied = c; },
    setWindowSystemBarProperties(p) { barCalls.push(p); return Promise.resolve(); },
    getWindowAvoidArea(type) {
      if (type === 0) return { visible: true, topRect: { height: 140 }, bottomRect: { height: 0 } };
      if (type === 1) return { visible: true, topRect: { top: 20, height: 148 }, leftRect: { left: 0, width: 120 } };
      if (type === 4) return { visible: true, bottomRect: { height: 96 } };
      return { visible: false };
    },
    on(ev, cb) { if (ev === "avoidAreaChange") avoidCb = cb; },
    off(ev, cb) { if (ev === "avoidAreaChange" && cb === avoidCb) offCalled = true; },
  };
  let stageEvCb = null;
  const mockStage = {
    getMainWindow(cb) { winCb = cb; }, // deferred!
    loadContent(_p, cb) { cb(null); },  // completes FIRST!
    on(ev, cb) { if (ev === "windowStageEvent") stageEvCb = cb; },
    off(ev, cb) { if (ev === "windowStageEvent" && cb === stageEvCb) stageEvCb = null; },
  };

  const colorModeCalls = [];
  const mockAppCtx = { setColorMode(m) { colorModeCalls.push(m); } };
  ab.context = { config: { colorMode: 0 }, getApplicationContext: () => mockAppCtx };
  ab.onCreate({}, {});
  ab.onWindowStageCreate(mockStage);
  assert.equal(barCalls.length, 0);
  // Now getMainWindow resolves AFTER loadContent finished
  winCb(null, mockWin);
  await Promise.resolve();
  assert.equal(fullScreenCalled, true);
  assert.equal(bgApplied, "#000000");
  // Dedup check: exactly 2 calls (registerMainWindow + post-fullscreen callback)
  assert.equal(barCalls.length, 2, `Expected exactly 2 barCalls on launch, got ${barCalls.length}`);
  const darkBars = barCalls.at(-1);
  assert.equal(darkBars.statusBarColor, "#000000");
  assert.equal(darkBars.navigationBarColor, "#0B0D10");
  assert.equal(darkBars.statusBarContentColor, "#FFFFFF");
  assert.equal(darkBars.navigationBarContentColor, "#FFFFFF");
  assert.equal("isStatusBarLightIcon" in darkBars, false);
  assert.equal("isNavigationBarLightIcon" in darkBars, false);
  assert.equal(safeBus.getSafeTopVp(), 44);
  assert.equal(safeBus.getSafeBottomVp(), 28);
  assert.equal(safeBus.getSafeLeftVp(), 34);

  // 2. Manual in-app theme toggle calls setColorMode(1) + updates bar ONCE (zero duplicate from darkModeCb)
  const beforeToggle = barCalls.length;
  safeBus.setDarkMode(false, true);
  assert.equal(barCalls.length, beforeToggle + 1, "setDarkMode must invoke setWindowSystemBarProperties exactly once");
  assert.equal(colorModeCalls.at(-1), 1);
  assert.equal(safeBus.getDarkMode(), false);
  assert.equal(bgApplied, "#F2F4F7");
  assert.equal(barCalls.at(-1).statusBarColor, "#F2F4F7");
  assert.equal(barCalls.at(-1).navigationBarColor, "#F7F8FA");
  assert.equal(barCalls.at(-1).statusBarContentColor, "#182431");
  assert.equal(barCalls.at(-1).navigationBarContentColor, "#182431");
  // Self-triggered onConfigurationUpdate echo matching pendingSelfColorMode=1 must be swallowed cleanly
  const beforeEcho = barCalls.length;
  ab.onConfigurationUpdate({ colorMode: 1 });
  assert.equal(barCalls.length, beforeEcho, "self-triggered colorMode echo must not double-apply bars");
  assert.equal(safeBus.getDarkMode(), false);
  ab.context = { config: { colorMode: 0 }, getApplicationContext: () => mockAppCtx }; // OS still dark
  ab.onForeground();
  assert.equal(safeBus.getDarkMode(), false, "onForeground() clobbered user manual light theme");
  assert.equal(barCalls.at(-1).statusBarColor, "#F2F4F7");
  assert.equal(barCalls.at(-1).statusBarContentColor, "#182431");

  // 3. Explicit OS configuration change + windowStageEvent restore still updates bars (no duplicate on restore)
  const beforeOsCfg = barCalls.length;
  ab.onConfigurationUpdate({ colorMode: 0 });
  assert.equal(barCalls.length, beforeOsCfg + 1, "onConfigurationUpdate must invoke bar sync exactly once");
  assert.equal(safeBus.getDarkMode(), true);
  assert.equal(bgApplied, "#000000");
  assert.equal(barCalls.at(-1).statusBarColor, "#000000");
  assert.equal(barCalls.at(-1).statusBarContentColor, "#FFFFFF");
  assert.equal(barCalls.at(-1).navigationBarContentColor, "#FFFFFF");
  const beforeRestore = barCalls.length;
  assert.ok(typeof stageEvCb === "function");
  stageEvCb(2); // ACTIVE
  assert.equal(barCalls.length, beforeRestore + 1);
  assert.equal(barCalls.at(-1).statusBarContentColor, "#FFFFFF");
  const beforeFreshRestore = barCalls.length;
  ab.onWindowStageDestroy();
  let restoreWinCb = null;
  ab.onWindowStageRestore({ getMainWindow(cb) { restoreWinCb = cb; } });
  restoreWinCb(null, mockWin);
  assert.equal(barCalls.length, beforeFreshRestore + 1, "onWindowStageRestore must not double-apply via registerMainWindow");
  assert.equal(barCalls.at(-1).statusBarContentColor, "#FFFFFF");

  // 4. Reverse: OS changes to light in background while app inactive -> onForeground syncs it
  safeBus.setDarkMode(true, true);
  ab.context = { config: { colorMode: 1 } };
  ab.onForeground();
  assert.equal(safeBus.getDarkMode(), false);
  assert.equal(barCalls.at(-1).statusBarColor, "#F2F4F7");
  assert.equal(barCalls.at(-1).statusBarContentColor, "#182431");

  // 5. onWindowStageDestroy resets window state cleanly
  ab.onWindowStageDestroy();
  ab.onDestroy();
  assert.equal(offCalled, true);
  bgApplied = "UNCHANGED";
  safeBus.setDarkMode(true, false);
  assert.equal(bgApplied, "UNCHANGED");

  // 6. onCreate honors explicit system light mode (colorMode=1)
  const abLight = new EntryAbility();
  abLight.context = { config: { colorMode: 1 } };
  abLight.onCreate({}, {});
  assert.equal(safeBus.getDarkMode(), false);
  abLight.onDestroy();
});

await runCase("TEST_3_BIOMETRIC_GATE_ATL3_PASS_CANCEL_AND_START_THROW_CLEANUP", async () => {
  const ok = await BiometricGate.authenticateForPrivilegedAction("确认开启 HDC 直通 Root（永久）");
  assert.equal(ok, true);
  assert.equal(mockRt.authRequests.length, 1);
  const req = mockRt.authRequests[0];
  assert.equal(req.authParam.authTrustLevel, 30000);
  assert.deepEqual(req.authParam.authType, [4, 1]);
  assert.ok(req.authParam.challenge instanceof Uint8Array);
  assert.equal(req.authParam.challenge.length, 16);
  assert.equal(req.offCalled, true);

  mockRt.authResultCode = 12500003;
  assert.equal(await BiometricGate.authenticateForPrivilegedAction("取消校验"), false);
  assert.equal(mockRt.authRequests.at(-1).offCalled, true);

  mockRt.authResultCode = 12500000;
  mockRt.cryptoThrow = true;
  assert.equal(await BiometricGate.authenticateForPrivilegedAction("随机回退校验"), true);
  assert.equal(mockRt.authRequests.at(-1).authParam.challenge.length, 16);

  mockRt.cryptoThrow = false;
  mockRt.authStartThrow = true;
  assert.equal(await BiometricGate.authenticateForPrivilegedAction("启动异常校验"), false);
  assert.equal(mockRt.authRequests.at(-1).offCalled, true);

  mockRt.authStartThrow = false;
  mockRt.authThrow = true;
  assert.equal(await BiometricGate.authenticateForPrivilegedAction("抛出异常校验"), false);
  mockRt.authThrow = false;
  mockRt.authMissingApi = true;
  assert.equal(await BiometricGate.authenticateForPrivilegedAction("空实例校验"), false);

  mockRt.authMissingApi = false;
  assert.equal(await BiometricGate.authenticateForPrivilegedAction("   "), true);
  assert.equal(mockRt.authRequests.at(-1).widgetParam.title, "确认 OmniSU 特权操作");
});

await runCase("TEST_4_INDEX_HDC_GATE_PROFILES_MODULES_SCOPE_AND_INCREMENTAL_CLICKS", async () => {
  mockRt.napiState.active_profiles = SAMPLE_RUNTIME_PROFILES.length;
  mockRt.napiState.active_mounts = SAMPLE_RUNTIME_MODULES.length;
  mockRt.napiState.profiles = SAMPLE_RUNTIME_PROFILES;
  mockRt.napiState.modules = SAMPLE_RUNTIME_MODULES;
  mockRt.persistedScopeText = "bundle:com.vendor.alpha\nbundle:com.vendor.beta\n";

  const page = new Index(undefined, {});
  page.aboutToAppear();
  const root = mountPage(page);

  await page.switchHdcMode(0, 0, "关闭");
  assert.equal(mockRt.authRequests.length, 0);
  assert.deepEqual(mockRt.napiCalls.find((c) => c.fn === "setHdcMode").args, [0, 0, 0]);

  mockRt.napiRc = -13;
  mockRt.statusOverrideRaw = "{}";
  await page.switchHdcMode(0, 0, "关闭");
  assert.equal(page.__statusText.get(), "HDC 模式切换失败：-13");
  mockRt.napiRc = 0;
  mockRt.statusOverrideRaw = null;

  mockRt.napiCalls.length = 0;
  mockRt.authResultCode = 12500003;
  await page.switchHdcMode(3, 0, "永久");
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setHdcMode").length, 0);

  mockRt.authResultCode = 12500000;
  await page.switchHdcMode(1, 900, "限时 900 秒");
  assert.deepEqual(mockRt.napiCalls.find((c) => c.fn === "setHdcMode").args, [1, 900, 0]);

  mockRt.napiCalls.length = 0;
  mockRt.authResultCode = 12500003;
  await page.applyProfile(0);
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "upsertProfile").length, 0);

  mockRt.authResultCode = 12500000;
  mockRt.authDefer = true;
  const inflight = page.applyProfile(0);
  page.toggleProfileSu(0);
  assert.equal(page.profilesData[0].allowSu, true);
  mockRt.pendingAuthResolver();
  await inflight;
  mockRt.authDefer = false;
  assert.deepEqual(
    mockRt.napiCalls.find((c) => c.fn === "upsertProfile").args,
    [2000, "com.runtime.terminal.host", true, false, "0x1ffffffffff"]
  );

  mockRt.napiRc = -13;
  mockRt.statusOverrideRaw = "{}";
  await page.applyProfile(1);
  assert.equal(page.__statusText.get(), "配置更新失败：-13");
  mockRt.napiRc = 0;
  mockRt.statusOverrideRaw = null;

  page.toggleModule(0, false);
  assert.deepEqual(
    mockRt.napiCalls.find((c) => c.fn === "setModuleEnabled").args,
    ["runtime_overlay_sample_module", false]
  );
  assert.equal(page.__statusText.get(), "模块 runtime_overlay_sample_module：已禁用（重启后生效）");

  // Hard-excluded system service MUST be blocked by setScopeEntryIntent
  assert.equal(page.setScopeEntryIntent("samgr", true), false);
  assert.equal(page.scopeData.some((e) => e.bundleName === "samgr"), false);

  mockRt.napiCalls.length = 0;
  page.toggleScopeEntry(0);
  assert.equal(page.setScopeEntryIntent("com.vendor.gamma", true), true);
  page.syncArkPosedScope();
  const scopeCall = mockRt.napiCalls.find((c) => c.fn === "mergeModuleScope");
  assert.ok(scopeCall);
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setModuleScope").length, 0);
  assert.equal(scopeCall.args[0], "arkposed_core");
  assert.ok(scopeCall.args[1].includes("com.vendor.gamma"));
  assert.ok(scopeCall.args[2].includes("com.vendor.alpha"));
  assert.ok(!scopeCall.args[1].includes("samgr"));
  assert.ok(page.__statusText.get().includes("已同步（2 项）"));

  // Theme & tab clicks via incremental rerender() ONLY (never calling initialRender again)
  page.rerender();
  const darkBtn = findVisibleButtonByAccessibility(root, "切换为浅色");
  assert.ok(darkBtn);
  darkBtn.onClick();
  page.rerender();
  assert.equal(safeBus.getDarkMode(), false);
  assert.equal(safeBus.hasUserThemeOverride(), true);
  assert.equal(root.props.backgroundColor, "#F2F4F7");
  assert.ok(findVisibleButtonByAccessibility(root, "切换为深色"));

  const tab2Btn = findVisibleButtonByText(root, "模块");
  assert.ok(tab2Btn);
  tab2Btn.onClick();
  page.rerender();
  assert.equal(page.__currentTab.get(), 2);

  page.aboutToDisappear();
  page.aboutToAppear();
  safeBus.updateSafeArea(62, 24, 12, 0);
  page.rerender();
  assert.equal(page.__safeTopVp.get(), 62);
  page.aboutToBeDeleted();
});

await runCase("TEST_5_BOX_MODEL_LAYOUT_EMPTY_AND_LONG_BUNDLES_INCREMENTAL", async () => {
  const viewports = [
    { name: "360x800@1.0x", widthVp: 360, fontScale: 1.0, leftVp: 0, rightVp: 0 },
    { name: "360x800@1.75x_eldercare", widthVp: 360, fontScale: 1.75, leftVp: 0, rightVp: 0 },
    { name: "320x700@1.1x_narrow", widthVp: 320, fontScale: 1.1, leftVp: 0, rightVp: 0 },
    { name: "800x360@1.25x_landscape_cutout", widthVp: 800, fontScale: 1.25, leftVp: 34, rightVp: 0 },
  ];
  const defects = [];

  mockRt.statusOverrideRaw = JSON.stringify({
    ok: false,
    status: "error",
    error_code: -22,
    error_stage: "open_ctl",
  });
  mockRt.persistedScopeErrorCode = -22;
  const pageOff = new Index(undefined, {});
  pageOff.aboutToAppear();
  const rootOff = mountPage(pageOff);
  for (const vp of viewports) {
    safeBus.updateSafeArea(48, 24, vp.leftVp, vp.rightVp);
    for (let tab = 0; tab < 4; ++tab) {
      pageOff.__currentTab.set(tab);
      pageOff.rerender();
      auditLayoutTree(rootOff, vp.widthVp, vp.fontScale, defects, `offline:${vp.name}[tab${tab}]`);
    }
  }
  pageOff.aboutToBeDeleted();

  mockRt.statusOverrideRaw = null;
  mockRt.persistedScopeErrorCode = 0;
  mockRt.napiState.profiles = SAMPLE_RUNTIME_PROFILES;
  mockRt.napiState.modules = SAMPLE_RUNTIME_MODULES;
  mockRt.napiState.active_profiles = SAMPLE_RUNTIME_PROFILES.length;
  mockRt.napiState.active_mounts = SAMPLE_RUNTIME_MODULES.length;
  mockRt.persistedScopeText = "bundle:com.very.long.vendor.application.subsystem.target\n";

  const pageOn = new Index(undefined, {});
  pageOn.aboutToAppear();
  const rootOn = mountPage(pageOn);
  for (const vp of viewports) {
    safeBus.updateSafeArea(48, 24, vp.leftVp, vp.rightVp);
    for (let tab = 0; tab < 4; ++tab) {
      pageOn.__currentTab.set(tab);
      pageOn.rerender();
      auditLayoutTree(rootOn, vp.widthVp, vp.fontScale, defects, `online:${vp.name}[tab${tab}]`);

      const textNodes = collectTextNodes(rootOn);
      for (const tn of textNodes) {
        assert.notEqual(tn.props.wordBreak, globalThis.WordBreak.BREAK_ALL);
      }
      if (tab === 1 || tab === 2 || tab === 3) {
        const longTexts = textNodes.filter((tn) =>
          tn.text.includes("com.very.long.vendor.application") ||
          tn.text.includes("runtime_hook_extension_module_long_id")
        );
        for (const lt of longTexts) {
          assert.equal(lt.props.maxLines, 1);
          assert.equal(lt.props.textOverflow?.overflow, globalThis.TextOverflow.Ellipsis);
          assert.equal(lt.props.wordBreak, globalThis.WordBreak.NORMAL);
        }
      }
    }
  }
  assert.deepEqual(defects, [], `Box-model layout defects:\n${defects.join("\n")}`);
  pageOn.aboutToBeDeleted();
});

await runCase("TEST_6_BRIDGE_UNAVAILABLE_AND_KMOD_OFFLINE_TRUTHFUL_STATE", async () => {
  mockRt.staleBridge = false;
  mockRt.statusOverrideRaw = JSON.stringify({
    ok: false,
    status: "error",
    error_code: -22,
    error_stage: "open_ctl",
  });
  mockRt.persistedScopeErrorCode = -22;
  const pageOff = new Index(undefined, {});
  pageOff.aboutToAppear();
  const rootOff = mountPage(pageOff);
  assert.equal(pageOff.__statusText.get(), "");
  assert.equal(pageOff.__toastVisible.get(), false);
  assert.equal(pageOff.__statusState.get(), "error");
  assert.equal(pageOff.profilesData.length, 0);
  assert.equal(pageOff.modulesData.length, 0);
  assert.equal(pageOff.scopeData.length, 0);

  for (let tab = 0; tab < 4; ++tab) {
    pageOff.__currentTab.set(tab);
    pageOff.rerender();
    const textsOff = collectTexts(rootOff);
    for (const bad of ["com.example.cleanapp", "omnisu_font_pack", "org.omnisu.demo.target", "com.ohos.shell"]) {
      assert.ok(!textsOff.some((t) => t.includes(bad)), `Mock leak "${bad}" on tab ${tab}`);
    }
    assert.ok(textsOff.some((t) => t.includes("/vendor_dlkm/lib/modules/omnisu.ko")), `Missing kmod path on tab ${tab}`);
    assert.ok(textsOff.some((t) => t.includes("打开控制节点失败（open_ctl）")), `Missing zh stage desc on tab ${tab}`);
  }
  pageOff.aboutToBeDeleted();

  mockRt.staleBridge = true;
  mockRt.statusOverrideRaw = null;
  const pageStale = new Index(undefined, {});
  pageStale.aboutToAppear();
  const rootStale = mountPage(pageStale);
  const textsStale = collectTexts(rootStale);
  assert.ok(textsStale.some((t) => t === "原生控制桥不可用"));
  assert.ok(textsStale.some((t) => t.includes("桥接状态：离线")));
  pageStale.aboutToBeDeleted();
  mockRt.staleBridge = false;

  mockRt.partialBridgeVer = "9.9.9";
  const pagePartial = new Index(undefined, {});
  pagePartial.aboutToAppear();
  const rootPartial = mountPage(pagePartial);
  const textsPartial = collectTexts(rootPartial);
  assert.ok(textsPartial.some((t) => t.includes("桥接状态：离线")));
  assert.ok(!textsPartial.some((t) => t.includes("9.9.9")));
  pagePartial.aboutToBeDeleted();
  mockRt.partialBridgeVer = null;
});

await runCase("TEST_7_P1_15_STATUS_ERROR_STALE_CACHE_AND_PARTIAL_MOUNT_FAILURE", async () => {
  mockRt.napiState = {
    ok: true,
    status: "ok",
    error_code: 0,
    mounts_available: true,
    abi_version: 2,
    kmod_flags: 15,
    active_profiles: 2,
    active_mounts: 3,
    hdc_mode: "ttl",
    hdc_remaining_ms: 45000,
    safe_mode: 0,
    audit_count: 7,
    modules: [{ id: "live_mod_a", kind: "无痕模块", enabled: true }],
  };
  const page = new Index(undefined, {});
  page.aboutToAppear();
  const root = mountPage(page);
  page.toggleModule(0, false);
  page.rerender();
  const expectedActionMsg = "模块 live_mod_a：已禁用（重启后生效）";
  assert.equal(page.__statusText.get(), expectedActionMsg);
  let texts = collectTexts(root);
  assert.ok(texts.some((t) => t === "已连接"));
  assert.ok(texts.some((t) => t === "2 项"));
  assert.ok(texts.some((t) => t === "3 处"));

  mockRt.statusOverrideRaw = JSON.stringify({
    ok: false,
    status: "error",
    error_code: -5,
    error_stage: "get_mount_at",
    abi_version: 2,
    kmod_flags: 15,
    active_profiles: 2,
    active_mounts: null,
    mounts_available: false,
    hdc_mode: "ttl",
    hdc_remaining_ms: 45000,
    safe_mode: 0,
    audit_count: 7,
  });
  page.refreshStatus();
  page.rerender();
  texts = collectTexts(root);
  assert.ok(texts.some((t) => t === "缓存数据"));
  assert.ok(texts.some((t) => t.includes("状态查询异常（错误 -5，读取挂载失败（get_mount_at））")));
  assert.ok(texts.some((t) => t === "不可用"));
  assert.ok(texts.some((t) => t.includes("HDC 直通 Root：限时（剩余 45 秒） [缓存]")));

  // Recovery stale -> ok with no profiles/modules arrays MUST clear stale modules list (P1-5)
  mockRt.statusOverrideRaw = null;
  delete mockRt.napiState.modules;
  mockRt.napiState.active_mounts = 0;
  page.refreshStatus();
  page.rerender();
  assert.equal(page.modulesData.length, 0, "Stale modules list was not cleared when ok snapshot omitted modules");
  texts = collectTexts(root);
  assert.ok(texts.some((t) => t === "已连接"));
  assert.ok(texts.some((t) => t === "2 项"));
  assert.ok(texts.some((t) => t === "0 处"));
  assert.ok(!texts.some((t) => t.includes("[缓存]")));
  page.aboutToBeDeleted();
});

await runCase("TEST_8_P1_16_SCOPE_LOAD_AND_DIFFERENTIAL_MERGE_PRESERVES_EXTRA_RULES", async () => {
  mockRt.persistedScopeText = [
    "# custom user scope",
    "bundle:com.vendor.extra",
    "uid:20020999",
    "deny_bundle:com.vendor.bank",
    "com.custom.keep.app",
    "",
  ].join("\n");

  const page = new Index(undefined, {});
  page.aboutToAppear();
  mountPage(page);
  assert.equal(page.scopeData.length, 2);
  assert.equal(page.__extraScopeCount.get(), 2);

  mockRt.napiCalls.length = 0;
  page.setScopeEntryIntent("com.vendor.added", true);
  page.syncArkPosedScope();
  const save1 = mockRt.napiCalls.find((c) => c.fn === "mergeModuleScope");
  assert.ok(save1);
  assert.equal(save1.args[1], "com.vendor.added\n");
  assert.ok(mockRt.persistedScopeText.includes("uid:20020999\n"));
  assert.ok(mockRt.persistedScopeText.includes("deny_bundle:com.vendor.bank\n"));

  mockRt.napiCalls.length = 0;
  page.setScopeEntryIntent("com.vendor.added", false);
  page.syncArkPosedScope();
  assert.ok(!mockRt.persistedScopeText.includes("com.vendor.added"));

  const pageA = new Index(undefined, {});
  const pageB = new Index(undefined, {});
  pageA.aboutToAppear();
  pageB.aboutToAppear();
  pageA.setScopeEntryIntent("com.peer.clienta", true);
  pageB.setScopeEntryIntent("com.peer.clientb", true);
  pageA.syncArkPosedScope();
  pageB.syncArkPosedScope();
  assert.ok(mockRt.persistedScopeText.includes("com.peer.clienta\n"));
  assert.ok(mockRt.persistedScopeText.includes("com.peer.clientb\n"));
  pageA.aboutToBeDeleted();
  pageB.aboutToBeDeleted();
  page.aboutToBeDeleted();
});

await runCase("TEST_9_P1_17_BIOMETRIC_TIMEOUT_DISAPPEAR_CLEANUP_AND_REENTRANCY", async () => {
  mockRt.napiState.profiles = SAMPLE_RUNTIME_PROFILES;
  mockRt.authNeverResolve = true;
  let observedStatus = "";
  assert.equal(
    await BiometricGate.authenticateForPrivilegedAction("超时校验", {
      timeoutMs: 35,
      onStatus: (st) => { observedStatus = st; },
    }),
    false
  );
  assert.equal(observedStatus, "timeout");
  assert.equal(mockRt.authRequests[0].cancelCalled, true);
  assert.equal(mockRt.authRequests[0].offCalled, true);

  mockRt.authRequests.length = 0;
  const preTok = new AuthCancelToken();
  preTok.cancel();
  assert.equal(await BiometricGate.authenticateForPrivilegedAction("预取消", { cancelToken: preTok }), false);
  assert.equal(mockRt.authRequests.length, 0);

  const page = new Index(undefined, {});
  page.aboutToAppear();
  mountPage(page);
  page.setAuthTimeoutMs(35);
  mockRt.authNeverResolve = true;
  await page.switchHdcMode(3, 0, "永久");
  assert.equal(page.__authBusy.get(), false);
  assert.equal(page.__statusText.get(), "生物识别 ATL3 验证超时");

  mockRt.authNeverResolve = false;
  mockRt.authDefer = true;
  mockRt.authResultCode = 12500000;
  mockRt.authRequests.length = 0;
  mockRt.napiCalls.length = 0;
  page.setAuthTimeoutMs(5000);
  const p1 = page.switchHdcMode(2, 0, "本次启动");
  const p2 = page.applyProfile(0);
  assert.equal(mockRt.authRequests.length, 1);
  mockRt.pendingAuthResolver();
  await Promise.all([p1, p2]);
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setHdcMode").length, 1);
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "upsertProfile").length, 0);

  mockRt.authDefer = true;
  mockRt.authRequests.length = 0;
  mockRt.napiCalls.length = 0;
  const pDisappear = page.switchHdcMode(3, 0, "永久");
  const lateResolve1 = mockRt.pendingAuthResolver;
  page.aboutToDisappear();
  assert.equal(mockRt.authRequests[0].cancelCalled, true);
  if (lateResolve1) lateResolve1();
  await pDisappear;
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setHdcMode").length, 0);

  page.aboutToAppear();
  mockRt.authRequests.length = 0;
  const pDel = page.applyProfile(0);
  const lateResolve2 = mockRt.pendingAuthResolver;
  page.aboutToBeDeleted();
  let postDeleteMutations = 0;
  for (const obs of page.obsList) obs.set = () => { postDeleteMutations += 1; };
  if (lateResolve2) lateResolve2();
  await pDel;
  assert.equal(postDeleteMutations, 0);
});

await runCase("TEST_10_P1_16_FIRST_LOAD_FAILURE_AND_ABSENT_CONCURRENCY", async () => {
  mockRt.persistedScopeText = null;
  mockRt.persistedScopeErrorCode = -13;
  const pageB = new Index(undefined, {});
  pageB.aboutToAppear();
  const rootB = mountPage(pageB);
  pageB.__currentTab.set(3);
  pageB.rerender();
  assert.equal(pageB.__scopeLoadState.get(), "load_failed");
  const failTexts = collectTexts(rootB);
  assert.ok(failTexts.some((t) => t.includes("/data/omnisu/modules/arkposed_core/spawnisk/scope.conf")));
  assert.ok(failTexts.some((t) => t.includes("ArkPosed 作用域加载失败（错误 -13）")));

  mockRt.napiCalls.length = 0;
  pageB.syncArkPosedScope();
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "mergeModuleScope").length, 0);

  pageB.setScopeEntryIntent("com.vendor.explicit", true);
  pageB.syncArkPosedScope();
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "mergeModuleScope").length, 0);

  mockRt.persistedScopeErrorCode = 0;
  mockRt.persistedScopeText = "# peer\nuid:20020777\nbundle:com.peer.trusted.app\n";
  assert.equal(pageB.loadArkPosedScope(), true);
  pageB.rerender();
  pageB.syncArkPosedScope();
  assert.ok(mockRt.persistedScopeText.includes("bundle:com.peer.trusted.app\n"));
  assert.ok(mockRt.persistedScopeText.includes("com.vendor.explicit\n"));
  pageB.aboutToBeDeleted();
});

await runCase("TEST_11_P0_9_SOURCE_HYGIENE_AND_COLOR_RESOURCES", async () => {
  const etsFiles = [];
  (function walk(dir) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (ent.name.endsWith(".ets")) etsFiles.push(full);
    }
  })(ETS_ROOT);
  const forbidden = [
    "com.example.cleanapp",
    "omnisu_font_pack",
    "org.omnisu.demo.target",
    "com.ohos.shell",
    "6.18.67-4k/omnisu.ko",
    "WordBreak.BREAK_ALL",
    "omnisu profile list",
    "isStatusBarLightIcon",
    "isNavigationBarLightIcon",
    "限时15m",
    "限时15分",
    "（API 101）",
    "） 。",
    ") 。",
    "状态: ",
    "规则文件: ",
    "模块路径: ",
    "桥接状态: ",
    "\u00b7",
  ];
  for (const fp of etsFiles) {
    const src = fs.readFileSync(fp, "utf-8");
    for (const pat of forbidden) {
      assert.ok(!src.includes(pat), `Forbidden literal "${pat}" found in ${fp}`);
    }
  }

  // Zero dead color keys; base start_window_background aligns with light theme (#F2F4F7)
  const baseObj = JSON.parse(fs.readFileSync(path.join(RES_ROOT, "base/element/color.json"), "utf-8"));
  const darkObj = JSON.parse(fs.readFileSync(path.join(RES_ROOT, "dark/element/color.json"), "utf-8"));
  assert.deepEqual(baseObj.color, [{ name: "start_window_background", value: "#F2F4F7" }]);
  assert.deepEqual(darkObj.color, [{ name: "start_window_background", value: "#000000" }]);
});

await runCase("TEST_12_P0_1_P0_2_INCREMENTAL_OFFLINE_RETRY_AND_DIAGNOSTIC_DISAPPEAR", async () => {
  mockRt.statusOverrideRaw = JSON.stringify({
    ok: false,
    status: "error",
    error_code: -22,
    error_stage: "open_ctl",
  });
  mockRt.persistedScopeErrorCode = -22;

  const page = new Index(undefined, {});
  page.aboutToAppear();
  const root = mountPage(page);

  let ovTexts = collectTexts(root);
  assert.ok(ovTexts.some((t) => t.includes("内核模块未加载或控制通道不可达")));
  assert.ok(ovTexts.some((t) => t.includes("错误 -22")));

  // Dynamic error code update via incremental rerender() ONLY (diagnostic card closures!)
  mockRt.statusOverrideRaw = JSON.stringify({
    ok: false,
    status: "error",
    error_code: -13,
    error_stage: "open_ctl",
  });
  page.refreshAll();
  page.rerender();
  ovTexts = collectTexts(root);
  assert.ok(ovTexts.some((t) => t.includes("错误 -13")), `Diagnostic card did not refresh err code: ${ovTexts.join(" | ")}`);

  // Click real "重新检测" button while backend transitions to online
  const retryBtn = findVisibleButtonByText(root, "重新检测");
  assert.ok(retryBtn && typeof retryBtn.onClick === "function");
  mockRt.statusOverrideRaw = null;
  mockRt.persistedScopeErrorCode = 0;
  mockRt.napiState.profiles = SAMPLE_RUNTIME_PROFILES;
  mockRt.napiState.modules = SAMPLE_RUNTIME_MODULES;
  mockRt.napiState.active_profiles = SAMPLE_RUNTIME_PROFILES.length;
  mockRt.napiState.active_mounts = SAMPLE_RUNTIME_MODULES.length;
  mockRt.persistedScopeText = "bundle:com.live.real.app\n";

  retryBtn.onClick();
  page.rerender(); // STRICT: incremental rerender() ONLY!

  ovTexts = collectTexts(root);
  assert.ok(!ovTexts.some((t) => t.includes("内核模块未加载或控制通道不可达")), "Diagnostic card failed to disappear on incremental rerender");
  assert.ok(ovTexts.some((t) => t === "已连接"));

  page.__currentTab.set(1);
  page.rerender();
  assert.ok(collectTexts(root).some((t) => t === "com.runtime.terminal.host"));
  assert.ok(collectTexts(root).some((t) => t === "com.very.long.vendor.application.subsystem.target"));

  page.__currentTab.set(2);
  page.rerender();
  assert.ok(collectTexts(root).some((t) => t === "runtime_overlay_sample_module"));

  page.__currentTab.set(3);
  page.rerender();
  assert.ok(collectTexts(root).some((t) => t === "com.live.real.app"));
  page.aboutToBeDeleted();
});

await runCase("TEST_13_P0_1_P0_2_INCREMENTAL_SHRINK_AND_THEME_TOGGLE_NO_CRASH", async () => {
  mockRt.napiState.profiles = SAMPLE_RUNTIME_PROFILES;
  mockRt.napiState.modules = SAMPLE_RUNTIME_MODULES;
  mockRt.napiState.active_profiles = 2;
  mockRt.napiState.active_mounts = 2;
  mockRt.persistedScopeText = "bundle:com.scope.one\nbundle:com.scope.two\n";

  const page = new Index(undefined, {});
  page.aboutToAppear();
  const root = mountPage(page);

  // Confirm initial 2 items rendered on Tab 1
  page.__currentTab.set(1);
  page.rerender();
  assert.ok(collectTexts(root).some((t) => t === "com.runtime.terminal.host"));
  assert.ok(collectTexts(root).some((t) => t === "com.very.long.vendor.application.subsystem.target"));

  // Shrink 2 -> 1 across ALL 3 lists and toggle Dark -> Light via incremental rerender() ONLY
  mockRt.napiState.profiles = [SAMPLE_RUNTIME_PROFILES[0]];
  mockRt.napiState.modules = [SAMPLE_RUNTIME_MODULES[0]];
  mockRt.napiState.active_profiles = 1;
  mockRt.napiState.active_mounts = 1;
  mockRt.persistedScopeText = "bundle:com.scope.one\n";
  page.refreshAll();
  page.rerender();
  assert.ok(collectTexts(root).some((t) => t === "com.runtime.terminal.host"));
  assert.ok(!collectTexts(root).some((t) => t === "com.very.long.vendor.application.subsystem.target"));

  const darkBtn = findVisibleButtonByAccessibility(root, "切换为浅色");
  assert.ok(darkBtn);
  darkBtn.onClick();
  page.rerender(); // Would throw undefined.get() TypeError under old index obs[] model!
  assert.equal(root.props.backgroundColor, "#F2F4F7");
  assert.ok(collectTexts(root).some((t) => t === "com.runtime.terminal.host"));

  // Shrink 1 -> 0 across ALL 3 lists and toggle Light -> Dark via incremental rerender() ONLY
  mockRt.napiState.profiles = [];
  mockRt.napiState.modules = [];
  mockRt.napiState.active_profiles = 0;
  mockRt.napiState.active_mounts = 0;
  mockRt.persistedScopeText = null;
  page.refreshAll();
  page.rerender();
  assert.ok(collectTexts(root).some((t) => t.includes("暂无应用授权配置")));

  const lightBtn = findVisibleButtonByAccessibility(root, "切换为深色");
  assert.ok(lightBtn);
  lightBtn.onClick();
  page.rerender();
  assert.equal(root.props.backgroundColor, "#000000");

  page.__currentTab.set(2);
  page.rerender();
  assert.ok(collectTexts(root).some((t) => t.includes("暂无可显示的模块")));

  page.__currentTab.set(3);
  page.rerender();
  assert.ok(collectTexts(root).some((t) => t.includes("暂无作用域应用")));

  page.aboutToBeDeleted();
});

await runCase("TEST_14_P1_1_P1_2_ENOENT_SCOPE_OFFLINE_KMOD_AND_REAL_CLI_HINT", async () => {
  // Case A: kmod offline (open_ctl -22) AND scope.conf ENOENT (ok:true, exists:false)
  mockRt.statusOverrideRaw = JSON.stringify({
    ok: false,
    status: "error",
    error_code: -22,
    error_stage: "open_ctl",
  });
  mockRt.persistedScopeText = null;
  mockRt.persistedScopeErrorCode = 0;

  const page = new Index(undefined, {});
  page.aboutToAppear();
  const root = mountPage(page);
  page.__currentTab.set(3);
  page.rerender();

  let texts = collectTexts(root);
  assert.ok(texts.some((t) => t.includes("内核模块未加载或控制通道不可达")), "Tab 3 must show kmod offline diagnostic even on scope ENOENT");
  assert.ok(texts.some((t) => t.includes("/vendor_dlkm/lib/modules/omnisu.ko")));
  assert.ok(!texts.some((t) => t.includes("scope.conf")), "Tab 3 empty state must hide raw scope.conf path by default");
  const viewPathBtn = findVisibleButtonByText(root, "查看");
  assert.ok(viewPathBtn);
  viewPathBtn.onClick();
  page.rerender();
  assert.ok(collectTexts(root).some((t) => t.includes("/data/omnisu/modules/arkposed_core/spawnisk/scope.conf")));
  assert.ok(findVisibleButtonByText(root, "重新检测"));

  // Case B: kmod online with active_profiles=3 but no list payload -> clean summary card, CLI hint behind toggle
  mockRt.statusOverrideRaw = null;
  mockRt.napiState.active_profiles = 3;
  mockRt.napiState.active_mounts = 0;
  page.refreshAll();
  page.switchTab(1);
  page.rerender();
  texts = collectTexts(root);
  assert.ok(texts.some((t) => t.includes("已登记 3 条授权配置")));
  assert.ok(!texts.some((t) => t.includes("omnisu profile get --uid <UID>")), "CLI command must not be dumped in empty card by default");
  const hintBtn = findVisibleButtonByText(root, "排查提示");
  assert.ok(hintBtn);
  hintBtn.onClick();
  page.rerender();
  texts = collectTexts(root);
  assert.ok(texts.some((t) => t.includes("omnisu profile get --uid <UID>")));
  assert.ok(!collectTextsAll(root).some((t) => t.includes("omnisu profile list")));
  page.aboutToBeDeleted();
});

await runCase("TEST_15_BIOMETRIC_NOT_ENROLLED_CLEAR_ZH_PROMPT", async () => {
  // Case A: Both FP & PIN report NOT_ENROLLED (12500010) via getAvailableStatus -> clear Chinese prompt, no widget
  mockRt.statusOverrideRaw = null;
  mockRt.authRequests.length = 0;
  mockRt.napiCalls.length = 0;
  mockRt.authAvailableFn = (_type, _lvl) => {
    const err = new Error("not_enrolled");
    err.code = 12500010;
    throw err;
  };
  const page = new Index(undefined, {});
  page.aboutToAppear();
  await page.switchHdcMode(3, 0, "永久");
  assert.equal(mockRt.authRequests.length, 0);
  assert.equal(page.__statusText.get(), "开启前请先在系统设置中设置锁屏密码或指纹（ATL3）");
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setHdcMode").length, 0);

  // Case B: FP NOT_ENROLLED but PIN available -> must proceed to auth widget normally
  mockRt.authAvailableFn = (type, _lvl) => {
    if (type === 4) {
      const err = new Error("fp_not_enrolled");
      err.code = 12500010;
      throw err;
    }
  };
  mockRt.authResultCode = 12500000;
  await page.switchHdcMode(3, 0, "永久");
  assert.equal(mockRt.authRequests.length, 1);
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setHdcMode").length, 1);

  // Case C: onResult returns NOT_ENROLLED (12500010) -> clear Chinese prompt
  mockRt.authAvailableFn = null;
  mockRt.authResultCode = 12500010;
  await page.switchHdcMode(2, 0, "本次启动");
  assert.equal(page.__statusText.get(), "开启前请先在系统设置中设置锁屏密码或指纹（ATL3）");

  // Case D: start() throws { code: 12500010 } -> clear Chinese prompt
  mockRt.authResultCode = 12500000;
  mockRt.authStartThrowObj = { code: 12500010, message: "not enrolled" };
  await page.switchHdcMode(1, 900, "限时 900 秒");
  mockRt.authStartThrowObj = null;
  assert.equal(page.__statusText.get(), "开启前请先在系统设置中设置锁屏密码或指纹（ATL3）");

  // Case E: LOCKED (12500009) -> clear Chinese prompt
  mockRt.authResultCode = 12500009;
  await page.switchHdcMode(3, 0, "永久");
  assert.equal(page.__statusText.get(), "生物识别已暂时锁定，请稍后再试");

  // Case F: PIN_EXPIRED (12500013) via onResult & getAvailableStatus -> clear Chinese prompt
  mockRt.authResultCode = 12500013;
  await page.switchHdcMode(3, 0, "永久");
  assert.equal(page.__statusText.get(), "开启前请先在系统设置中设置锁屏密码或指纹（ATL3）");
  mockRt.authRequests.length = 0;
  mockRt.authAvailableFn = (_type, _lvl) => {
    const err = new Error("pin_expired");
    err.code = 12500013;
    throw err;
  };
  await page.switchHdcMode(2, 0, "本次启动");
  assert.equal(mockRt.authRequests.length, 0);
  assert.equal(page.__statusText.get(), "开启前请先在系统设置中设置锁屏密码或指纹（ATL3）");

  // Case G: applyProfileByKey under NOT_ENROLLED / PIN_EXPIRED / LOCKED never calls upsertProfile
  mockRt.napiState.profiles = [{ uid: 20010, bundleName: "com.example.test", allowSu: true, unmountModules: false, capsHex: "0x0" }];
  mockRt.napiState.active_profiles = 1;
  page.refreshStatus();
  mockRt.napiCalls.length = 0;
  await page.applyProfileByKey("com.example.test:20010");
  assert.equal(page.__statusText.get(), "开启前请先在系统设置中设置锁屏密码或指纹（ATL3）");
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "upsertProfile").length, 0);

  mockRt.authAvailableFn = null;
  mockRt.authResultCode = 12500013;
  await page.applyProfileByKey("com.example.test:20010");
  assert.equal(page.__statusText.get(), "开启前请先在系统设置中设置锁屏密码或指纹（ATL3）");
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "upsertProfile").length, 0);

  mockRt.authResultCode = 12500009;
  await page.applyProfileByKey("com.example.test:20010");
  assert.equal(page.__statusText.get(), "生物识别已暂时锁定，请稍后再试");
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "upsertProfile").length, 0);

  mockRt.authAvailableFn = null;
  mockRt.authStartThrowObj = null;
  page.aboutToBeDeleted();
});

await runCase("TEST_16_HDC_PERMANENT_COUNTDOWN_BOUNDARIES", async () => {
  const { formatHdcRemainingSuffix } = indexMod;
  assert.equal(typeof formatHdcRemainingSuffix, "function");

  const UINT64_MAX_APPROX = 18446744073709551615;
  const UINT64_MAX_DIV_1000 = 18446744073709551;

  // Direct helper boundary matrix: 0, 60ms, 60s, UINT64_MAX, UINT64_MAX/1000, MAX_SAFE_INTEGER
  assert.equal(formatHdcRemainingSuffix("ttl", 0), "");
  assert.equal(formatHdcRemainingSuffix("ttl", -1000), "");
  assert.equal(formatHdcRemainingSuffix("ttl", 60), "");
  assert.equal(formatHdcRemainingSuffix("ttl", 999), "");
  assert.equal(formatHdcRemainingSuffix("ttl", 1000), "（剩余 1 秒）");
  assert.equal(formatHdcRemainingSuffix("ttl", 60000), "（剩余 60 秒）");
  assert.equal(formatHdcRemainingSuffix("ttl", 45000), "（剩余 45 秒）");
  assert.equal(formatHdcRemainingSuffix("ttl", 31536000000), "（剩余 31536000 秒）");
  assert.equal(formatHdcRemainingSuffix("ttl", Number.MAX_SAFE_INTEGER - 1), "（剩余 9007199254740 秒）");
  assert.equal(formatHdcRemainingSuffix("ttl", Number.MAX_SAFE_INTEGER), "");
  assert.equal(formatHdcRemainingSuffix("ttl", UINT64_MAX_DIV_1000), "");
  assert.equal(formatHdcRemainingSuffix("ttl", UINT64_MAX_APPROX), "");
  assert.equal(formatHdcRemainingSuffix("ttl", NaN), "");
  assert.equal(formatHdcRemainingSuffix("ttl", Infinity), "");
  assert.equal(formatHdcRemainingSuffix("ttl", -Infinity), "");

  for (const nonTtlMode of ["permanent", "boot", "off", "unknown"]) {
    assert.equal(formatHdcRemainingSuffix(nonTtlMode, 0), "");
    assert.equal(formatHdcRemainingSuffix(nonTtlMode, 60000), "");
    assert.equal(formatHdcRemainingSuffix(nonTtlMode, UINT64_MAX_DIV_1000), "");
    assert.equal(formatHdcRemainingSuffix(nonTtlMode, UINT64_MAX_APPROX), "");
    assert.equal(formatHdcRemainingSuffix(nonTtlMode, Number.MAX_SAFE_INTEGER), "");
  }

  // Rendered ViewPU checks with raw JSON payloads matching kernel u64 serialization
  const mkRaw = (mode, remMsRaw, extra = "") =>
    `{"ok":true,"status":"ok","error_code":0,"mounts_available":true,` +
    `"abi_version":2,"kmod_flags":1023,"active_profiles":1,"active_mounts":0,` +
    `"hdc_mode":"${mode}","hdc_remaining_ms":${remMsRaw},"safe_mode":0,"audit_count":1${extra}}`;

  const page = new Index(undefined, {});
  page.aboutToAppear();
  const root = mountPage(page);

  const cases = [
    { mode: "permanent", raw: "18446744073709551615", exact: "HDC 直通 Root：永久", forbid: ["剩余", "18446744073709552"] },
    { mode: "permanent", raw: "18446744073709551", exact: "HDC 直通 Root：永久", forbid: ["剩余"] },
    { mode: "permanent", raw: "60000", exact: "HDC 直通 Root：永久", forbid: ["剩余"] },
    { mode: "boot", raw: "18446744073709551615", exact: "HDC 直通 Root：本次开机", forbid: ["剩余", "18446744073709552"] },
    { mode: "off", raw: "60000", exact: "HDC 直通 Root：关闭", forbid: ["剩余"] },
    { mode: "ttl", raw: "0", exact: "HDC 直通 Root：限时", forbid: ["剩余"] },
    { mode: "ttl", raw: "60", exact: "HDC 直通 Root：限时", forbid: ["剩余"] },
    { mode: "ttl", raw: "60000", exact: "HDC 直通 Root：限时（剩余 60 秒）", forbid: [] },
    { mode: "ttl", raw: String(Number.MAX_SAFE_INTEGER), exact: "HDC 直通 Root：限时", forbid: ["剩余"] },
    { mode: "ttl", raw: "18446744073709551", exact: "HDC 直通 Root：限时", forbid: ["剩余"] },
    { mode: "ttl", raw: "18446744073709551615", exact: "HDC 直通 Root：限时", forbid: ["剩余", "18446744073709552"] },
  ];

  for (const c of cases) {
    mockRt.statusOverrideRaw = mkRaw(c.mode, c.raw);
    page.refreshStatus();
    page.rerender();
    const texts = collectTexts(root);
    assert.ok(texts.includes(c.exact), `mode=${c.mode} raw=${c.raw}: expected exact '${c.exact}', got ${JSON.stringify(texts.filter((t) => t.startsWith("HDC 直通")))}`);
    for (const bad of c.forbid) {
      assert.ok(!texts.some((t) => t.includes(bad)), `mode=${c.mode} raw=${c.raw}: forbidden substring '${bad}' appeared`);
    }
  }

  // Stale cache under permanent sentinel stays clean with [缓存]
  mockRt.statusOverrideRaw = mkRaw("permanent", "18446744073709551615");
  page.refreshStatus();
  mockRt.statusOverrideRaw = JSON.stringify({ ok: false, status: "error", error_code: -5, error_stage: "get_info" });
  page.refreshStatus();
  page.rerender();
  const staleTexts = collectTexts(root);
  assert.ok(staleTexts.includes("HDC 直通 Root：永久 [缓存]"));
  assert.ok(!staleTexts.some((t) => t.includes("剩余") || t.includes("18446744073709552")));

  mockRt.statusOverrideRaw = null;
  page.aboutToBeDeleted();
});

await runCase("TEST_17_SIX_UI_POLISH_ITEMS", async () => {
  mockRt.statusOverrideRaw = null;
  mockRt.napiState.abi_version = 2;
  mockRt.napiState.kmod_flags = 0x3ff;
  mockRt.napiState.active_profiles = 1;
  mockRt.napiState.active_mounts = 0;
  mockRt.napiState.hdc_mode = "permanent";
  mockRt.napiState.hdc_remaining_ms = 0;
  mockRt.napiState.safe_mode = 0;
  mockRt.napiState.audit_count = 1;
  mockRt.napiState.profiles = [];
  mockRt.napiState.modules = [];
  mockRt.persistedScopeText = null;
  mockRt.persistedScopeErrorCode = 0;

  const page = new Index(undefined, {});
  page.aboutToAppear();
  const root = mountPage(page);

  // Item 5: Header has dual pure-icon circular buttons (refresh + theme); zero bottom divider; no dup refresh in Card 1
  const headerNode = root.children[0];
  assert.equal(headerNode.props.border, undefined, "Header must not have hard bottom border");
  const headerButtons = findButtons(headerNode);
  assert.equal(headerButtons.length, 2, "Header should hold refresh + theme icon buttons");
  assert.ok(findVisibleButtonByAccessibility(headerNode, "刷新状态"));
  assert.ok(findVisibleButtonByAccessibility(headerNode, "切换为浅色"));
  assert.equal(findVisibleButtonByText(root, "刷新"), null);

  // Item 5: Bottom nav has zero 01/02/03/04 prefixes and uses SymbolGlyphs
  const navTexts = collectTexts(root.children.at(-1));
  for (const bad of ["01", "02", "03", "04"]) {
    assert.ok(!navTexts.includes(bad), `Nav bar must not show raw prefix '${bad}'`);
  }
  assert.deepEqual(navTexts, ["总览", "授权", "模块", "ArkPosed"]);

  // Item 6: Natural HDC mode labels & restrained amber (#332100/#FFB74D dark, #FFF3E0/#C25E00 light)
  for (const lbl of ["关闭", "15 分钟", "本次开机", "永久"]) {
    assert.ok(findVisibleButtonByText(root, lbl), `Missing HDC label '${lbl}'`);
  }
  const permBtn = findVisibleButtonByText(root, "永久");
  assert.equal(permBtn.props.backgroundColor, "#332100");
  assert.equal(permBtn.children[0].props.fontColor, "#FFB74D");

  // Item 4: Default overview hides raw debug masks & 0/1 flags until expanded
  let ovTexts = collectTexts(root);
  assert.ok(!ovTexts.some((t) => t.includes("0x3ff") || t.includes("ABI v") || t.includes("安全模式: 0")));
  assert.ok(ovTexts.includes("关闭"));
  const expandTechBtn = findVisibleButtonByText(root, "展开");
  assert.ok(expandTechBtn);
  expandTechBtn.onClick();
  page.rerender();
  ovTexts = collectTexts(root);
  assert.ok(ovTexts.some((t) => t.includes("ABI 版本：v2") && t.includes("0x3ff")));

  // Item 1: Operation toast appears transiently and clears immediately on tab switch
  mockRt.authResultCode = 12500000;
  await page.switchHdcMode(0, 0, "关闭");
  page.rerender();
  assert.equal(page.__toastVisible.get(), true);
  assert.equal(page.__statusText.get(), "HDC 模式已更新：关闭");
  const tab3Btn = findVisibleButtonByText(root, "ArkPosed");
  assert.ok(tab3Btn);
  tab3Btn.onClick();
  page.rerender();
  assert.equal(page.__currentTab.get(), 3);
  assert.equal(page.__toastVisible.get(), false, "Toast must clear on tab switch");

  // Item 4: ArkPosed empty state disables Sync primary button and blocks clicks
  const t3Texts = collectTexts(root);
  assert.ok(t3Texts.includes("ArkPosed 作用域隔离"));
  assert.ok(!t3Texts.some((t) => t.includes("API 101")));
  assert.ok(!t3Texts.some((t) => t.includes("scope.conf")));
  const syncBtnEmpty = findVisibleButtonByText(root, "同步作用域至 Spawnisk");
  assert.ok(syncBtnEmpty);
  assert.equal(syncBtnEmpty.props.enabled, false);
  mockRt.napiCalls.length = 0;
  syncBtnEmpty.onClick();
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "mergeModuleScope").length, 0);

  // Adding a real scope entry enables Sync primary button
  page.setScopeEntryIntent("com.sample.hook", true);
  page.rerender();
  const syncBtnActive = findVisibleButtonByText(root, "同步作用域至 Spawnisk");
  assert.equal(syncBtnActive.props.enabled, true);

  page.aboutToBeDeleted();
});

await runCase("TEST_18_INDUSTRIAL_UI_SPEC_CHECKS", async () => {
  const indexSrc = fs.readFileSync(path.join(ETS_ROOT, "pages/Index.ets"), "utf-8");
  const indexCode = indexSrc.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(?<!:)\/\/[^\n]*/g, " ");
  assert.ok(!indexCode.includes("renderNavIcon"), "Legacy hand-drawn renderNavIcon must be removed");
  assert.ok(!indexCode.includes("#A64B00") && !indexCode.includes("#B45309"), "Muddy brown permanent color must be removed");
  assert.ok(!indexCode.includes("HDC 直通 Root:"), "Half-width colon after HDC 直通 Root forbidden");
  assert.ok(!indexCode.includes("SymbolGlyph.pop("), "Forbidden SymbolGlyph.pop()");
  assert.ok(!indexCode.includes("Divider.pop("), "Forbidden Divider.pop()");
  assert.ok(!/border\(\{\s*width:\s*1\b/.test(indexCode), "1px wireframe card borders must be removed");

  // Dark + light system bar color contract via theme toggle
  mockRt.statusOverrideRaw = null;
  mockRt.napiState.hdc_mode = "permanent";
  mockRt.napiState.profiles = [];
  mockRt.napiState.modules = [];
  mockRt.persistedScopeText = null;
  mockRt.persistedScopeErrorCode = 0;

  const barCalls = [];
  const mockWin = {
    setWindowBackgroundColor() {},
    setWindowSystemBarProperties(p) { barCalls.push(p); return Promise.resolve(); },
  };
  safeBus.registerMainWindow(mockWin);
  const page = new Index(undefined, {});
  page.aboutToAppear();
  const root = mountPage(page);

  assert.equal(barCalls.at(-1).statusBarContentColor, "#FFFFFF");
  assert.equal(barCalls.at(-1).navigationBarContentColor, "#FFFFFF");

  // Nav bar renders 4 SymbolGlyphs (22vp, type 40000, transparent button bg, 0.5vp top hairline)
  const navBar = root.children.at(-1);
  assert.equal(navBar.props.border.width.top, 0.5);
  const navBtns = findButtons(navBar);
  assert.equal(navBtns.length, 4);
  for (const nb of navBtns) {
    assert.equal(nb.props.backgroundColor, "#00000000");
  }
  const navGlyphs = [];
  (function walk(n) {
    if (!n) return;
    if (n.kind === "SymbolGlyph") navGlyphs.push(n);
    for (const c of (n.children || [])) walk(c);
  })(navBar);
  assert.equal(navGlyphs.length, 4);
  for (const g of navGlyphs) {
    assert.equal(g.props.fontSize, 22);
    assert.equal(g.res.type, 40000);
  }
  // Tab 0 active filled (checkmark_shield_fill=125832261), Tab 1 inactive outlined (key_shield=125832267)
  assert.equal(navGlyphs[0].res.id, 125832261);
  assert.equal(navGlyphs[1].res.id, 125832267);

  // Segmented control track height=40vp & segments=34vp
  const permBtn = findVisibleButtonByText(root, "永久");
  assert.ok(permBtn && permBtn.parent);
  assert.equal(permBtn.parent.props.height, 40);
  assert.equal(permBtn.props.height, 34);
  assert.equal(permBtn.props.backgroundColor, "#332100");
  assert.equal(permBtn.children[0].props.fontColor, "#FFB74D");

  // Toggle to light mode -> verifies #182431 bar content + #FFF3E0/#C25E00 permanent amber
  const themeBtn = findVisibleButtonByAccessibility(root.children[0], "切换为浅色");
  assert.ok(themeBtn);
  themeBtn.onClick();
  page.rerender();
  assert.equal(barCalls.at(-1).statusBarContentColor, "#182431");
  assert.equal(barCalls.at(-1).navigationBarContentColor, "#182431");
  assert.equal(permBtn.props.backgroundColor, "#FFF3E0");
  assert.equal(permBtn.children[0].props.fontColor, "#C25E00");

  // Header height=56vp, 2 pure-icon circle buttons (40x40vp)
  const hdrRow = root.children[0].children[0];
  assert.equal(hdrRow.props.height, 56);
  const hdrBtns = findButtons(hdrRow);
  assert.equal(hdrBtns.length, 2);
  for (const hb of hdrBtns) {
    assert.equal(hb.props.width, 40);
    assert.equal(hb.props.height, 40);
  }

  // Hero metric brick typography: value 22fp / 600, label 12fp
  const metricValues = collectTextNodes(root).filter((t) => t.props.fontSize === 22 && t.props.fontWeight === 600);
  assert.equal(metricValues.length, 4);

  // Zero double spaces in rendered UI text across all tabs
  for (let tabIdx = 0; tabIdx < 4; ++tabIdx) {
    page.switchTab(tabIdx);
    page.rerender();
    for (const txt of collectTexts(root)) {
      assert.ok(!txt.includes("  "), `Double space in tab ${tabIdx} UI text: ${JSON.stringify(txt)}`);
    }
  }

  // ArkPosed tab: no cardBg-inside-cardBg double nesting & disabled sync button opacity=0.38
  page.switchTab(3);
  page.rerender();
  const t3Node = root.children[1].children[0].children[3];
  const cardBgHex = safeBus.getThemePalette(false).cardBg;
  let nestedCardFound = false;
  (function walkCard(n, insideCard) {
    if (!n || (n.props && n.props.visibility === globalThis.Visibility.None)) return;
    const isCard = n.kind === "Column" && n.props.backgroundColor === cardBgHex;
    if (isCard && insideCard) nestedCardFound = true;
    for (const c of (n.children || [])) walkCard(c, insideCard || isCard);
  })(t3Node, false);
  assert.equal(nestedCardFound, false, "ArkPosed tab must not nest cardBg inside cardBg");
  const syncBtn = findVisibleButtonByText(root, "同步作用域至 Spawnisk");
  assert.ok(syncBtn);
  assert.equal(syncBtn.props.enabled, false);
  assert.equal(syncBtn.props.opacity, 0.38);

  safeBus.registerMainWindow(undefined);
  page.aboutToBeDeleted();

  // P0-4 lock: all 12 OMNISU_SYMBOL IDs match verified .130 SP10 SystemResources.hap & id_defined.json
  const symMatch = indexCode.match(/const OMNISU_SYMBOL\s*=\s*\{([\s\S]*?)\}\s*as const;/);
  assert.ok(symMatch, "OMNISU_SYMBOL block missing in Index.ets");
  const parsedSyms = Object.fromEntries(
    [...symMatch[1].matchAll(/^\s*([a-z0-9_]+):\s*(\d+),?\s*$/gm)].map((m) => [m[1], Number(m[2])])
  );
  const expectedSyms = {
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
    exclamationmark_triangle_fill: 125832995,
  };
  assert.deepEqual(parsedSyms, expectedSyms, "OMNISU_SYMBOL IDs drifted from .130 SP10 verified mapping");
  const idDefinedPath = process.env.OMNISU_ID_DEFINED ||
    path.join(process.env.HOME || "", ".cache/cadence-ohos-sdk/command-line-tools/sdk/default/openharmony/toolchains/id_defined.json");
  if (fs.existsSync(idDefinedPath)) {
    const idd = JSON.parse(fs.readFileSync(idDefinedPath, "utf-8"));
    const symMap = new Map();
    for (const rec of (idd.record || [])) {
      if (rec.type === "symbol" && typeof rec.name === "string" && typeof rec.order === "number") {
        symMap.set(rec.name, 0x07800000 + rec.order);
      }
    }
    for (const [k, v] of Object.entries(parsedSyms)) {
      assert.equal(symMap.get(k), v, `OMNISU_SYMBOL.${k} mismatch vs id_defined.json`);
    }
  }
});

console.log(`OMNISU_MANAGER_ARKTS_UI_TESTS_PASS=${passed}`);
