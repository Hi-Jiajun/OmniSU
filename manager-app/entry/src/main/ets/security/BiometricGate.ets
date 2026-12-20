// SPDX-License-Identifier: Apache-2.0
/*
 * BiometricGate.ets - Ultrasonic Fingerprint / PIN Secondary Verification Gate
 * (@ohos:userIAM.userAuth, AuthTrustLevel.ATL3) for high-sensitivity mutations
 * such as enabling Non-OFF HDC Direct Root or granting App Profile SU access.
 */
import userAuth from "@ohos:userIAM.userAuth";
import cryptoFramework from "@ohos:security.cryptoFramework";

declare function setTimeout(callback: () => void, delay?: number): number;
declare function clearTimeout(id?: number): void;

const FALLBACK_USER_AUTH_PIN: number = 1;
const FALLBACK_USER_AUTH_FINGERPRINT: number = 4;
const FALLBACK_AUTH_TRUST_LEVEL_ATL3: number = 30000;
const FALLBACK_RESULT_SUCCESS: number = 12500000;
const FALLBACK_RESULT_LOCKED: number = 12500009;
const FALLBACK_RESULT_NOT_ENROLLED: number = 12500010;
const FALLBACK_RESULT_PIN_EXPIRED: number = 12500013;

export const DEFAULT_AUTH_TIMEOUT_MS: number = 30000;
export const MAX_AUTH_TIMEOUT_MS: number = 120000;

export type AuthStatus =
  | "passed"
  | "canceled"
  | "timeout"
  | "disposed"
  | "not_enrolled"
  | "locked"
  | "error";

function extractUserAuthCode(err: any): number | undefined {
  if (!err || typeof err !== "object") {
    return undefined;
  }
  if (typeof err.code === "number" && Number.isFinite(err.code)) {
    return err.code;
  }
  if (typeof err.result === "number" && Number.isFinite(err.result)) {
    return err.result;
  }
  return undefined;
}

export interface AuthOptions {
  readonly timeoutMs?: number;
  readonly cancelToken?: AuthCancelToken;
  readonly onStatus?: (status: AuthStatus) => void;
}

export class AuthCancelToken {
  private canceled: boolean = false;
  private listeners: Array<() => void> = [];

  public isCanceled(): boolean {
    return this.canceled;
  }

  public onCancel(cb: () => void): () => void {
    if (this.canceled) {
      try {
        cb();
      } catch (_eCb) {
      }
      return () => {};
    }
    this.listeners.push(cb);
    return () => {
      const idx = this.listeners.indexOf(cb);
      if (idx >= 0) {
        this.listeners.splice(idx, 1);
      }
    };
  }

  public cancel(): void {
    if (this.canceled) {
      return;
    }
    this.canceled = true;
    const cbs = this.listeners.slice();
    this.listeners.length = 0;
    for (let i = 0; i < cbs.length; ++i) {
      try {
        cbs[i]();
      } catch (_eCb) {
      }
    }
  }
}

function resolveBoundedTimeoutMs(raw?: number): number {
  if (typeof raw === "number" && Number.isFinite(raw) && raw > 0) {
    if (raw > MAX_AUTH_TIMEOUT_MS) {
      return MAX_AUTH_TIMEOUT_MS;
    }
    return Math.floor(raw) >= 1 ? Math.floor(raw) : 1;
  }
  return DEFAULT_AUTH_TIMEOUT_MS;
}

export class BiometricGate {
  private static generateChallenge(): Uint8Array {
    try {
      if (cryptoFramework && typeof cryptoFramework.createRandom === "function") {
        const rand = cryptoFramework.createRandom();
        if (rand && typeof rand.generateRandomSync === "function") {
          const blob = rand.generateRandomSync(16);
          if (blob && blob.data && blob.data.length >= 8 && blob.data.length <= 32) {
            return blob.data;
          }
        }
      }
    } catch (_err) {
    }
    const fallback = new Uint8Array(16);
    const now = Date.now();
    for (let i = 0; i < 16; i++) {
      fallback[i] = ((now >> ((i % 4) * 8)) ^ ((i * 37) + 0x5A)) & 0xff;
    }
    return fallback;
  }

  static authenticateForPrivilegedAction(title: string, options?: AuthOptions): Promise<boolean> {
    const cancelToken = options ? options.cancelToken : undefined;
    const onStatus = options ? options.onStatus : undefined;
    const notifyStatus = (st: AuthStatus): void => {
      if (typeof onStatus === "function") {
        try {
          onStatus(st);
        } catch (_eSt) {
        }
      }
    };

    if (cancelToken && cancelToken.isCanceled()) {
      notifyStatus("disposed");
      return Promise.resolve(false);
    }

    const timeoutMs = resolveBoundedTimeoutMs(options ? options.timeoutMs : undefined);

    return new Promise<boolean>((resolve) => {
      let settled = false;
      let started = false;
      let instance: any = undefined;
      let listenerAttached = false;
      let timerId: number | undefined = undefined;
      let unsubCancel: (() => void) | undefined = undefined;

      const clearTimer = (): void => {
        if (timerId !== undefined) {
          try {
            clearTimeout(timerId);
          } catch (_eClr) {
          }
          timerId = undefined;
        }
      };

      const detachCancel = (): void => {
        if (unsubCancel) {
          try {
            unsubCancel();
          } catch (_eUn) {
          }
          unsubCancel = undefined;
        }
      };

      const cancelNative = (): void => {
        if (!started || !instance) return;
        try {
          if (typeof instance.cancel === "function") {
            instance.cancel();
          }
        } catch (_eCan) {
        }
      };

      const detachListener = (): void => {
        if (!listenerAttached) return;
        listenerAttached = false;
        try {
          if (instance && typeof instance.off === "function") {
            instance.off("result");
          }
        } catch (_eOff) {
        }
      };

      const finish = (ok: boolean, status: AuthStatus, shouldCancelNative: boolean): void => {
        if (settled) return;
        settled = true;
        clearTimer();
        detachCancel();
        if (shouldCancelNative) {
          cancelNative();
        }
        detachListener();
        instance = undefined;
        notifyStatus(status);
        resolve(ok);
      };

      let notEnrolledCode: number = FALLBACK_RESULT_NOT_ENROLLED;
      let lockedCode: number | undefined = undefined;
      let pinExpiredCode: number | undefined = undefined;
      try {
        if (!userAuth || typeof userAuth.getUserAuthInstance !== "function") {
          finish(false, "error", false);
          return;
        }
        const fpType = (userAuth.UserAuthType && typeof userAuth.UserAuthType.FINGERPRINT === "number")
          ? userAuth.UserAuthType.FINGERPRINT
          : FALLBACK_USER_AUTH_FINGERPRINT;
        const pinType = (userAuth.UserAuthType && typeof userAuth.UserAuthType.PIN === "number")
          ? userAuth.UserAuthType.PIN
          : FALLBACK_USER_AUTH_PIN;
        const atl3 = (userAuth.AuthTrustLevel && typeof userAuth.AuthTrustLevel.ATL3 === "number")
          ? userAuth.AuthTrustLevel.ATL3
          : FALLBACK_AUTH_TRUST_LEVEL_ATL3;
        const okCode = (userAuth.UserAuthResultCode && typeof userAuth.UserAuthResultCode.SUCCESS === "number")
          ? userAuth.UserAuthResultCode.SUCCESS
          : FALLBACK_RESULT_SUCCESS;
        notEnrolledCode = (userAuth.UserAuthResultCode && typeof userAuth.UserAuthResultCode.NOT_ENROLLED === "number")
          ? userAuth.UserAuthResultCode.NOT_ENROLLED
          : FALLBACK_RESULT_NOT_ENROLLED;
        lockedCode = (userAuth.UserAuthResultCode && typeof userAuth.UserAuthResultCode.LOCKED === "number")
          ? userAuth.UserAuthResultCode.LOCKED
          : FALLBACK_RESULT_LOCKED;
        pinExpiredCode = (userAuth.UserAuthResultCode && typeof userAuth.UserAuthResultCode.PIN_EXPIRED === "number")
          ? userAuth.UserAuthResultCode.PIN_EXPIRED
          : FALLBACK_RESULT_PIN_EXPIRED;

        if (typeof userAuth.getAvailableStatus === "function") {
          let anyAvailable = false;
          let sawNotEnrolled = false;
          const checkTypes = [fpType, pinType];
          for (let i = 0; i < checkTypes.length; ++i) {
            try {
              userAuth.getAvailableStatus(checkTypes[i], atl3);
              anyAvailable = true;
              break;
            } catch (availErr) {
              const acode = extractUserAuthCode(availErr);
              if (acode === notEnrolledCode ||
                  (pinExpiredCode !== undefined && acode === pinExpiredCode)) {
                sawNotEnrolled = true;
              }
            }
          }
          if (!anyAvailable && sawNotEnrolled) {
            finish(false, "not_enrolled", false);
            return;
          }
        }

        const safeTitle = (title && title.trim().length > 0) ? title.trim() : "确认 OmniSU 特权操作";
        const authParam = {
          challenge: BiometricGate.generateChallenge(),
          authType: [fpType, pinType],
          authTrustLevel: atl3
        };
        const widgetParam = {
          title: safeTitle
        };
        instance = userAuth.getUserAuthInstance(authParam, widgetParam);
        if (!instance || typeof instance.on !== "function" || typeof instance.start !== "function") {
          finish(false, "error", false);
          return;
        }
        instance.on("result", {
          onResult(result: any): void {
            if (settled) return;
            const rcode = (result && typeof result.result === "number") ? result.result : undefined;
            if (rcode === okCode) {
              finish(true, "passed", false);
              return;
            }
            if (rcode === notEnrolledCode ||
                (pinExpiredCode !== undefined && rcode === pinExpiredCode)) {
              finish(false, "not_enrolled", false);
              return;
            }
            if (lockedCode !== undefined && rcode === lockedCode) {
              finish(false, "locked", false);
              return;
            }
            finish(false, "canceled", false);
          }
        });
        listenerAttached = true;

        if (cancelToken) {
          unsubCancel = cancelToken.onCancel(() => {
            finish(false, "disposed", true);
          });
          if (settled) {
            return;
          }
        }

        timerId = setTimeout(() => {
          finish(false, "timeout", true);
        }, timeoutMs);

        started = true;
        instance.start();
      } catch (err) {
        const ecode = extractUserAuthCode(err);
        if (ecode === notEnrolledCode ||
            (pinExpiredCode !== undefined && ecode === pinExpiredCode)) {
          finish(false, "not_enrolled", false);
          return;
        }
        if (lockedCode !== undefined && ecode === lockedCode) {
          finish(false, "locked", false);
          return;
        }
        finish(false, "error", false);
      }
    });
  }
}
