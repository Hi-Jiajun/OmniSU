/* SPDX-License-Identifier: Apache-2.0 */
/*
 * omnisu_mgr_ipc.h - Shared Restricted Manager IPC Protocol (OMSUMGR1),
 * Manager Identity/Namespace Verification, HAP Auto-Anchor Helper, and
 * Shared Module/Scope Validation & Atomic Merge Engine for omnisud and
 * libomnisu_mgr_napi.so.
 *
 * Security invariants:
 *   1. Zero SCM_RIGHTS FD passing on OMSUMGR1 frames (reject any cmsg fd).
 *   2. Manager UID must satisfy valid OHOS App UID range (>= 20000 && != ~0U),
 *      compatible with both user 0 preinstalled apps (e.g. 20001) and user 100
 *      apps (e.g. 20020xxx).
 *   3. Peer verification enforces: SO_PEERCRED + SO_PEERPIDFD liveness,
 *      SO_PEERSEC == {u,o}:r:system_basic_hap:s0[:<sorted c/x MLS>], pinned
 *      /proc/<pid> dirfd starttime stability, status Uid/Gid/NSpid host check,
 *      streaming /proc/<pid>/cmdline exact bundle equality (<= 4096 B, no
 *      trailing non-NUL argv), Fail-Closed /proc/<pid>/uid_map host check, and
 *      installed /data/app/el{1,2}/{0,100}/base/<bundle> directory owner UID
 *      match via O_PATH + fstatat(AT_SYMLINK_NOFOLLOW). No full /proc scan or
 *      /proc/<pid>/ns/ probing is performed.
 *   4. Zero chmod/fchmod/abort/__assert_fail; all opens use O_CLOEXEC|O_NOFOLLOW.
 */
#ifndef OMNISU_MGR_IPC_H
#define OMNISU_MGR_IPC_H

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef O_PATH
#define O_PATH 010000000
#endif

#include "omnisu_config_io.h"
#include "omnisu_core_logic.h"
#include "omnisu_hap_cms.h"
#include "omnisu_uapi.h"
#include "spawnisk_api.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef OMNISU_DEFAULT_SOCK_PATH
#define OMNISU_DEFAULT_SOCK_PATH           "/dev/unix/socket/omnisu_sock"
#endif

#define OMNISU_DEFAULT_MANAGER_HAP_PATH    "/system/app/OmniSUManager/OmniSUManager.hap"
#define OMNISU_DEFAULT_SYSTEM_ROOT_CA_DER  "/system/etc/omnisu/omnisu_dev_root_ca.der"
#define OMNISU_DEFAULT_MANAGER_BUNDLE      "org.omnisu.manager"
#define OMNISU_DEFAULT_PROC_ROOT           "/proc"
#define OMNISU_DEFAULT_DATA_APP_ROOT       "/data/app"
#define OMNISU_MGR_MIN_APP_UID             20000U
#define OMNISU_MGR_MAX_INSTALLED_UIDS      4U
#define OMNISU_MGR_MAX_MODULES_LIST        64U
#define OMNISU_MGR_SCOPE_MAX_BYTES         2048U
#define OMNISU_MGR_IPC_TIMEOUT_SEC         5

#define OMNISU_MGR_WIRE_MAGIC              0x4F4D53554D475231ULL /* "OMSUMGR1" */
#define OMNISU_MGR_WIRE_VERSION            1U
#define OMNISU_MGR_MAX_PAYLOAD             4608U

enum omnisu_mgr_cmd {
    OMNISU_MGR_CMD_ENSURE_MANAGER     = 1U,
    OMNISU_MGR_CMD_GET_STATUS         = 2U,
    OMNISU_MGR_CMD_SET_HDC_MODE       = 3U,
    OMNISU_MGR_CMD_LIST_MODULES       = 4U,
    OMNISU_MGR_CMD_SET_MODULE_ENABLED = 5U,
    OMNISU_MGR_CMD_GET_MODULE_SCOPE   = 6U,
    OMNISU_MGR_CMD_SET_MODULE_SCOPE   = 7U,
    OMNISU_MGR_CMD_MERGE_MODULE_SCOPE = 8U,
    OMNISU_MGR_CMD_MAX                = 8U,
};

struct omnisu_mgr_wire_hdr {
    uint64_t magic;
    uint32_t version;
    uint32_t cmd;
    uint32_t param0;
    uint32_t param1;
    uint32_t param2;
    uint32_t payload_len;
    char     module_id[96];
};

struct omnisu_mgr_wire_resp_hdr {
    uint64_t magic;
    uint32_t version;
    int32_t  status;
    uint32_t bound_active;
    uint32_t manager_uid;
    uint32_t payload_len;
    uint32_t reserved0;
};

struct omnisu_mgr_merge_hdr {
    uint32_t enable_len;
    uint32_t disable_len;
};

_Static_assert(sizeof(struct omnisu_mgr_wire_hdr) == 128, "omnisu_mgr_wire_hdr size drift");
_Static_assert(sizeof(struct omnisu_mgr_wire_resp_hdr) == 32, "omnisu_mgr_wire_resp_hdr size drift");
_Static_assert(sizeof(struct omnisu_mgr_merge_hdr) == 8, "omnisu_mgr_merge_hdr size drift");

static inline int omnisu_mgr_cstr_copy_exact(char *dst, size_t cap, const char *src)
{
    size_t len;

    if (!dst || !src || cap == 0U)
        return -EINVAL;
    len = strlen(src);
    if (len >= cap)
        return -ENAMETOOLONG;
    memcpy(dst, src, len + 1U);
    return 0;
}

static inline bool omnisu_mgr_path_is_abs_clean(const char *path)
{
    if (!path || path[0] != '/' || path[1] == '\0')
        return false;
    if (strstr(path, "..") != NULL)
        return false;
    return true;
}

static inline bool omnisu_mgr_uid_is_valid_app(uint32_t uid)
{
    return (uid != 0U && uid != ~0U && uid >= OMNISU_MGR_MIN_APP_UID &&
            uid != OMNISU_SHELL_UID && uid != OMNISU_NWEBSPAWN_UID);
}

static inline bool omnisu_mgr_parse_mls_cat_num(const char **pp, char *out_prefix,
                                                unsigned long *out_val)
{
    const char *p = *pp;
    unsigned long val = 0UL;
    size_t digits = 0U;

    if (!p || (p[0] != 'c' && p[0] != 'x'))
        return false;
    *out_prefix = p[0];
    p++;
    if (p[0] < '0' || p[0] > '9')
        return false;
    if (p[0] == '0' && p[1] >= '0' && p[1] <= '9')
        return false;
    while (*p >= '0' && *p <= '9') {
        val = val * 10UL + (unsigned long)(*p - '0');
        if (val > 65535UL)
            return false;
        p++;
        digits++;
        if (digits > 5U)
            return false;
    }
    *out_val = val;
    *pp = p;
    return true;
}

static inline bool omnisu_mgr_secctx_is_system_basic_hap(const char *ctx)
{
    static const char prefix_u[] = "u:r:system_basic_hap:s0";
    static const char prefix_o[] = "o:r:system_basic_hap:s0";
    const size_t plen = sizeof(prefix_u) - 1U;
    const char *p;
    int prev_rank = -1;
    unsigned long prev_end = 0UL;

    if (!ctx)
        return false;
    if (strncmp(ctx, prefix_u, plen) != 0 && strncmp(ctx, prefix_o, plen) != 0)
        return false;
    if (ctx[plen] == '\0')
        return true;
    if (ctx[plen] != ':')
        return false;

    p = ctx + plen + 1U;
    if (*p == '\0')
        return false;
    for (;;) {
        char p1 = '\0';
        char p2 = '\0';
        unsigned long n1 = 0UL;
        unsigned long n2 = 0UL;
        int rank;

        if (!omnisu_mgr_parse_mls_cat_num(&p, &p1, &n1))
            return false;
        n2 = n1;
        if (*p == '.') {
            p++;
            if (!omnisu_mgr_parse_mls_cat_num(&p, &p2, &n2))
                return false;
            if (p2 != p1 || n2 <= n1)
                return false;
        }
        rank = (p1 == 'c') ? 0 : 1;
        if (prev_rank >= 0) {
            if (rank < prev_rank)
                return false;
            if (rank == prev_rank && n1 <= prev_end)
                return false;
        }
        prev_rank = rank;
        prev_end = n2;

        if (*p == '\0')
            return true;
        if (*p != ',')
            return false;
        p++;
        if (*p == '\0')
            return false;
    }
}

static inline bool omnisu_mgr_module_id_valid(const char *module_id)
{
    size_t len;
    size_t i;

    if (!module_id || module_id[0] == '\0')
        return false;
    len = strlen(module_id);
    if (len >= 96U || module_id[0] == '.')
        return false;
    for (i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)module_id[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok)
            return false;
        if (c == '.' && i + 1U < len && module_id[i + 1U] == '.')
            return false;
    }
    return true;
}

static inline bool omnisu_mgr_is_hard_excluded_bundle(const char *bundle, size_t len)
{
    static const char *const excluded[] = {
        "init",
        "samgr",
        "accesstoken_service",
        "storage_daemon",
        "foundation",
        "ueventd",
        "param_watcher",
    };
    size_t i;

    if (!bundle || len == 0U)
        return true;
    for (i = 0U; i < sizeof(excluded) / sizeof(excluded[0]); i++) {
        size_t elen = strlen(excluded[i]);
        if (len == elen && memcmp(bundle, excluded[i], elen) == 0)
            return true;
    }
    return false;
}

static inline int omnisu_mgr_read_scope_file_locked(const char *scope_path,
                                                    char *out_text, size_t cap)
{
    struct stat st;
    int fd;
    size_t got = 0U;
    uint8_t extra = 0U;

    if (!scope_path || !out_text || cap == 0U)
        return -EINVAL;
    out_text[0] = '\0';

    fd = open(scope_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -errno;
    if (fstat(fd, &st) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EPERM;
    }
    if (st.st_size < 0 || (size_t)st.st_size > OMNISU_MGR_SCOPE_MAX_BYTES) {
        close(fd);
        return -EFBIG;
    }
    if ((size_t)st.st_size + 1U > cap) {
        close(fd);
        return -ENOSPC;
    }

    while (got < (size_t)st.st_size) {
        ssize_t r = read(fd, out_text + got, (size_t)st.st_size - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            int err = -errno;
            close(fd);
            out_text[0] = '\0';
            return err;
        }
        if (r == 0) {
            close(fd);
            out_text[0] = '\0';
            return -EIO;
        }
        got += (size_t)r;
    }
    for (;;) {
        ssize_t er = read(fd, &extra, 1U);
        if (er < 0 && errno == EINTR)
            continue;
        if (er != 0) {
            int err = (er < 0) ? -errno : -EIO;
            close(fd);
            out_text[0] = '\0';
            return err;
        }
        break;
    }
    close(fd);

    if (memchr(out_text, '\0', got) != NULL) {
        out_text[0] = '\0';
        return -EBADMSG;
    }
    out_text[got] = '\0';
    return 0;
}

static inline int omnisu_mgr_parse_bundle_list(const char *text, char out_items[][128],
                                               size_t max_items, size_t *out_count,
                                               bool reject_hard_excluded)
{
    const char *p = text;
    size_t n = 0U;

    *out_count = 0U;
    if (!text || text[0] == '\0')
        return 0;

    while (*p != '\0') {
        const char *eol;
        const char *ts;
        const char *te;
        size_t tlen;

        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            p++;
        if (*p == '\0')
            break;
        eol = strchr(p, '\n');
        if (!eol)
            eol = p + strlen(p);
        ts = p;
        te = eol;
        while (te > ts && (te[-1] == ' ' || te[-1] == '\t' || te[-1] == '\r'))
            te--;
        tlen = (size_t)(te - ts);
        if (tlen >= 128U || !spawnisk_bundle_name_valid_n(ts, tlen))
            return -EINVAL;
        if (reject_hard_excluded && omnisu_mgr_is_hard_excluded_bundle(ts, tlen))
            return -EINVAL;
        if (n >= max_items)
            return -ENOSPC;
        memcpy(out_items[n], ts, tlen);
        out_items[n][tlen] = '\0';
        n++;
        p = (*eol == '\n') ? (eol + 1) : eol;
    }
    *out_count = n;
    return 0;
}

static inline bool omnisu_mgr_bundle_list_contains(char items[][128], size_t count,
                                                   const char *name, size_t len)
{
    size_t i;

    for (i = 0U; i < count; i++) {
        if (strlen(items[i]) == len && memcmp(items[i], name, len) == 0)
            return true;
    }
    return false;
}

static inline bool omnisu_mgr_append_scope_line(char *dst, size_t cap, size_t *pos,
                                                const char *line, size_t len)
{
    if (*pos + len + 1U >= cap)
        return false;
    memcpy(dst + *pos, line, len);
    *pos += len;
    dst[(*pos)++] = '\n';
    dst[*pos] = '\0';
    return true;
}

static inline bool omnisu_mgr_module_dir_exists_nofollow(const char *modules_dir,
                                                        const char *module_id)
{
    int root_fd;
    struct stat st;

    if (!modules_dir || !omnisu_mgr_path_is_abs_clean(modules_dir) ||
        !omnisu_mgr_module_id_valid(module_id))
        return false;
    root_fd = open(modules_dir, O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (root_fd < 0)
        return false;
    if (fstatat(root_fd, module_id, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISDIR(st.st_mode)) {
        close(root_fd);
        return false;
    }
    close(root_fd);
    return true;
}

static inline int omnisu_mgr_merge_module_scope_ops(const char *modules_dir,
                                                    const char *module_id,
                                                    const char *enable_bundles,
                                                    const char *disable_bundles,
                                                    const struct omnisu_cfg_io_ops *io_ops)
{
    char scope_path[320];
    char existing[2050];
    char merged[2050];
    char en_list[32][128];
    char dis_list[32][128];
    bool en_seen[32] = { false };
    size_t en_cnt = 0U;
    size_t dis_cnt = 0U;
    size_t out_pos = 0U;
    int lock_fd = -1;
    int rc;

    if (!modules_dir || !omnisu_mgr_path_is_abs_clean(modules_dir) ||
        !omnisu_mgr_module_id_valid(module_id))
        return -EINVAL;
    if (!omnisu_mgr_module_dir_exists_nofollow(modules_dir, module_id))
        return -ENOENT;
    if (snprintf(scope_path, sizeof(scope_path), "%s/%s/spawnisk/scope.conf",
                 modules_dir, module_id) >= (int)sizeof(scope_path))
        return -ENAMETOOLONG;

    rc = omnisu_mgr_parse_bundle_list(enable_bundles, en_list, 32U, &en_cnt, true);
    if (rc != 0)
        return rc;
    rc = omnisu_mgr_parse_bundle_list(disable_bundles, dis_list, 32U, &dis_cnt, false);
    if (rc != 0)
        return rc;

    rc = omnisu_cfg_lock_acquire(scope_path, &lock_fd);
    if (rc != 0)
        return rc;

    existing[0] = '\0';
    rc = omnisu_mgr_read_scope_file_locked(scope_path, existing, sizeof(existing));
    if (rc != 0 && rc != -ENOENT) {
        omnisu_cfg_lock_release(lock_fd);
        return rc;
    }

    merged[0] = '\0';
    if (rc == 0) {
        const char *p = existing;
        while (*p != '\0') {
            const char *eol = strchr(p, '\n');
            const char *ts;
            const char *te;
            size_t tlen;

            if (!eol)
                eol = p + strlen(p);
            ts = p;
            while (ts < eol && (*ts == ' ' || *ts == '\t' || *ts == '\r'))
                ts++;
            te = eol;
            while (te > ts && (te[-1] == ' ' || te[-1] == '\t' || te[-1] == '\r'))
                te--;
            tlen = (size_t)(te - ts);
            if (tlen > 0U) {
                const char *bname = NULL;
                size_t blen = 0U;

                if (ts[0] != '#') {
                    if (tlen > 7U && memcmp(ts, "bundle:", 7U) == 0 &&
                        !(tlen == 8U && ts[7] == '*')) {
                        bname = ts + 7U;
                        blen = tlen - 7U;
                    } else if (memchr(ts, ':', tlen) == NULL && !(tlen == 1U && ts[0] == '*')) {
                        bname = ts;
                        blen = tlen;
                    }
                }
                if (bname) {
                    if (omnisu_mgr_is_hard_excluded_bundle(bname, blen) ||
                        omnisu_mgr_bundle_list_contains(dis_list, dis_cnt, bname, blen)) {
                        /* Drop hard-excluded or explicitly disabled bundle only */
                    } else {
                        if (!omnisu_mgr_append_scope_line(merged, sizeof(merged), &out_pos, ts, tlen)) {
                            omnisu_cfg_lock_release(lock_fd);
                            return -ENOSPC;
                        }
                        for (size_t k = 0U; k < en_cnt; k++) {
                            if (strlen(en_list[k]) == blen && memcmp(en_list[k], bname, blen) == 0)
                                en_seen[k] = true;
                        }
                    }
                } else {
                    /* Preserve comments, uid:, cert_sha256:, deny_bundle:, deny_uid:, and * verbatim */
                    if (!omnisu_mgr_append_scope_line(merged, sizeof(merged), &out_pos, ts, tlen)) {
                        omnisu_cfg_lock_release(lock_fd);
                        return -ENOSPC;
                    }
                }
            }
            p = (*eol == '\n') ? (eol + 1) : eol;
        }
    }

    for (size_t i = 0U; i < en_cnt; i++) {
        size_t elen = strlen(en_list[i]);
        if (en_seen[i] || omnisu_mgr_bundle_list_contains(dis_list, dis_cnt, en_list[i], elen))
            continue;
        if (!omnisu_mgr_append_scope_line(merged, sizeof(merged), &out_pos, en_list[i], elen)) {
            omnisu_cfg_lock_release(lock_fd);
            return -ENOSPC;
        }
        en_seen[i] = true;
        for (size_t j = i + 1U; j < en_cnt; j++) {
            if (strlen(en_list[j]) == elen && memcmp(en_list[j], en_list[i], elen) == 0)
                en_seen[j] = true;
        }
    }

    if (out_pos == 0U || out_pos > OMNISU_MGR_SCOPE_MAX_BYTES || !spawnisk_scope_text_valid(merged)) {
        omnisu_cfg_lock_release(lock_fd);
        return -EINVAL;
    }

    rc = omnisu_cfg_write_atomic_ops(scope_path, merged, out_pos, 0644, io_ops);
    omnisu_cfg_lock_release(lock_fd);
    return rc;
}

static inline int omnisu_mgr_set_module_enabled_ops(const char *modules_dir,
                                                    const char *module_id,
                                                    bool enabled,
                                                    const struct omnisu_cfg_io_ops *io_ops)
{
    char dis_path[320];

    if (!modules_dir || !omnisu_mgr_path_is_abs_clean(modules_dir) ||
        !omnisu_mgr_module_id_valid(module_id))
        return -EINVAL;
    if (snprintf(dis_path, sizeof(dis_path), "%s/%s/disable",
                 modules_dir, module_id) >= (int)sizeof(dis_path))
        return -ENAMETOOLONG;

    if (!omnisu_mgr_module_dir_exists_nofollow(modules_dir, module_id))
        return -ENOENT;
    if (enabled) {
        if (unlink(dis_path) != 0 && errno != ENOENT)
            return -errno;
        return 0;
    }
    return omnisu_cfg_write_atomic_ops(dis_path, "disabled_by_manager\n", 20U, 0644, io_ops);
}

static inline int omnisu_mgr_set_module_scope_ops(const char *modules_dir,
                                                  const char *module_id,
                                                  const char *scope_text,
                                                  const struct omnisu_cfg_io_ops *io_ops)
{
    char scope_path[320];
    int lock_fd = -1;
    int rc;

    if (!modules_dir || !omnisu_mgr_path_is_abs_clean(modules_dir) ||
        !omnisu_mgr_module_id_valid(module_id) || !spawnisk_scope_text_valid(scope_text))
        return -EINVAL;
    if (!omnisu_mgr_module_dir_exists_nofollow(modules_dir, module_id))
        return -ENOENT;
    if (snprintf(scope_path, sizeof(scope_path), "%s/%s/spawnisk/scope.conf",
                 modules_dir, module_id) >= (int)sizeof(scope_path))
        return -ENAMETOOLONG;

    rc = omnisu_cfg_lock_acquire(scope_path, &lock_fd);
    if (rc != 0)
        return rc;
    rc = omnisu_cfg_write_atomic_ops(scope_path, scope_text, strlen(scope_text), 0644, io_ops);
    omnisu_cfg_lock_release(lock_fd);
    return rc;
}

static inline int omnisu_mgr_cmp_mod_id(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

static inline int omnisu_mgr_list_modules_json(const char *modules_dir,
                                               char *out_json, size_t cap)
{
    char ids[OMNISU_MGR_MAX_MODULES_LIST][96];
    size_t count = 0U;
    DIR *dp;
    struct dirent *de;
    size_t pos = 0U;
    size_t i;

    if (!modules_dir || !omnisu_mgr_path_is_abs_clean(modules_dir) || !out_json || cap < 4U)
        return -EINVAL;

    dp = opendir(modules_dir);
    if (!dp) {
        if (errno == ENOENT) {
            out_json[0] = '[';
            out_json[1] = ']';
            out_json[2] = '\0';
            return 0;
        }
        return -errno;
    }

    for (;;) {
        char mp[320];
        struct stat st;

        errno = 0;
        de = readdir(dp);
        if (!de) {
            if (errno != 0) {
                int err = -errno;
                closedir(dp);
                return err;
            }
            break;
        }
        if (de->d_name[0] == '.' || !omnisu_mgr_module_id_valid(de->d_name))
            continue;
        if (snprintf(mp, sizeof(mp), "%s/%s", modules_dir, de->d_name) >= (int)sizeof(mp))
            continue;
        if (lstat(mp, &st) != 0 || !S_ISDIR(st.st_mode))
            continue;
        if (count >= OMNISU_MGR_MAX_MODULES_LIST)
            break;
        if (omnisu_mgr_cstr_copy_exact(ids[count], sizeof(ids[0]), de->d_name) == 0)
            count++;
    }
    closedir(dp);

    if (count > 1U)
        qsort(ids, count, sizeof(ids[0]), omnisu_mgr_cmp_mod_id);

    out_json[pos++] = '[';
    out_json[pos] = '\0';
    for (i = 0U; i < count; i++) {
        char sub_p[384];
        struct stat sst;
        bool enabled = true;
        const char *kind = "systemless";
        int n;

        if (snprintf(sub_p, sizeof(sub_p), "%s/%s/disable", modules_dir, ids[i]) < (int)sizeof(sub_p) &&
            lstat(sub_p, &sst) == 0)
            enabled = false;

        if (strncmp(ids[i], "arkposed", 8U) == 0) {
            kind = "arkposed";
        } else if (snprintf(sub_p, sizeof(sub_p), "%s/%s/spawnisk", modules_dir, ids[i]) < (int)sizeof(sub_p) &&
                   lstat(sub_p, &sst) == 0 && S_ISDIR(sst.st_mode)) {
            kind = "spawnisk";
        }

        n = snprintf(out_json + pos, cap - pos, "%s{\"id\":\"%s\",\"kind\":\"%s\",\"enabled\":%s}",
                     (i > 0U) ? "," : "", ids[i], kind, enabled ? "true" : "false");
        if (n <= 0 || (size_t)n >= cap - pos - 2U)
            return -ENOSPC;
        pos += (size_t)n;
    }
    if (pos + 2U > cap)
        return -ENOSPC;
    out_json[pos++] = ']';
    out_json[pos] = '\0';
    return 0;
}

/* ---------------- Strict zero-SCM_RIGHTS wire helpers ---------------- */

static inline uint64_t omnisu_mgr_monotonic_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static inline int omnisu_mgr_peek_magic(int fd, int timeout_ms, uint64_t *out_magic)
{
    uint64_t deadline;
    ssize_t last_short = 0;

    if (fd < 0 || !out_magic || timeout_ms < 0)
        return -EINVAL;
    *out_magic = 0ULL;
    deadline = omnisu_mgr_monotonic_ms() + (uint64_t)timeout_ms;

    for (;;) {
        uint64_t now = omnisu_mgr_monotonic_ms();
        int rem_ms;
        struct pollfd pfd;
        int pr;

        if (now >= deadline)
            return -ETIMEDOUT;
        rem_ms = (int)(deadline - now);
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        pr = poll(&pfd, 1, rem_ms);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (pr == 0)
            return -ETIMEDOUT;

        if ((pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            uint64_t tmp = 0ULL;
            ssize_t pn;

            do {
                pn = recv(fd, &tmp, sizeof(tmp), MSG_PEEK | MSG_DONTWAIT);
            } while (pn < 0 && errno == EINTR);

            if (pn == (ssize_t)sizeof(tmp)) {
                *out_magic = tmp;
                return 0;
            }
            if (pn == 0)
                return -ECONNRESET;
            if (pn < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if ((pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0)
                        return -ECONNRESET;
                    continue;
                }
                return -errno;
            }
            /* Short fragment (< 8 B): wait briefly for remaining bytes without busy-spinning */
            if ((pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0)
                return -ECONNRESET;
            if (pn == last_short) {
                uint64_t cur = omnisu_mgr_monotonic_ms();
                int slp;
                if (cur >= deadline)
                    return -ETIMEDOUT;
                slp = (deadline - cur > 5ULL) ? 5 : (int)(deadline - cur);
                if (slp > 0)
                    (void)poll(NULL, 0, slp);
            }
            last_short = pn;
            continue;
        }
        if ((pfd.revents & POLLNVAL) != 0)
            return -EBADF;
    }
}

static inline int omnisu_mgr_set_sock_timeouts(int fd, int timeout_sec)
{
    struct timeval tv;

    if (fd < 0 || timeout_sec <= 0)
        return -EINVAL;
    tv.tv_sec = timeout_sec;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv));
    return 0;
}

static inline int omnisu_mgr_send_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;

    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (n == 0)
            return -EIO;
        off += (size_t)n;
    }
    return 0;
}

static inline int omnisu_mgr_recv_exact_no_fds(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0U;

    while (got < len) {
        struct msghdr msg;
        struct iovec iov;
        union {
            struct cmsghdr align;
            char buf[CMSG_SPACE(sizeof(int) * 4)];
        } cmsg_u;
        struct cmsghdr *cmsg;
        ssize_t n;
        bool bad_cmsg = false;

        memset(&msg, 0, sizeof(msg));
        memset(&cmsg_u, 0, sizeof(cmsg_u));
        iov.iov_base = p + got;
        iov.iov_len = len - got;
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_u.buf;
        msg.msg_controllen = sizeof(cmsg_u.buf);

        n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        for (cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; ) {
            if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
                cmsg->cmsg_len >= CMSG_LEN(0)) {
                size_t rx_n = (cmsg->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                for (size_t k = 0U; k < rx_n; k++) {
                    int rx_fd = -1;
                    memcpy(&rx_fd, CMSG_DATA(cmsg) + k * sizeof(int), sizeof(int));
                    if (rx_fd >= 0)
                        close(rx_fd);
                }
                bad_cmsg = true;
            }
            {
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-compare"
#endif
                cmsg = CMSG_NXTHDR(&msg, cmsg);
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
            }
        }
        if ((msg.msg_flags & MSG_CTRUNC) != 0 || bad_cmsg)
            return -EINVAL;
        if (n == 0)
            return -EIO;
        got += (size_t)n;
    }
    return 0;
}

static inline int omnisu_mgr_validate_wire_hdr(const struct omnisu_mgr_wire_hdr *hdr)
{
    if (!hdr)
        return -EINVAL;
    if (hdr->magic != OMNISU_MGR_WIRE_MAGIC)
        return -EBADMSG;
    if (hdr->version != OMNISU_MGR_WIRE_VERSION)
        return -EPROTO;
    if (hdr->cmd == 0U || hdr->cmd > OMNISU_MGR_CMD_MAX)
        return -EINVAL;
    if (hdr->payload_len > OMNISU_MGR_MAX_PAYLOAD)
        return -EMSGSIZE;
    if (!omnisu_str_is_terminated(hdr->module_id, sizeof(hdr->module_id)))
        return -EINVAL;
    return 0;
}

static inline int omnisu_mgr_ipc_call(const char *sock_path,
                                      const struct omnisu_mgr_wire_hdr *req_hdr,
                                      const void *req_payload,
                                      struct omnisu_mgr_wire_resp_hdr *out_resp_hdr,
                                      char *out_payload, size_t out_cap)
{
    const char *path = (sock_path && sock_path[0] != '\0') ? sock_path : OMNISU_DEFAULT_SOCK_PATH;
    struct sockaddr_un addr;
    struct omnisu_mgr_wire_resp_hdr rh;
    int sfd;
    int rc;

    if (!req_hdr || !out_resp_hdr)
        return -EINVAL;
    if (req_hdr->payload_len > 0U && !req_payload)
        return -EINVAL;
    if (omnisu_mgr_validate_wire_hdr(req_hdr) != 0)
        return -EINVAL;
    memset(out_resp_hdr, 0, sizeof(*out_resp_hdr));
    if (out_payload && out_cap > 0U)
        out_payload[0] = '\0';

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (omnisu_mgr_cstr_copy_exact(addr.sun_path, sizeof(addr.sun_path), path) != 0)
        return -ENAMETOOLONG;

    sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sfd < 0)
        return -errno;
    (void)omnisu_mgr_set_sock_timeouts(sfd, OMNISU_MGR_IPC_TIMEOUT_SEC);

    if (connect(sfd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        int err = -errno;
        close(sfd);
        return err;
    }

    rc = omnisu_mgr_send_all(sfd, req_hdr, sizeof(*req_hdr));
    if (rc == 0 && req_hdr->payload_len > 0U)
        rc = omnisu_mgr_send_all(sfd, req_payload, req_hdr->payload_len);
    if (rc != 0) {
        close(sfd);
        return rc;
    }

    memset(&rh, 0, sizeof(rh));
    rc = omnisu_mgr_recv_exact_no_fds(sfd, &rh, sizeof(rh));
    if (rc != 0) {
        close(sfd);
        return rc;
    }
    if (rh.magic != OMNISU_MGR_WIRE_MAGIC || rh.version != OMNISU_MGR_WIRE_VERSION ||
        rh.payload_len > OMNISU_MGR_MAX_PAYLOAD) {
        close(sfd);
        return -EBADMSG;
    }
    if (rh.payload_len > 0U) {
        if (!out_payload || (size_t)rh.payload_len + 1U > out_cap) {
            close(sfd);
            return -ENOSPC;
        }
        rc = omnisu_mgr_recv_exact_no_fds(sfd, out_payload, rh.payload_len);
        if (rc != 0) {
            out_payload[0] = '\0';
            close(sfd);
            return rc;
        }
        out_payload[rh.payload_len] = '\0';
    }
    close(sfd);
    *out_resp_hdr = rh;
    return rh.status;
}

/* ---------------- Manager install UID & /proc identity helpers ---------------- */

static inline int omnisu_mgr_read_proc_file_at(int proc_pid_dfd, const char *name,
                                               char *buf, size_t cap, size_t *out_len)
{
    int fd;
    size_t got = 0U;
    uint8_t extra = 0U;

    if (proc_pid_dfd < 0 || !name || !buf || cap < 2U)
        return -EINVAL;
    fd = openat(proc_pid_dfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -errno;
    while (got + 1U < cap) {
        ssize_t r = read(fd, buf + got, cap - 1U - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            int err = -errno;
            close(fd);
            return err;
        }
        if (r == 0)
            break;
        got += (size_t)r;
    }
    if (got + 1U >= cap) {
        ssize_t er;
        do {
            er = read(fd, &extra, 1U);
        } while (er < 0 && errno == EINTR);
        if (er != 0) {
            int err = (er < 0) ? -errno : -EFBIG;
            close(fd);
            return err;
        }
    }
    close(fd);
    buf[got] = '\0';
    if (out_len)
        *out_len = got;
    return 0;
}

static inline int omnisu_mgr_open_dir_chain_nofollow(const char *root,
                                                     const char *const *parts,
                                                     size_t nparts,
                                                     struct stat *out_st)
{
    int dfd;
    size_t i;

    if (!root || !parts || nparts == 0U || !out_st)
        return -EINVAL;
    dfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dfd < 0)
        return -errno;
    for (i = 0U; i + 1U < nparts; i++) {
        int next_fd = openat(dfd, parts[i], O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (next_fd < 0) {
            int err = -errno;
            close(dfd);
            return err;
        }
        close(dfd);
        dfd = next_fd;
    }
    if (fstatat(dfd, parts[nparts - 1U], out_st, AT_SYMLINK_NOFOLLOW) != 0) {
        int err = -errno;
        close(dfd);
        return err;
    }
    close(dfd);
    if (!S_ISDIR(out_st->st_mode))
        return -ENOTDIR;
    return 0;
}

static inline bool omnisu_mgr_uid_in_list(uint32_t uid, const uint32_t *uids, size_t cnt)
{
    size_t i;

    for (i = 0U; i < cnt; i++) {
        if (uids[i] == uid)
            return true;
    }
    return false;
}

static inline int omnisu_mgr_probe_installed_uids(const char *data_app_root,
                                                  const char *bundle_name,
                                                  uint32_t out_uids[OMNISU_MGR_MAX_INSTALLED_UIDS],
                                                  size_t *out_count)
{
    static const char *const els[2] = { "el1", "el2" };
    static const char *const users[2] = { "0", "100" };
    const char *root = (data_app_root && data_app_root[0] != '\0') ? data_app_root : OMNISU_DEFAULT_DATA_APP_ROOT;
    size_t cnt = 0U;
    size_t e;
    size_t u;

    if (!out_uids || !out_count || !omnisu_mgr_path_is_abs_clean(root) ||
        !spawnisk_bundle_name_valid(bundle_name))
        return -EINVAL;
    *out_count = 0U;

    for (e = 0U; e < 2U; e++) {
        for (u = 0U; u < 2U; u++) {
            const char *parts[4] = { els[e], users[u], "base", bundle_name };
            struct stat st;
            if (omnisu_mgr_open_dir_chain_nofollow(root, parts, 4U, &st) == 0) {
                uint32_t uid = (uint32_t)st.st_uid;
                if (omnisu_mgr_uid_is_valid_app(uid) && !omnisu_mgr_uid_in_list(uid, out_uids, cnt)) {
                    if (cnt < OMNISU_MGR_MAX_INSTALLED_UIDS)
                        out_uids[cnt++] = uid;
                }
            }
        }
    }
    *out_count = cnt;
    return (cnt > 0U) ? 0 : -ENOENT;
}

static inline bool omnisu_mgr_cmdline_matches_bundle_at(int proc_pid_dfd, const char *bundle_name)
{
    char buf[4097];
    size_t got = 0U;
    size_t blen;
    size_t i;
    int fd;
    uint8_t extra = 0U;

    if (proc_pid_dfd < 0 || !spawnisk_bundle_name_valid(bundle_name))
        return false;
    fd = openat(proc_pid_dfd, "cmdline", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return false;
    while (got < 4096U) {
        ssize_t r = read(fd, buf + got, 4096U - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return false;
        }
        if (r == 0)
            break;
        got += (size_t)r;
    }
    if (got == 4096U) {
        ssize_t er;
        do {
            er = read(fd, &extra, 1U);
        } while (er < 0 && errno == EINTR);
        if (er != 0) {
            close(fd);
            return false;
        }
    }
    close(fd);

    blen = strlen(bundle_name);
    if (got < blen)
        return false;
    if (memcmp(buf, bundle_name, blen) != 0)
        return false;
    for (i = blen; i < got; i++) {
        if (buf[i] != '\0')
            return false;
    }
    return true;
}

static inline bool omnisu_mgr_read_proc_starttime_at(int proc_pid_dfd, uint64_t *out_start)
{
    char buf[4096];
    size_t len = 0U;
    const char *rparen;
    const char *p;
    int field = 0;

    if (proc_pid_dfd < 0 || !out_start)
        return false;
    *out_start = 0ULL;
    if (omnisu_mgr_read_proc_file_at(proc_pid_dfd, "stat", buf, sizeof(buf), &len) != 0 || len == 0U)
        return false;
    rparen = strrchr(buf, ')');
    if (!rparen)
        return false;
    p = rparen + 1;
    /* After ')': field 0 is state (proc field 3), field 19 is starttime (proc field 22) */
    for (field = 0; field <= 19; field++) {
        const char *fs;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
            p++;
        if (*p == '\0')
            return false;
        fs = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r')
            p++;
        if (field == 19) {
            uint64_t val = 0ULL;
            const char *q;
            if (fs == p)
                return false;
            for (q = fs; q < p; q++) {
                if (*q < '0' || *q > '9')
                    return false;
                if (val > (UINT64_MAX - (uint64_t)(*q - '0')) / 10ULL)
                    return false;
                val = val * 10ULL + (uint64_t)(*q - '0');
            }
            *out_start = val;
            return true;
        }
    }
    return false;
}

static inline bool omnisu_mgr_parse_status_uid_gid_nspid(const char *status_txt, pid_t pid,
                                                         uint32_t *out_uid, uint32_t *out_gid,
                                                         bool *out_host_pid_ns)
{
    const char *p = status_txt;
    bool got_uid = false;
    bool got_gid = false;
    bool got_ns = false;

    if (!status_txt || !out_uid || !out_gid || !out_host_pid_ns || pid <= 0)
        return false;
    *out_uid = ~0U;
    *out_gid = ~0U;
    *out_host_pid_ns = false;

    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t llen = eol ? (size_t)(eol - p) : strlen(p);

        if (llen > 4U && memcmp(p, "Uid:", 4U) == 0) {
            unsigned long u0 = 0UL, u1 = 0UL, u2 = 0UL, u3 = 0UL;
            char line[128];
            char trail = '\0';
            size_t cp = (llen < sizeof(line) - 1U) ? llen : sizeof(line) - 1U;
            memcpy(line, p + 4U, cp - 4U);
            line[cp - 4U] = '\0';
            if (sscanf(line, " %lu %lu %lu %lu %c", &u0, &u1, &u2, &u3, &trail) == 4 &&
                u0 == u1 && u1 == u2 && u2 == u3 && u0 <= (unsigned long)UINT32_MAX) {
                *out_uid = (uint32_t)u0;
                got_uid = true;
            }
        } else if (llen > 4U && memcmp(p, "Gid:", 4U) == 0) {
            unsigned long g0 = 0UL, g1 = 0UL, g2 = 0UL, g3 = 0UL;
            char line[128];
            char trail = '\0';
            size_t cp = (llen < sizeof(line) - 1U) ? llen : sizeof(line) - 1U;
            memcpy(line, p + 4U, cp - 4U);
            line[cp - 4U] = '\0';
            if (sscanf(line, " %lu %lu %lu %lu %c", &g0, &g1, &g2, &g3, &trail) == 4 &&
                g0 == g1 && g1 == g2 && g2 == g3 && g0 <= (unsigned long)UINT32_MAX) {
                *out_gid = (uint32_t)g0;
                got_gid = true;
            }
        } else if (llen > 6U && memcmp(p, "NSpid:", 6U) == 0) {
            unsigned long ns0 = 0UL;
            unsigned long extra = 0UL;
            char line[128];
            size_t cp = (llen < sizeof(line) - 1U) ? llen : sizeof(line) - 1U;
            int n;
            memcpy(line, p + 6U, cp - 6U);
            line[cp - 6U] = '\0';
            n = sscanf(line, " %lu %lu", &ns0, &extra);
            if (n == 1 && ns0 == (unsigned long)pid)
                *out_host_pid_ns = true;
            else
                *out_host_pid_ns = false;
            got_ns = true;
        }
        p = eol ? (eol + 1) : (p + llen);
    }
    return got_uid && got_gid && got_ns && *out_host_pid_ns;
}

static inline bool omnisu_mgr_check_uid_map_host_at(int proc_pid_dfd)
{
    char buf[256];
    size_t len = 0U;
    unsigned long a = 0UL, b = 0UL, c = 0UL;
    char trail = '\0';

    if (proc_pid_dfd < 0)
        return false;
    /* Strict Fail-Closed: any read error (including ENOENT/EACCES/EPERM) rejects */
    if (omnisu_mgr_read_proc_file_at(proc_pid_dfd, "uid_map", buf, sizeof(buf), &len) != 0 || len == 0U)
        return false;
    if (sscanf(buf, " %lu %lu %lu %c", &a, &b, &c, &trail) != 3)
        return false;
    return (a == 0UL && b == 0UL && c == 4294967295UL);
}

static inline bool omnisu_mgr_verify_peer_proc_pinned(const char *proc_root, pid_t pid,
                                                      uint32_t expected_uid,
                                                      uint32_t expected_gid,
                                                      bool check_gid,
                                                      const char *bundle_name)
{
    char pid_dir[256];
    char status_buf[8192];
    size_t slen = 0U;
    uint64_t t1 = 0ULL;
    uint64_t t2 = 0ULL;
    uint32_t status_uid = ~0U;
    uint32_t status_gid = ~0U;
    bool host_pid_ns = false;
    int dfd;
    bool ok = false;

    if (!proc_root || pid <= 0 || !spawnisk_bundle_name_valid(bundle_name))
        return false;
    if (snprintf(pid_dir, sizeof(pid_dir), "%s/%ld", proc_root, (long)pid) >= (int)sizeof(pid_dir))
        return false;
    dfd = open(pid_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0)
        return false;

    if (!omnisu_mgr_read_proc_starttime_at(dfd, &t1))
        goto out;
    if (omnisu_mgr_read_proc_file_at(dfd, "status", status_buf, sizeof(status_buf), &slen) != 0)
        goto out;
    if (!omnisu_mgr_parse_status_uid_gid_nspid(status_buf, pid, &status_uid, &status_gid, &host_pid_ns))
        goto out;
    if (status_uid != expected_uid || !host_pid_ns)
        goto out;
    if (check_gid && status_gid != expected_gid)
        goto out;
    if (!omnisu_mgr_cmdline_matches_bundle_at(dfd, bundle_name))
        goto out;
    if (!omnisu_mgr_check_uid_map_host_at(dfd))
        goto out;
    if (!omnisu_mgr_read_proc_starttime_at(dfd, &t2) || t2 != t1)
        goto out;
    ok = true;

out:
    close(dfd);
    return ok;
}

/* ---------------- Reusable manager anchor & request dispatch ops ---------------- */

struct omnisu_mgr_anchor_ops {
    int (*open_ctl_fn)(const char *ctl_path, uint32_t role, void *udata);
    int (*ioctl_fn)(int fd, unsigned long req, void *arg, void *udata);
    int (*close_fn)(int fd, void *udata);
    int (*verify_hap_fn)(const char *hap_path, const char *root_ca_path,
                         struct omnisu_cms_verify_result *out_res,
                         uint8_t **out_kbuf, size_t *out_klen,
                         bool *out_kbuf_is_hap, void *udata);
    int (*save_hdc_conf_fn)(const char *conf_path, bool permanent_enabled, void *udata);
    /* Optional test-only override for /data/app/<el>/<user>/base/<bundle> owner UID probe (NULL in prod). */
    int (*probe_installed_uids_fn)(const char *data_app_root, const char *bundle_name,
                                   uint32_t out_uids[OMNISU_MGR_MAX_INSTALLED_UIDS],
                                   size_t *out_count, void *udata);
    /* Optional peer liveness + SO_PEERCRED consistency callback invoked after /proc checks before mutation. */
    int (*verify_peer_alive_fn)(void *udata);
    void *udata;
};

struct omnisu_mgr_daemon_cfg {
    const char *ctl_path;
    const char *hdc_conf_path;
    const char *anchor_lock_path;
    const char *modules_dir;
    const char *hap_path;
    const char *root_ca_path;
    const char *manager_bundle;
    const char *proc_root;
    const char *data_app_root;
    const struct omnisu_mgr_anchor_ops *ops;
};

struct omnisu_mgr_peer_info {
    pid_t       pid;
    uint32_t    uid;
    uint32_t    gid;
    bool        has_gid;
    const char *secctx;
};

static inline int omnisu_mgr_anchor_bind_uid(const struct omnisu_mgr_daemon_cfg *cfg,
                                             uint32_t target_uid,
                                             uint8_t out_leaf_sha256[OMNISU_SHA256_BYTES])
{
    struct omnisu_cms_verify_result hres;
    struct omnisu_info_resp info;
    struct omnisu_cert_verify_req creq;
    uint8_t *kbuf = NULL;
    size_t klen = 0U;
    bool kbuf_is_hap = false;
    bool did_set_mgr = false;
    int lock_fd = -1;
    int fd = -1;
    int rc;

    if (!cfg || !cfg->ops || !cfg->ops->open_ctl_fn || !cfg->ops->ioctl_fn ||
        !cfg->ops->close_fn || !cfg->ops->verify_hap_fn)
        return -EINVAL;
    if (!omnisu_mgr_uid_is_valid_app(target_uid))
        return -EINVAL;
    if (!omnisu_mgr_path_is_abs_clean(cfg->hap_path) ||
        !omnisu_mgr_path_is_abs_clean(cfg->root_ca_path) ||
        !spawnisk_bundle_name_valid(cfg->manager_bundle))
        return -EINVAL;
    if (out_leaf_sha256)
        memset(out_leaf_sha256, 0, OMNISU_SHA256_BYTES);

    /* Strict Fail-Closed HAP + Root CA verification prior to any kernel mutation */
    memset(&hres, 0, sizeof(hres));
    rc = cfg->ops->verify_hap_fn(cfg->hap_path, cfg->root_ca_path, &hres,
                                   &kbuf, &klen, &kbuf_is_hap, cfg->ops->udata);
    if (rc != 0 || !kbuf || klen == 0U || klen > OMNISU_MAX_CMS_VERIFY_BYTES ||
        !hres.sig_verified || !hres.chain_verified || !hres.anchor_verified ||
        omnisu_hap_ct_is_zero(hres.leaf_cert_sha256, OMNISU_SHA256_BYTES)) {
        free(kbuf);
        return (rc != 0) ? rc : -EBADMSG;
    }

    if (cfg->anchor_lock_path && cfg->anchor_lock_path[0] != '\0') {
        rc = omnisu_cfg_lock_acquire(cfg->anchor_lock_path, &lock_fd);
        if (rc != 0) {
            free(kbuf);
            return rc;
        }
    }

    fd = cfg->ops->open_ctl_fn(cfg->ctl_path, OMNISU_ROLE_ROOT_CLI, cfg->ops->udata);
    if (fd < 0) {
        rc = (errno != 0) ? -errno : -ENOENT;
        goto out;
    }

    memset(&info, 0, sizeof(info));
    if (cfg->ops->ioctl_fn(fd, (unsigned long)OMNISU_IOC_GET_INFO, &info, cfg->ops->udata) != 0) {
        rc = (errno != 0) ? -errno : -EIO;
        goto out;
    }

    if (info.manager_uid != target_uid) {
        struct omnisu_app_profile mgr;
        memset(&mgr, 0, sizeof(mgr));
        mgr.version = OMNISU_ABI_VERSION;
        mgr.app_uid = target_uid;
        mgr.flags = OMNISU_PROF_FLAG_UNMOUNT_MODULES | OMNISU_PROF_FLAG_VERIFY_CERT_SHA256;
        mgr.token_mode = OMNISU_TOKEN_KEEP_CALLER;
        memcpy(mgr.cert_sha256, hres.leaf_cert_sha256, OMNISU_SHA256_BYTES);
        if (omnisu_mgr_cstr_copy_exact(mgr.bundle_name, sizeof(mgr.bundle_name),
                                       cfg->manager_bundle) != 0 ||
            omnisu_mgr_cstr_copy_exact(mgr.selinux_domain, sizeof(mgr.selinux_domain),
                                       OMNISU_DEFAULT_ROOT_DOMAIN) != 0) {
            rc = -EINVAL;
            goto out;
        }
        if (cfg->ops->ioctl_fn(fd, (unsigned long)OMNISU_IOC_SET_MANAGER, &mgr, cfg->ops->udata) != 0) {
            rc = (errno != 0) ? -errno : -EIO;
            goto out;
        }
        did_set_mgr = true;
    }

    memset(&creq, 0, sizeof(creq));
    creq.abi_version = OMNISU_ABI_VERSION;
    creq.flags = OMNISU_CERT_VERIFY_FLAG_BIND_MANAGER |
                 (kbuf_is_hap ? OMNISU_CERT_VERIFY_FLAG_INPUT_IS_HAP : 0U);
    creq.target_uid = target_uid;
    creq.payload_len = (uint32_t)klen;
    creq.payload_ptr = (uint64_t)(uintptr_t)kbuf;
    memcpy(creq.expected_sha256, hres.leaf_cert_sha256, OMNISU_SHA256_BYTES);

    if (cfg->ops->ioctl_fn(fd, (unsigned long)OMNISU_IOC_VERIFY_MANAGER_CERT, &creq, cfg->ops->udata) != 0) {
        rc = (errno != 0) ? -errno : -EIO;
        if (did_set_mgr) {
            uint32_t del_uid = target_uid;
            (void)cfg->ops->ioctl_fn(fd, (unsigned long)OMNISU_IOC_DELETE_PROFILE, &del_uid, cfg->ops->udata);
        }
        goto out;
    }
    if (creq.verify_errno != 0 ||
        !omnisu_hap_ct_memeq(creq.extracted_sha256, hres.leaf_cert_sha256, OMNISU_SHA256_BYTES)) {
        rc = (creq.verify_errno != 0) ? creq.verify_errno : -EACCES;
        if (did_set_mgr) {
            uint32_t del_uid = target_uid;
            (void)cfg->ops->ioctl_fn(fd, (unsigned long)OMNISU_IOC_DELETE_PROFILE, &del_uid, cfg->ops->udata);
        }
        goto out;
    }

    if (out_leaf_sha256)
        memcpy(out_leaf_sha256, hres.leaf_cert_sha256, OMNISU_SHA256_BYTES);
    rc = 0;

out:
    if (fd >= 0)
        (void)cfg->ops->close_fn(fd, cfg->ops->udata);
    if (lock_fd >= 0)
        omnisu_cfg_lock_release(lock_fd);
    free(kbuf);
    return rc;
}

static inline int omnisu_mgr_try_auto_anchor(const struct omnisu_mgr_daemon_cfg *cfg,
                                             uint32_t *out_bound_uid,
                                             uint8_t out_leaf_sha256[OMNISU_SHA256_BYTES])
{
    uint32_t installed_uids[OMNISU_MGR_MAX_INSTALLED_UIDS];
    size_t installed_cnt = 0U;
    int irc;
    int brc;

    if (!cfg || !out_bound_uid)
        return -EINVAL;
    *out_bound_uid = ~0U;

    /* Zero full /proc scan: pre-anchor strictly from unique install dir owner UID. */
    irc = (cfg->ops && cfg->ops->probe_installed_uids_fn)
              ? cfg->ops->probe_installed_uids_fn(cfg->data_app_root, cfg->manager_bundle,
                                                  installed_uids, &installed_cnt, cfg->ops->udata)
              : omnisu_mgr_probe_installed_uids(cfg->data_app_root, cfg->manager_bundle,
                                                installed_uids, &installed_cnt);
    if (irc != 0 || installed_cnt == 0U)
        return (irc != 0) ? irc : -ENOENT;
    if (installed_cnt > 1U)
        return -EAGAIN; /* Multiple user installs: wait for OMSUMGR1 peer auth to disambiguate */

    brc = omnisu_mgr_anchor_bind_uid(cfg, installed_uids[0], out_leaf_sha256);
    if (brc == 0)
        *out_bound_uid = installed_uids[0];
    return brc;
}

static inline const char *omnisu_mgr_hdc_mode_name(uint32_t mode)
{
    switch (mode) {
    case OMNISU_HDC_MODE_OFF:       return "off";
    case OMNISU_HDC_MODE_TTL:       return "ttl";
    case OMNISU_HDC_MODE_BOOT:      return "boot";
    case OMNISU_HDC_MODE_PERMANENT: return "permanent";
    default:                        return "unknown";
    }
}

static inline int omnisu_mgr_handle_request(const struct omnisu_mgr_daemon_cfg *cfg,
                                            const struct omnisu_mgr_peer_info *peer,
                                            const struct omnisu_mgr_wire_hdr *req,
                                            const char *req_payload,
                                            struct omnisu_mgr_wire_resp_hdr *resp,
                                            char *resp_payload, size_t resp_cap)
{
    uint32_t installed_uids[OMNISU_MGR_MAX_INSTALLED_UIDS];
    size_t installed_cnt = 0U;
    const char *proot;
    struct omnisu_info_resp info;
    int rc;
    int fd;

    if (!cfg || !cfg->ops || !peer || !req || !resp)
        return -EINVAL;
    memset(resp, 0, sizeof(*resp));
    resp->magic = OMNISU_MGR_WIRE_MAGIC;
    resp->version = OMNISU_MGR_WIRE_VERSION;
    resp->manager_uid = ~0U;
    if (resp_payload && resp_cap > 0U)
        resp_payload[0] = '\0';

    rc = omnisu_mgr_validate_wire_hdr(req);
    if (rc != 0) {
        resp->status = rc;
        return rc;
    }

    /* Gate 1: Valid OHOS App UID range (>= 20000, != 0, != shell, != nwebspawn) */
    if (!omnisu_mgr_uid_is_valid_app(peer->uid) || peer->pid <= 0) {
        resp->status = -EPERM;
        return -EPERM;
    }
    /* Gate 2: SELinux domain must be system_basic_hap */
    if (!omnisu_mgr_secctx_is_system_basic_hap(peer->secctx)) {
        resp->status = -EPERM;
        return -EPERM;
    }
    proot = (cfg->proc_root && cfg->proc_root[0] != '\0') ? cfg->proc_root : OMNISU_DEFAULT_PROC_ROOT;
    /* Gate 3 & 4: Pinned /proc/<pid> dirfd starttime stability, Uid/Gid/NSpid, cmdline EOF, Fail-Closed uid_map */
    if (!omnisu_mgr_verify_peer_proc_pinned(proot, peer->pid, peer->uid,
                                            peer->gid, peer->has_gid, cfg->manager_bundle)) {
        resp->status = -EPERM;
        return -EPERM;
    }
    /* Gate 5: Installed /data/app/el{1,2}/{0,100}/base/<bundle> owner UID match */
    if (((cfg->ops && cfg->ops->probe_installed_uids_fn)
             ? cfg->ops->probe_installed_uids_fn(cfg->data_app_root, cfg->manager_bundle,
                                                 installed_uids, &installed_cnt, cfg->ops->udata)
             : omnisu_mgr_probe_installed_uids(cfg->data_app_root, cfg->manager_bundle,
                                               installed_uids, &installed_cnt)) != 0 ||
        !omnisu_mgr_uid_in_list(peer->uid, installed_uids, installed_cnt)) {
        resp->status = -EPERM;
        return -EPERM;
    }
    /* Gate 5b: Re-verify peer pidfd + SO_PEERCRED before any kernel or disk mutation */
    if (cfg->ops->verify_peer_alive_fn && cfg->ops->verify_peer_alive_fn(cfg->ops->udata) != 0) {
        resp->status = -EACCES;
        return -EACCES;
    }

    /* Gate 6: Ensure verified manager cert binding in omnisu.ko */
    fd = cfg->ops->open_ctl_fn(cfg->ctl_path, OMNISU_ROLE_ROOT_CLI, cfg->ops->udata);
    if (fd < 0) {
        resp->status = (errno != 0) ? -errno : -ENOENT;
        return resp->status;
    }
    memset(&info, 0, sizeof(info));
    if (cfg->ops->ioctl_fn(fd, (unsigned long)OMNISU_IOC_GET_INFO, &info, cfg->ops->udata) != 0) {
        int err = (errno != 0) ? -errno : -EIO;
        (void)cfg->ops->close_fn(fd, cfg->ops->udata);
        resp->status = err;
        return err;
    }
    (void)cfg->ops->close_fn(fd, cfg->ops->udata);

    if (req->cmd == OMNISU_MGR_CMD_ENSURE_MANAGER || info.manager_uid != peer->uid) {
        uint8_t leaf_sha[OMNISU_SHA256_BYTES];
        rc = omnisu_mgr_anchor_bind_uid(cfg, peer->uid, leaf_sha);
        if (rc != 0) {
            resp->status = rc;
            return rc;
        }
        info.manager_uid = peer->uid;
    }

    resp->bound_active = 1U;
    resp->manager_uid = peer->uid;

    switch (req->cmd) {
    case OMNISU_MGR_CMD_ENSURE_MANAGER:
        if (resp_payload && resp_cap > 0U) {
            int n = snprintf(resp_payload, resp_cap,
                             "{\"ok\":true,\"bound_active\":true,\"manager_uid\":%u}",
                             peer->uid);
            if (n > 0 && (size_t)n < resp_cap)
                resp->payload_len = (uint32_t)n;
        }
        resp->status = 0;
        return 0;

    case OMNISU_MGR_CMD_GET_STATUS: {
        struct omnisu_mount_entry_req mreq;
        int mrc;
        int n;

        if (!resp_payload || resp_cap == 0U) {
            resp->status = -EINVAL;
            return -EINVAL;
        }
        fd = cfg->ops->open_ctl_fn(cfg->ctl_path, OMNISU_ROLE_ROOT_CLI, cfg->ops->udata);
        if (fd < 0) {
            resp->status = (errno != 0) ? -errno : -ENOENT;
            return resp->status;
        }
        memset(&info, 0, sizeof(info));
        if (cfg->ops->ioctl_fn(fd, (unsigned long)OMNISU_IOC_GET_INFO, &info, cfg->ops->udata) != 0) {
            int err = (errno != 0) ? -errno : -EIO;
            (void)cfg->ops->close_fn(fd, cfg->ops->udata);
            resp->status = err;
            return err;
        }
        memset(&mreq, 0, sizeof(mreq));
        mrc = cfg->ops->ioctl_fn(fd, (unsigned long)OMNISU_IOC_GET_MOUNT_AT, &mreq, cfg->ops->udata);
        (void)cfg->ops->close_fn(fd, cfg->ops->udata);
        if (mrc != 0) {
            int err = (errno != 0) ? -errno : -EIO;
            n = snprintf(resp_payload, resp_cap,
                         "{\"ok\":false,\"status\":\"error\",\"error_code\":%d,"
                         "\"error_stage\":\"get_mount_at\",\"abi_version\":%u,\"kmod_flags\":%u,"
                         "\"active_profiles\":%u,\"active_mounts\":null,\"mounts_available\":false,"
                         "\"hdc_mode\":\"%s\",\"hdc_remaining_ms\":%llu,"
                         "\"safe_mode\":%u,\"audit_count\":%u}",
                         err, info.abi_version, info.kmod_flags, info.active_profile_count,
                         omnisu_mgr_hdc_mode_name(info.hdc_mode),
                         (unsigned long long)info.hdc_remaining_ms,
                         info.safe_mode_active, info.audit_entry_count);
            if (n > 0 && (size_t)n < resp_cap)
                resp->payload_len = (uint32_t)n;
            resp->status = err;
            return err;
        }
        {
            char mods_json[4096];
            int mlist_rc = omnisu_mgr_list_modules_json(cfg->modules_dir, mods_json, sizeof(mods_json));
            if (mlist_rc == 0) {
                n = snprintf(resp_payload, resp_cap,
                             "{\"ok\":true,\"status\":\"ok\",\"error_code\":0,"
                             "\"abi_version\":%u,\"kmod_flags\":%u,\"active_profiles\":%u,"
                             "\"active_mounts\":%u,\"mounts_available\":true,\"hdc_mode\":\"%s\","
                             "\"hdc_remaining_ms\":%llu,\"safe_mode\":%u,\"audit_count\":%u,"
                             "\"manager_uid\":%u,\"modules\":%s}",
                             info.abi_version, info.kmod_flags, info.active_profile_count,
                             mreq.total_count, omnisu_mgr_hdc_mode_name(info.hdc_mode),
                             (unsigned long long)info.hdc_remaining_ms, info.safe_mode_active,
                             info.audit_entry_count, info.manager_uid, mods_json);
                if (n > 0 && (size_t)n < resp_cap) {
                    resp->payload_len = (uint32_t)n;
                    resp->status = 0;
                    return 0;
                }
                mlist_rc = -ENOSPC;
            }
            if (mlist_rc == -ENOSPC) {
                n = snprintf(resp_payload, resp_cap,
                             "{\"ok\":true,\"status\":\"ok\",\"error_code\":0,"
                             "\"abi_version\":%u,\"kmod_flags\":%u,\"active_profiles\":%u,"
                             "\"active_mounts\":%u,\"mounts_available\":true,\"hdc_mode\":\"%s\","
                             "\"hdc_remaining_ms\":%llu,\"safe_mode\":%u,\"audit_count\":%u,"
                             "\"manager_uid\":%u,\"modules\":null,\"modules_truncated\":true}",
                             info.abi_version, info.kmod_flags, info.active_profile_count,
                             mreq.total_count, omnisu_mgr_hdc_mode_name(info.hdc_mode),
                             (unsigned long long)info.hdc_remaining_ms, info.safe_mode_active,
                             info.audit_entry_count, info.manager_uid);
                if (n <= 0 || (size_t)n >= resp_cap) {
                    resp->status = -ENOSPC;
                    return -ENOSPC;
                }
                resp->payload_len = (uint32_t)n;
                resp->status = 0;
                return 0;
            }
            resp->status = mlist_rc;
            return mlist_rc;
        }
    }

    case OMNISU_MGR_CMD_SET_HDC_MODE: {
        struct omnisu_hdc_mode_req hreq;
        int hdc_lock_fd = -1;
        int save_rc;

        memset(&hreq, 0, sizeof(hreq));
        hreq.mode = req->param0;
        hreq.ttl_seconds = req->param1;
        hreq.max_sessions = req->param2;
        hreq.persist_flag = (req->param0 == OMNISU_HDC_MODE_PERMANENT) ? 1U : 0U;
        if (hreq.mode > OMNISU_HDC_MODE_MAX) {
            resp->status = -EINVAL;
            return -EINVAL;
        }
        if (hreq.mode == OMNISU_HDC_MODE_TTL &&
            (hreq.ttl_seconds == 0U || hreq.ttl_seconds > 31536000U)) {
            resp->status = -EINVAL;
            return -EINVAL;
        }

        if (cfg->hdc_conf_path && cfg->hdc_conf_path[0] != '\0') {
            rc = omnisu_cfg_lock_acquire(cfg->hdc_conf_path, &hdc_lock_fd);
            if (rc != 0) {
                resp->status = rc;
                return rc;
            }
        }

        fd = cfg->ops->open_ctl_fn(cfg->ctl_path, OMNISU_ROLE_ROOT_CLI, cfg->ops->udata);
        if (fd < 0) {
            int err = (errno != 0) ? -errno : -ENOENT;
            if (hdc_lock_fd >= 0)
                omnisu_cfg_lock_release(hdc_lock_fd);
            resp->status = err;
            return err;
        }
        if (cfg->ops->ioctl_fn(fd, (unsigned long)OMNISU_IOC_SET_HDC_MODE, &hreq, cfg->ops->udata) != 0) {
            int err = (errno != 0) ? -errno : -EIO;
            (void)cfg->ops->close_fn(fd, cfg->ops->udata);
            if (hdc_lock_fd >= 0)
                omnisu_cfg_lock_release(hdc_lock_fd);
            resp->status = err;
            return err;
        }

        save_rc = cfg->ops->save_hdc_conf_fn
                      ? cfg->ops->save_hdc_conf_fn(cfg->hdc_conf_path,
                                                     hreq.mode == OMNISU_HDC_MODE_PERMANENT,
                                                     cfg->ops->udata)
                      : omnisu_hdc_conf_save(cfg->hdc_conf_path, NULL,
                                             hreq.mode == OMNISU_HDC_MODE_PERMANENT);
        if (save_rc != 0 && hreq.mode == OMNISU_HDC_MODE_PERMANENT) {
            struct omnisu_hdc_mode_req off_req;
            memset(&off_req, 0, sizeof(off_req));
            (void)cfg->ops->ioctl_fn(fd, (unsigned long)OMNISU_IOC_SET_HDC_MODE, &off_req, cfg->ops->udata);
        }
        (void)cfg->ops->close_fn(fd, cfg->ops->udata);
        if (hdc_lock_fd >= 0)
            omnisu_cfg_lock_release(hdc_lock_fd);
        resp->status = save_rc;
        return save_rc;
    }

    case OMNISU_MGR_CMD_LIST_MODULES:
        if (!resp_payload || resp_cap == 0U) {
            resp->status = -EINVAL;
            return -EINVAL;
        }
        rc = omnisu_mgr_list_modules_json(cfg->modules_dir, resp_payload, resp_cap);
        if (rc == 0)
            resp->payload_len = (uint32_t)strlen(resp_payload);
        resp->status = rc;
        return rc;

    case OMNISU_MGR_CMD_SET_MODULE_ENABLED:
        if (req->payload_len != 0U || req->param0 > 1U) {
            resp->status = -EINVAL;
            return -EINVAL;
        }
        rc = omnisu_mgr_set_module_enabled_ops(cfg->modules_dir, req->module_id,
                                               req->param0 != 0U, NULL);
        resp->status = rc;
        return rc;

    case OMNISU_MGR_CMD_GET_MODULE_SCOPE:
        if (!resp_payload || resp_cap == 0U) {
            resp->status = -EINVAL;
            return -EINVAL;
        }
        {
            char scope_path[320];
            if (!omnisu_mgr_module_id_valid(req->module_id)) {
                resp->status = -EINVAL;
                return -EINVAL;
            }
            if (snprintf(scope_path, sizeof(scope_path), "%s/%s/spawnisk/scope.conf",
                         cfg->modules_dir, req->module_id) >= (int)sizeof(scope_path)) {
                resp->status = -ENAMETOOLONG;
                return -ENAMETOOLONG;
            }
            rc = omnisu_mgr_read_scope_file_locked(scope_path, resp_payload, resp_cap);
            if (rc == 0)
                resp->payload_len = (uint32_t)strlen(resp_payload);
            resp->status = rc;
            return rc;
        }

    case OMNISU_MGR_CMD_SET_MODULE_SCOPE:
        if (!req_payload || req->payload_len == 0U || req->payload_len > OMNISU_MGR_SCOPE_MAX_BYTES) {
            resp->status = -EINVAL;
            return -EINVAL;
        }
        if (memchr(req_payload, '\0', req->payload_len) != NULL) {
            resp->status = -EINVAL;
            return -EINVAL;
        }
        {
            char scope_buf[OMNISU_MGR_SCOPE_MAX_BYTES + 1U];
            memcpy(scope_buf, req_payload, req->payload_len);
            scope_buf[req->payload_len] = '\0';
            rc = omnisu_mgr_set_module_scope_ops(cfg->modules_dir, req->module_id, scope_buf, NULL);
            resp->status = rc;
            return rc;
        }

    case OMNISU_MGR_CMD_MERGE_MODULE_SCOPE: {
        struct omnisu_mgr_merge_hdr mh;
        char en_buf[OMNISU_MGR_SCOPE_MAX_BYTES + 1U];
        char dis_buf[OMNISU_MGR_SCOPE_MAX_BYTES + 1U];

        if (!req_payload || req->payload_len < sizeof(mh)) {
            resp->status = -EINVAL;
            return -EINVAL;
        }
        memcpy(&mh, req_payload, sizeof(mh));
        if (mh.enable_len > OMNISU_MGR_SCOPE_MAX_BYTES ||
            mh.disable_len > OMNISU_MGR_SCOPE_MAX_BYTES ||
            sizeof(mh) + (size_t)mh.enable_len + (size_t)mh.disable_len != (size_t)req->payload_len) {
            resp->status = -EINVAL;
            return -EINVAL;
        }
        if (memchr(req_payload + sizeof(mh), '\0', mh.enable_len) != NULL ||
            memchr(req_payload + sizeof(mh) + mh.enable_len, '\0', mh.disable_len) != NULL) {
            resp->status = -EINVAL;
            return -EINVAL;
        }
        memcpy(en_buf, req_payload + sizeof(mh), mh.enable_len);
        en_buf[mh.enable_len] = '\0';
        memcpy(dis_buf, req_payload + sizeof(mh) + mh.enable_len, mh.disable_len);
        dis_buf[mh.disable_len] = '\0';
        rc = omnisu_mgr_merge_module_scope_ops(cfg->modules_dir, req->module_id,
                                               en_buf, dis_buf, NULL);
        resp->status = rc;
        return rc;
    }

    default:
        resp->status = -EINVAL;
        return -EINVAL;
    }
}

#ifdef __cplusplus
}
#endif

#endif /* OMNISU_MGR_IPC_H */
