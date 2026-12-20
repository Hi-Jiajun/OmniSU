#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline SELinux CIL verification gate for selinux/omnisu_root.cil.

Supports two modes:
  1. Standalone mode (--standalone): static redline lint + minimal self-contained
     base CIL compilation via secilc35 / secilc (-O -D -c 31 -U deny) when available.
  2. Full HarmonyOS dual-policy mode (--base-cil-dir + --vendor-common-cil):
     runs strict neverallow delta checks (Normal & Developer) against baseline,
     verifies Clean R1 == R2 binary builds for both standard and -D (strip-dontaudit)
     policies, and optionally runs libsepol AV/CTX assertions + exports compiled policy.31.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True

STANDALONE_MINIMAL_BASE = """
(handleunknown deny)
(mls true)
(sid kernel)
(sidorder (kernel))
(class process (getattr transition dyntransition siginh rlimitinh noatsecure signal sigkill sigstop signull fork sigchld getsched setsched setpgid getcap setcap setrlimit setexec setcurrent execmem))
(class file (entrypoint ioctl read write create open getattr setattr append map execute execute_no_trans execmod rename unlink lock relabelfrom relabelto))
(class dir (ioctl create open read write getattr setattr search add_name remove_name rmdir lock mounton relabelfrom relabelto))
(class lnk_file (create open read getattr unlink))
(class chr_file (read write open getattr ioctl map))
(class blk_file (read open getattr ioctl))
(class sock_file (create open read write getattr setattr unlink))
(class fifo_file (read write open getattr lock append ioctl))
(class fd (use))
(class filesystem (associate getattr mount unmount remount))
(class system (syslog_read))
(class unix_stream_socket (create bind listen accept connect read write getattr setattr setopt getopt shutdown connectto ioctl))
(class unix_dgram_socket (create bind connect read write getattr setattr setopt getopt sendto))
(class capability (chown fowner fsetid kill net_admin net_raw setgid setpcap setuid sys_admin sys_chroot sys_nice sys_resource))
(class capability2 (syslog))
(classorder (process file dir lnk_file chr_file blk_file sock_file fifo_file fd filesystem system unix_stream_socket unix_dgram_socket capability capability2))
(sensitivity s0)
(sensitivityorder (s0))
(category c0)
(categoryorder (c0))
(sensitivitycategory s0 (c0))
(user u)
(userrole u r)
(userrole u object_r)
(userlevel u (s0))
(userrange u ((s0) (s0)))
(role r)
(role object_r)
(type kernel)
(roletype r kernel)
(sidcontext kernel (u r kernel ((s0) (s0))))
(typeattribute domain)
(typeattribute file_attr)
(typeattribute data_file_attr)
(typeattribute dev_attr)
(typeattribute mlstrustedsubject)
(typeattribute mlstrustedobject)
(type kernel_40) (roletype r kernel_40)
(type init_40) (roletype r init_40)
(type sh_40) (roletype r sh_40)
(type hdcd_40) (roletype r hdcd_40)
(typeattributeset domain (init_40 sh_40 hdcd_40))
(type vendor_file_40) (roletype object_r vendor_file_40)
(type data_local_tmp_40) (roletype object_r data_local_tmp_40)
(type appspawn_40) (roletype r appspawn_40)
(type nwebspawn_40) (roletype r nwebspawn_40)
(type system_basic_hap_40) (roletype r system_basic_hap_40)
(type rootfs_40) (roletype object_r rootfs_40)
(type system_file_40) (roletype object_r system_file_40)
(type etc_file_40) (roletype object_r etc_file_40)
(type system_etc_file_40) (roletype object_r system_etc_file_40)
(type system_etc_musl_file_40) (roletype object_r system_etc_musl_file_40)
(type musl_param_40) (roletype object_r musl_param_40)
(type system_bin_file_40) (roletype object_r system_bin_file_40)
(type system_lib_file_40) (roletype object_r system_lib_file_40)
(type lib_file_40) (roletype object_r lib_file_40)
(type sh_exec_40) (roletype object_r sh_exec_40)
(type data_file_40) (roletype object_r data_file_40)
(type data_app_file_40) (roletype object_r data_app_file_40)
(type data_app_el1_file_40) (roletype object_r data_app_el1_file_40)
(type data_app_el2_file_40) (roletype object_r data_app_el2_file_40)
(type system_basic_hap_data_file_40) (roletype object_r system_basic_hap_data_file_40)
(type appdat_40) (roletype object_r appdat_40)
(type data_service_file_40) (roletype object_r data_service_file_40)
(type data_service_el1_file_40) (roletype object_r data_service_el1_file_40)
(type labeledfs_40) (roletype object_r labeledfs_40)
(type tmpfs_40) (roletype object_r tmpfs_40)
(type selinuxfs_40) (roletype object_r selinuxfs_40)
(type dev_file_40) (roletype object_r dev_file_40)
(type dev_unix_file_40) (roletype object_r dev_unix_file_40)
(type dev_unix_socket_40) (roletype object_r dev_unix_socket_40)
(type dev_null_file_40) (roletype object_r dev_null_file_40)
(type dev_zero_file_40) (roletype object_r dev_zero_file_40)
(type dev_random_file_40) (roletype object_r dev_random_file_40)
(type dev_console_file_40) (roletype object_r dev_console_file_40)
(type dev_pts_file_40) (roletype object_r dev_pts_file_40)
(type dev_ptmx_40) (roletype object_r dev_ptmx_40)
(type devpts_40) (roletype object_r devpts_40)
(type tty_device_40) (roletype object_r tty_device_40)
(type dev_kmsg_file_40) (roletype object_r dev_kmsg_file_40)
(type dev_loop_control_file_40) (roletype object_r dev_loop_control_file_40)
(type dev_block_file_40) (roletype object_r dev_block_file_40)
(type dev_parameters_file_40) (roletype object_r dev_parameters_file_40)
(type dev_at_file_40) (roletype object_r dev_at_file_40)
(type proc_file_40) (roletype object_r proc_file_40)
(type proc_cmdline_file_40) (roletype object_r proc_cmdline_file_40)
(type proc_cpuinfo_file_40) (roletype object_r proc_cpuinfo_file_40)
(type proc_filesystems_file_40) (roletype object_r proc_filesystems_file_40)
(type proc_loadavg_file_40) (roletype object_r proc_loadavg_file_40)
(type proc_meminfo_file_40) (roletype object_r proc_meminfo_file_40)
(type proc_modules_file_40) (roletype object_r proc_modules_file_40)
(type proc_net_40) (roletype object_r proc_net_40)
(type proc_stat_file_40) (roletype object_r proc_stat_file_40)
(type proc_uptime_file_40) (roletype object_r proc_uptime_file_40)
(type proc_version_file_40) (roletype object_r proc_version_file_40)
(type toybox_exec_40) (roletype object_r toybox_exec_40)
(type hilog_exec_40) (roletype object_r hilog_exec_40)
(type hilog_param_40) (roletype object_r hilog_param_40)
(type system_etc_hilog_file_40) (roletype object_r system_etc_hilog_file_40)
(type hilog_output_socket_40) (roletype object_r hilog_output_socket_40)
(type hilog_control_pub_socket_40) (roletype object_r hilog_control_pub_socket_40)
(type hilogd_40) (roletype r hilogd_40)
(type data_hilogd_file_40) (roletype object_r data_hilogd_file_40)
(type sys_file_40) (roletype object_r sys_file_40)
(type sysfs_transparent_hugepage) (roletype object_r sysfs_transparent_hugepage)
(type sysfs_block_loop) (roletype object_r sysfs_block_loop)
(type process_etc_file_40) (roletype object_r process_etc_file_40)
(type vendor_lib_file_40) (roletype object_r vendor_lib_file_40)
(type sys_prod_file_40) (roletype object_r sys_prod_file_40)
(type param_exec_40) (roletype object_r param_exec_40)
(type hilog_input_socket_40) (roletype object_r hilog_input_socket_40)
(type hitrace_param_40) (roletype object_r hitrace_param_40)
(type devinfo_public_param_40) (roletype object_r devinfo_public_param_40)
(type time_param_40) (roletype object_r time_param_40)
(type i18n_param_tz_override_40) (roletype object_r i18n_param_tz_override_40)
(type hook_param_40) (roletype object_r hook_param_40)
(type versiontype_param_40) (roletype object_r versiontype_param_40)
(type develop_private_param_40) (roletype object_r develop_private_param_40)
(type startup_init_param_40) (roletype object_r startup_init_param_40)
(type system_usr_file_40) (roletype object_r system_usr_file_40)
(type chip_prod_file_40) (roletype object_r chip_prod_file_40)
(type data_service_el0_file_40) (roletype object_r data_service_el0_file_40)
(type vendor_etc_file_40) (roletype object_r vendor_etc_file_40)
(type sysfs_leds_40) (roletype object_r sysfs_leds_40)
(type sysfs_led_40) (roletype object_r sysfs_led_40)
(type proc_cgroups_file_40) (roletype object_r proc_cgroups_file_40)
(type cgroup_40) (roletype object_r cgroup_40)
(type sysfs_fs_f2fs_40) (roletype object_r sysfs_fs_f2fs_40)
"""

LIBSEPOL_CHECKER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/services.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/context.h>

static int check_av(policydb_t *db, const char *src, const char *tgt,
                    const char *tclass, const char *perm, int expect_allow)
{
    type_datum_t *sd = hashtab_search(db->p_types.table, (hashtab_key_t)src);
    type_datum_t *td = hashtab_search(db->p_types.table, (hashtab_key_t)tgt);
    class_datum_t *cd = hashtab_search(db->p_classes.table, (hashtab_key_t)tclass);
    perm_datum_t *pd = NULL;
    avtab_key_t key;
    avtab_datum_t *av;
    int allowed = 0;

    ebitmap_t *smap;
    ebitmap_t *tmap;
    unsigned int si, ti;

    if (!sd || !td || !cd) {
        fprintf(stderr, "MISS symbol: %s %s %s\n", src, tgt, tclass);
        return 1;
    }
    pd = hashtab_search(cd->permissions.table, (hashtab_key_t)perm);
    if (!pd && cd->comdatum)
        pd = hashtab_search(cd->comdatum->permissions.table, (hashtab_key_t)perm);
    if (!pd) {
        fprintf(stderr, "MISS perm: %s:%s\n", tclass, perm);
        return 1;
    }

    /* Walk type_attr_map identically to kernel context_struct_compute_av() */
    smap = &db->type_attr_map[sd->s.value - 1U];
    tmap = &db->type_attr_map[td->s.value - 1U];
    for (si = 0U; si < db->p_types.nprim && !allowed; si++) {
        if (!ebitmap_get_bit(smap, si) && (si + 1U) != sd->s.value)
            continue;
        for (ti = 0U; ti < db->p_types.nprim; ti++) {
            if (!ebitmap_get_bit(tmap, ti) && (ti + 1U) != td->s.value)
                continue;
            memset(&key, 0, sizeof(key));
            key.source_type = (uint16_t)(si + 1U);
            key.target_type = (uint16_t)(ti + 1U);
            key.target_class = cd->s.value;
            key.specified = AVTAB_ALLOWED;
            av = avtab_search(&db->te_avtab, &key);
            if (av && (av->data & (1U << (pd->s.value - 1U)))) {
                allowed = 1;
                break;
            }
        }
    }
    if (allowed != expect_allow) {
        fprintf(stderr, "FAIL AV %s %s %s %s: got=%d expect=%d\n",
                src, tgt, tclass, perm, allowed, expect_allow);
        return 1;
    }
    return 0;
}

static int check_ctx(policydb_t *db, const char *ctx)
{
    char buf[128];
    char *u, *r, *t, *mls;
    user_datum_t *ud;
    role_datum_t *rd;
    type_datum_t *td;

    if (strlen(ctx) >= sizeof(buf))
        return 1;
    strcpy(buf, ctx);
    u = strtok(buf, ":");
    r = strtok(NULL, ":");
    t = strtok(NULL, ":");
    mls = strtok(NULL, ":");
    if (!u || !r || !t || !mls)
        return 1;
    ud = hashtab_search(db->p_users.table, (hashtab_key_t)u);
    rd = hashtab_search(db->p_roles.table, (hashtab_key_t)r);
    td = hashtab_search(db->p_types.table, (hashtab_key_t)t);
    if (!ud || !rd || !td) {
        fprintf(stderr, "FAIL CTX %s\n", ctx);
        return 1;
    }
    /* In binary SELinux policydb, object_r (OBJECT_R_VAL=1) implicitly allows all object types */
    if (strcmp(r, "object_r") != 0 &&
        !ebitmap_get_bit(&rd->types.types, td->s.value - 1U)) {
        fprintf(stderr, "FAIL ROLETYPE %s:%s\n", r, t);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    FILE *fp;
    struct policy_file pf;
    policydb_t db;
    int fails = 0;
    int checks = 0;

    if (argc < 2)
        return 2;
    fp = fopen(argv[1], "rb");
    if (!fp)
        return 2;
    policy_file_init(&pf);
    pf.type = PF_USE_STDIO;
    pf.fp = fp;
    if (policydb_init(&db) != 0 || policydb_read(&db, &pf, 0) != 0) {
        fclose(fp);
        return 3;
    }
    fclose(fp);

    checks++; fails += check_ctx(&db, "u:r:omnisu_root:s0");
    checks++; fails += check_ctx(&db, "u:object_r:omnisu_exec:s0");
    checks++; fails += check_ctx(&db, "u:object_r:omnisu_data_file:s0");
    checks++; fails += check_ctx(&db, "u:object_r:omnisu_socket:s0");
    checks++; fails += check_av(&db, "init", "omnisu_root", "process", "transition", 1);
    checks++; fails += check_av(&db, "init", "omnisu_root", "process", "dyntransition", 1);
    checks++; fails += check_av(&db, "omnisu_root", "omnisu_exec", "file", "entrypoint", 1);
    checks++; fails += check_av(&db, "omnisu_root", "omnisu_data_file", "file", "write", 1);
    checks++; fails += check_av(&db, "omnisu_root", "omnisu_socket", "sock_file", "create", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_lib_file", "file", "execute", 1);
    checks++; fails += check_av(&db, "omnisu_root", "labeledfs", "filesystem", "mount", 1);
    checks++; fails += check_av(&db, "omnisu_root", "omnisu_root", "process", "setpgid", 1);
    checks++; fails += check_av(&db, "omnisu_root", "omnisu_root", "process", "getcap", 1);
    checks++; fails += check_av(&db, "omnisu_root", "omnisu_root", "process", "setcap", 1);
    checks++; fails += check_av(&db, "sh", "omnisu_root", "unix_stream_socket", "connectto", 1);
    checks++; fails += check_av(&db, "hdcd", "omnisu_root", "unix_stream_socket", "connectto", 1);
    checks++; fails += check_av(&db, "init", "data_file", "dir", "relabelfrom", 1);
    checks++; fails += check_av(&db, "init", "data_file", "file", "relabelfrom", 1);
    checks++; fails += check_av(&db, "init", "omnisu_data_file", "dir", "relabelfrom", 1);
    checks++; fails += check_av(&db, "init", "omnisu_data_file", "dir", "relabelto", 1);
    checks++; fails += check_av(&db, "init", "omnisu_data_file", "file", "relabelfrom", 1);
    checks++; fails += check_av(&db, "init", "omnisu_data_file", "file", "relabelto", 1);
    checks++; fails += check_av(&db, "system_basic_hap", "dev_unix_socket", "dir", "search", 1);
    checks++; fails += check_av(&db, "system_basic_hap", "dev_unix_socket", "dir", "getattr", 1);
    checks++; fails += check_av(&db, "system_basic_hap", "omnisu_socket", "sock_file", "getattr", 1);
    checks++; fails += check_av(&db, "system_basic_hap", "omnisu_socket", "sock_file", "write", 1);
    checks++; fails += check_av(&db, "system_basic_hap", "omnisu_root", "unix_stream_socket", "connectto", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_basic_hap", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_basic_hap", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_file", "lnk_file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_etc_file", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_etc_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_etc_file", "lnk_file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "lib_file", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "lib_file", "file", "execute", 1);
    checks++; fails += check_av(&db, "omnisu_root", "lib_file", "lnk_file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "etc_file", "lnk_file", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "etc_file", "lnk_file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_etc_musl_file", "dir", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_etc_musl_file", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_etc_musl_file", "file", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_etc_musl_file", "file", "map", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_etc_musl_file", "file", "open", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_etc_musl_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "musl_param", "file", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "musl_param", "file", "map", 1);
    checks++; fails += check_av(&db, "omnisu_root", "musl_param", "file", "open", 1);
    checks++; fails += check_av(&db, "omnisu_root", "musl_param", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "selinuxfs", "filesystem", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "proc_file", "filesystem", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sys_file", "filesystem", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "kernel", "fd", "use", 1);
    checks++; fails += check_av(&db, "omnisu_root", "dev_kmsg_file", "chr_file", "open", 1);
    checks++; fails += check_av(&db, "omnisu_root", "dev_kmsg_file", "chr_file", "write", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "fd", "use", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "fifo_file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "fifo_file", "write", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "fifo_file", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "fifo_file", "ioctl", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "fifo_file", "append", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "unix_stream_socket", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "unix_stream_socket", "write", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "unix_stream_socket", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "unix_stream_socket", "getopt", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "unix_stream_socket", "setopt", 1);
    checks++; fails += check_av(&db, "omnisu_root", "omnisu_root", "fifo_file", "ioctl", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "unix_stream_socket", "shutdown", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "unix_stream_socket", "ioctl", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "fd", "use", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "fifo_file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "fifo_file", "write", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "fifo_file", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "fifo_file", "ioctl", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "fifo_file", "append", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "unix_stream_socket", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "unix_stream_socket", "write", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "unix_stream_socket", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "unix_stream_socket", "ioctl", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "dir", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "file", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "file", "open", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "lnk_file", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "lnk_file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "process", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "dir", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "lnk_file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "process", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "vendor_file", "dir", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "vendor_file", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "vendor_file", "file", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "vendor_file", "lnk_file", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "data_local_tmp", "dir", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "data_local_tmp", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "data_local_tmp", "file", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "data_local_tmp", "lnk_file", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "dev_pts_file", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "dev_ptmx", "chr_file", "open", 1);
    checks++; fails += check_av(&db, "omnisu_root", "devpts", "chr_file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "devpts", "chr_file", "write", 1);
    checks++; fails += check_av(&db, "omnisu_root", "devpts", "chr_file", "ioctl", 1);
    checks++; fails += check_av(&db, "omnisu_root", "devpts", "chr_file", "open", 1);
    checks++; fails += check_av(&db, "omnisu_root", "tty_device", "chr_file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "tty_device", "chr_file", "write", 1);
    checks++; fails += check_av(&db, "omnisu_root", "tty_device", "chr_file", "ioctl", 1);
    checks++; fails += check_av(&db, "omnisu_root", "tty_device", "chr_file", "open", 1);
    checks++; fails += check_av(&db, "omnisu_root", "dev_null_file", "chr_file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "dev_null_file", "chr_file", "write", 1);
    checks++; fails += check_av(&db, "omnisu_root", "dev_null_file", "chr_file", "ioctl", 1);
    checks++; fails += check_av(&db, "omnisu_root", "dev_null_file", "chr_file", "open", 1);
    checks++; fails += check_av(&db, "omnisu_root", "omnisu_root", "capability2", "syslog", 1);
    checks++; fails += check_av(&db, "omnisu_root", "kernel", "system", "syslog_read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "toybox_exec", "file", "execute", 1);
    checks++; fails += check_av(&db, "omnisu_root", "toybox_exec", "file", "execute_no_trans", 1);
    checks++; fails += check_av(&db, "omnisu_root", "toybox_exec", "lnk_file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "proc_cmdline_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "proc_cpuinfo_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "proc_filesystems_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "proc_loadavg_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "proc_meminfo_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "proc_modules_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "proc_net", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "proc_stat_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "proc_uptime_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "proc_version_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hilog_exec", "file", "execute_no_trans", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hilog_param", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_etc_hilog_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hilog_output_socket", "sock_file", "write", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hilog_input_socket", "sock_file", "write", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hilog_input_socket", "sock_file", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hilog_control_pub_socket", "sock_file", "write", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hilogd", "unix_stream_socket", "connectto", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hilogd", "unix_dgram_socket", "sendto", 1);
    checks++; fails += check_av(&db, "omnisu_root", "data_hilogd_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "etc_file", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "etc_file", "dir", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "etc_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "etc_file", "file", "open", 1);
    checks++; fails += check_av(&db, "omnisu_root", "etc_file", "file", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "process_etc_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "process_etc_file", "file", "open", 1);
    checks++; fails += check_av(&db, "omnisu_root", "process_etc_file", "file", "map", 1);
    checks++; fails += check_av(&db, "omnisu_root", "process_etc_file", "file", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "vendor_lib_file", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "vendor_lib_file", "dir", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sys_prod_file", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sys_prod_file", "dir", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "param_exec", "file", "execute", 1);
    checks++; fails += check_av(&db, "omnisu_root", "param_exec", "file", "execute_no_trans", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hitrace_param", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "devinfo_public_param", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "time_param", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "i18n_param_tz_override", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "hook_param", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "versiontype_param", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "develop_private_param", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "startup_init_param", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_usr_file", "lnk_file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "chip_prod_file", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "data_service_el0_file", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "vendor_etc_file", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "vendor_etc_file", "dir", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "vendor_etc_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sysfs_leds", "dir", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sysfs_led", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sysfs_led", "lnk_file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "proc_cgroups_file", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "cgroup", "dir", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "cgroup", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sysfs_fs_f2fs", "dir", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "sysfs_fs_f2fs", "file", "read", 1);
    checks++; fails += check_av(&db, "omnisu_root", "data_app_file", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "data_app_el1_file", "dir", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "data_app_el1_file", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "data_app_el2_file", "dir", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "data_app_el2_file", "dir", "search", 1);
    checks++; fails += check_av(&db, "omnisu_root", "system_basic_hap_data_file", "dir", "getattr", 1);
    checks++; fails += check_av(&db, "omnisu_root", "appdat", "dir", "getattr", 1);
    /* Negative least-privilege redlines */
    checks++; fails += check_av(&db, "omnisu_root", "dev_kmsg_file", "chr_file", "read", 0);
    checks++; fails += check_av(&db, "omnisu_root", "kernel", "system", "module_load", 0);
    checks++; fails += check_av(&db, "omnisu_root", "kernel", "system", "policy_load", 0);
    checks++; fails += check_av(&db, "omnisu_root", "kernel", "system", "syslog_mod", 0);
    checks++; fails += check_av(&db, "omnisu_root", "kernel", "system", "syslog_console", 0);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "fifo_file", "open", 0);
    checks++; fails += check_av(&db, "omnisu_root", "hdcd", "fifo_file", "unlink", 0);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "unix_stream_socket", "connectto", 0);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "unix_stream_socket", "setopt", 0);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "vendor_file", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "data_local_tmp", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "hilog_input_socket", "sock_file", "read", 0);
    checks++; fails += check_av(&db, "omnisu_root", "hilog_input_socket", "sock_file", "unlink", 0);
    checks++; fails += check_av(&db, "omnisu_root", "hilog_control_socket", "sock_file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "etc_file", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "process_etc_file", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "vendor_lib_file", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "vendor_lib_file", "file", "execute", 0);
    checks++; fails += check_av(&db, "omnisu_root", "sys_prod_file", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "vendor_etc_file", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "vendor_etc_file", "lnk_file", "read", 0);
    checks++; fails += check_av(&db, "omnisu_root", "hitrace_param", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "devinfo_public_param", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "time_param", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "i18n_param_tz_override", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "hook_param", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "versiontype_param", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "develop_private_param", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "startup_init_param", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "chip_prod_file", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "data_service_el0_file", "file", "read", 0);
    checks++; fails += check_av(&db, "omnisu_root", "data_service_el0_file", "dir", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "cgroup", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "cgroup", "file", "create", 0);
    checks++; fails += check_av(&db, "omnisu_root", "sysfs_led", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "sysfs_fs_f2fs", "file", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "system_basic_hap_data_file", "dir", "open", 0);
    checks++; fails += check_av(&db, "omnisu_root", "system_basic_hap_data_file", "dir", "read", 0);
    checks++; fails += check_av(&db, "omnisu_root", "system_basic_hap_data_file", "dir", "write", 0);
    checks++; fails += check_av(&db, "omnisu_root", "omnisu_root", "capability", "dac_override", 0);
    checks++; fails += check_av(&db, "omnisu_root", "omnisu_root", "capability", "dac_read_search", 0);
    checks++; fails += check_av(&db, "omnisu_root", "init", "process", "getcap", 0);
    checks++; fails += check_av(&db, "omnisu_root", "sh", "process", "getcap", 0);
    checks++; fails += check_av(&db, "sh", "omnisu_root", "process", "getcap", 0);
    checks++; fails += check_av(&db, "system_basic_hap", "omnisu_root", "process", "getcap", 0);
    checks++; fails += check_av(&db, "normal_hap", "omnisu_root", "process", "getcap", 0);
    checks++; fails += check_av(&db, "sh", "omnisu_data_file", "file", "write", 0);
    checks++; fails += check_av(&db, "sh", "omnisu_root", "process", "transition", 0);
    checks++; fails += check_av(&db, "system_basic_hap", "omnisu_data_file", "file", "read", 0);
    checks++; fails += check_av(&db, "system_basic_hap", "omnisu_data_file", "file", "write", 0);
    checks++; fails += check_av(&db, "normal_hap", "omnisu_socket", "sock_file", "write", 0);
    checks++; fails += check_av(&db, "normal_hap", "omnisu_root", "unix_stream_socket", "connectto", 0);
    checks++; fails += check_av(&db, "normal_hap", "omnisu_data_file", "file", "read", 0);

    printf("LIBSEPOL_OMNISU_VERIFY vers=%u mls=%d checks=%d passed=%d TOTAL_FAILS=%d\n",
           db.policyvers, db.mls, checks, checks - fails, fails);
    policydb_destroy(&db);
    return fails == 0 ? 0 : 1;
}
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def lint_cil(cil_path: Path) -> dict:
    txt = cil_path.read_text(encoding="utf-8")
    errors: list[str] = []
    rules = 0
    seen: set[str] = set()
    dups = 0

    if "\u00b7" in txt or "\u30fb" in txt:
        errors.append("contains forbidden middle-dot character")

    depth = 0
    for lineno, raw_ln in enumerate(txt.splitlines(), 1):
        code = raw_ln.split(";", 1)[0].strip()
        if not code:
            continue
        depth += code.count("(") - code.count(")")
        if depth < 0:
            errors.append(f"line {lineno}: unmatched ')'")
        low = code.lower()
        if low.startswith("(dontaudit"):
            errors.append(f"line {lineno}: forbidden dontaudit rule")
        if low.startswith("(typepermissive"):
            errors.append(f"line {lineno}: forbidden typepermissive rule")
        if "unlabeled" in low:
            errors.append(f"line {lineno}: forbidden unlabeled reference")
        if "dac_override" in low or "dac_read_search" in low:
            errors.append(f"line {lineno}: forbidden dac_override/dac_read_search capability")
        if re.search(r"\*", code):
            errors.append(f"line {lineno}: forbidden wildcard '*'")
        norm = re.sub(r"\s+", " ", code)
        if norm in seen:
            dups += 1
        seen.add(norm)
        rules += 1

    if depth != 0:
        errors.append(f"unbalanced parentheses (net depth={depth})")
    if errors:
        raise RuntimeError("CIL lint failed: " + "; ".join(errors))
    return {"rules": rules, "duplicates": dups, "sha256": sha256_file(cil_path)}


def lint_file_contexts(fc_path: Path) -> dict:
    if not fc_path.is_file():
        raise RuntimeError(f"file_contexts fragment missing: {fc_path}")
    txt = fc_path.read_text(encoding="utf-8")
    if "\u00b7" in txt or "\u30fb" in txt:
        raise RuntimeError("file_contexts contains forbidden middle-dot character")
    if "/" + "home/" in txt or "/" + "Users/" in txt:
        raise RuntimeError("file_contexts contains forbidden host path")
    expected = {
        "/system/bin/omnisud": "u:object_r:omnisu_exec:s0",
        "/data/omnisu(/.*)?": "u:object_r:omnisu_data_file:s0",
        "/dev/unix/socket/omnisu_sock": "u:object_r:omnisu_socket:s0",
    }
    found: dict[str, str] = {}
    for lineno, raw_ln in enumerate(txt.splitlines(), 1):
        line = raw_ln.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            raise RuntimeError(f"file_contexts line {lineno}: invalid entry {line!r}")
        pat, ctx = parts
        if pat == "/system/bin/omnisu":
            raise RuntimeError("file_contexts must NOT relabel /system/bin/omnisu CLI")
        if pat in found:
            raise RuntimeError(f"file_contexts line {lineno}: duplicate entry {pat!r}")
        found[pat] = ctx
    if found != expected:
        raise RuntimeError(f"file_contexts mismatch: got={found} expected={expected}")
    return {"entries": len(found), "sha256": sha256_file(fc_path)}


def count_strict_na(secilc: Path, cils: list[Path], out_p: Path) -> int:
    proc = subprocess.run([
        str(secilc), "-m", "-M", "true", "-G", "-O", "-c", "31", "-U", "deny",
        "-f", "/dev/null", "-o", str(out_p), *[str(c) for c in cils],
    ], capture_output=True, text=True)
    lines = [
        ln for ln in (proc.stdout + "\n" + proc.stderr).splitlines()
        if "neverallow check failed" in ln or "neverallowx check failed" in ln
    ]
    if not lines and proc.returncode != 0:
        raise RuntimeError(f"secilc strict neverallow check failed ({proc.returncode}):\n{proc.stderr}")
    return len(lines)


def build_binary(secilc: Path, cils: list[Path], out_p: Path, *, strip_dontaudit: bool) -> str:
    cmd = [str(secilc), "-m", "-M", "true", "-G", "-N", "-O", "-c", "31", "-U", "deny"]
    if strip_dontaudit:
        cmd.append("-D")
    cmd.extend(["-f", "/dev/null", "-o", str(out_p), *[str(c) for c in cils]])
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"secilc build failed ({proc.returncode}):\n{proc.stderr}")
    return sha256_file(out_p)


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify selinux/omnisu_root.cil against secilc35 -D & libsepol.")
    ap.add_argument("--cil", default=str(Path(__file__).resolve().parent.parent / "selinux/omnisu_root.cil"))
    ap.add_argument("--file-contexts", default=str(Path(__file__).resolve().parent.parent / "selinux/omnisu_file_contexts"))
    ap.add_argument("--secilc", help="Path to secilc35 or secilc compiler binary.")
    ap.add_argument("--base-cil-dir", help="Optional HarmonyOS base CIL directory for full dual-policy gate.")
    ap.add_argument("--vendor-common-cil", help="Optional HarmonyOS baseline vendor_common.cil.")
    ap.add_argument("--extra-cil", action="append", default=[], help="Optional extra CIL file(s) to overlay.")
    ap.add_argument("--libsepol-inc", help="Optional libsepol include directory.")
    ap.add_argument("--libsepol-a", help="Optional libsepol.a archive path.")
    ap.add_argument("--out-policy", help="Optional output path to save compiled policy.31 (-D).")
    ap.add_argument("--work-dir", help="Optional NVMe scratch directory.")
    ap.add_argument("--standalone", action="store_true", help="Run standalone minimal-base check.")
    args = ap.parse_args()

    cil_path = Path(args.cil).resolve()
    fc_path = Path(args.file_contexts).resolve()
    lint_rep = lint_cil(cil_path)
    fc_rep = lint_file_contexts(fc_path)

    secilc = Path(args.secilc).resolve() if args.secilc else None
    if secilc is None:
        found = shutil.which("secilc35") or shutil.which("secilc")
        if found:
            secilc = Path(found)

    work_parent = Path(args.work_dir).resolve() if args.work_dir else None
    if work_parent:
        work_parent.mkdir(parents=True, exist_ok=True)
    td = Path(tempfile.mkdtemp(prefix="omnisu_cil_", dir=str(work_parent) if work_parent else None))
    try:
        report: dict = {"passed": True, "cil": str(cil_path), "lint": lint_rep, "file_contexts": fc_rep}

        if secilc and secilc.is_file():
            min_base = td / "minimal_base.cil"
            min_base.write_text(STANDALONE_MINIMAL_BASE, encoding="utf-8")
            p_r1 = td / "standalone_r1.31"
            p_r2 = td / "standalone_r2.31"
            h1 = build_binary(secilc, [min_base, cil_path], p_r1, strip_dontaudit=True)
            h2 = build_binary(secilc, [min_base, cil_path], p_r2, strip_dontaudit=True)
            if h1 != h2:
                raise RuntimeError(f"Standalone -D R1 != R2: {h1} vs {h2}")
            report["standalone_secilc_D"] = {"r1_eq_r2": True, "bytes": p_r1.stat().st_size, "sha256": h1}

        if args.base_cil_dir and args.vendor_common_cil:
            if not (secilc and secilc.is_file()):
                raise RuntimeError("Full dual-policy gate requires --secilc")
            sb = Path(args.base_cil_dir).resolve()
            vc = Path(args.vendor_common_cil).resolve()

            c40 = sb / "compat_40.cil" if (sb / "compat_40.cil").is_file() else sb / "compatible_40.cil"
            c40_dev = sb / "compat_dev_40.cil" if (sb / "compat_dev_40.cil").is_file() else sb / "compatible_dev_40.cil"
            extras = [Path(e).resolve() for e in args.extra_cil]
            norm_base = [
                sb / "system.cil", sb / "system_common.cil", c40,
                sb / "public.cil", sb / "public_common.cil", sb / "vendor.cil", vc,
                *extras,
            ]
            dev_base = [
                sb / "system_common.cil", sb / "system_developer.cil", c40_dev,
                sb / "public.cil", sb / "public_common.cil", sb / "public_developer.cil",
                sb / "vendor.cil", vc, sb / "vendor_developer.cil",
                *extras,
            ]

            with ThreadPoolExecutor(max_workers=4) as pool:
                f_nb = pool.submit(count_strict_na, secilc, norm_base, td / "na_nb.31")
                f_nn = pool.submit(count_strict_na, secilc, [*norm_base, cil_path], td / "na_nn.31")
                f_db = pool.submit(count_strict_na, secilc, dev_base, td / "na_db.31")
                f_dn = pool.submit(count_strict_na, secilc, [*dev_base, cil_path], td / "na_dn.31")
                na_norm_base = f_nb.result()
                na_norm_new = f_nn.result()
                na_dev_base = f_db.result()
                na_dev_new = f_dn.result()

            if na_norm_new != na_norm_base:
                raise RuntimeError(f"Normal neverallow regression: {na_norm_base} -> {na_norm_new}")
            if na_dev_new != na_dev_base:
                raise RuntimeError(f"Developer neverallow regression: {na_dev_base} -> {na_dev_new}")

            pol_n_r1 = td / "pol_norm_r1.31"
            pol_n_r2 = td / "pol_norm_r2.31"
            pol_d_r1 = td / "pol_norm_D_r1.31"
            pol_d_r2 = td / "pol_norm_D_r2.31"
            pol_dev_r1 = td / "pol_dev_D_r1.31"
            pol_dev_r2 = td / "pol_dev_D_r2.31"

            hn1 = build_binary(secilc, [*norm_base, cil_path], pol_n_r1, strip_dontaudit=False)
            hn2 = build_binary(secilc, [*norm_base, cil_path], pol_n_r2, strip_dontaudit=False)
            hd1 = build_binary(secilc, [*norm_base, cil_path], pol_d_r1, strip_dontaudit=True)
            hd2 = build_binary(secilc, [*norm_base, cil_path], pol_d_r2, strip_dontaudit=True)
            hdev1 = build_binary(secilc, [*dev_base, cil_path], pol_dev_r1, strip_dontaudit=True)
            hdev2 = build_binary(secilc, [*dev_base, cil_path], pol_dev_r2, strip_dontaudit=True)

            if not (hn1 == hn2 and hd1 == hd2 and hdev1 == hdev2):
                raise RuntimeError("secilc35 binary build non-deterministic")

            report["harmonyos_dual_policy"] = {
                "normal_na_base": na_norm_base,
                "normal_na_with_omnisu": na_norm_new,
                "normal_na_delta": na_norm_new - na_norm_base,
                "dev_na_base": na_dev_base,
                "dev_na_with_omnisu": na_dev_new,
                "dev_na_delta": na_dev_new - na_dev_base,
                "policy31_std_sha256": hn1,
                "policy31_D_sha256": hd1,
                "policy31_D_bytes": pol_d_r1.stat().st_size,
                "dev_policy_D_sha256": hdev1,
                "r1_eq_r2": True,
            }

            if args.libsepol_inc and args.libsepol_a:
                cc = shutil.which("clang") or shutil.which("cc") or "cc"
                chk_c = td / "chk_sepol.c"
                chk_bin = td / "chk_sepol"
                chk_c.write_text(LIBSEPOL_CHECKER_C, encoding="utf-8")
                subprocess.run([
                    cc, "-O2", "-Wall", "-Wextra", "-Werror",
                    f"-I{Path(args.libsepol_inc).resolve()}",
                    str(chk_c), str(Path(args.libsepol_a).resolve()), "-o", str(chk_bin),
                ], check=True)
                out_norm = subprocess.check_output([str(chk_bin), str(pol_d_r1)], text=True).strip()
                out_dev = subprocess.check_output([str(chk_bin), str(pol_dev_r1)], text=True).strip()
                if "TOTAL_FAILS=0" not in out_norm or "TOTAL_FAILS=0" not in out_dev:
                    raise RuntimeError(f"libsepol verification failed: normal={out_norm!r} dev={out_dev!r}")
                report["libsepol_verify"] = {"normal_D": out_norm, "dev_D": out_dev}

            if args.out_policy:
                out_pol = Path(args.out_policy).resolve()
                out_pol.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(pol_d_r1, out_pol)
                report["exported_policy31"] = str(out_pol)

        print(json.dumps(report, indent=2))
        return 0
    finally:
        if td.exists():
            shutil.rmtree(td)


if __name__ == "__main__":
    raise SystemExit(main())
