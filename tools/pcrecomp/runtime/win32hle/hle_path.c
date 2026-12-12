/*
 * hle_path.c - Windows paths on a POSIX file system.
 *
 * A guest names files the Windows way: `C:\Westwood\Sun\SCORES.MIX`,
 * `..\Movies`, `data\rules.ini`, in any case. The host's files are on a
 * case-sensitive file system in whatever case they were installed in. So:
 *
 *   - a drive letter maps to a host directory (hle_set_drive; Z: is "/", as
 *     under Wine), and a path without one is relative to the host's cwd;
 *   - '\\' and '/' both separate;
 *   - each component that does not exist as spelled is looked up in its
 *     directory without regard to case.
 *
 * Lexical '..' traversal in a mapped-drive path stops at that drive's mapped
 * root. This is not a symlink sandbox: a filesystem symlink below the root
 * may still resolve outside it. Drive-relative forms such as C:folder are
 * currently treated as rooted at the mapped drive, not relative to a
 * per-drive current directory as on Win32.
 *
 * The reverse (a host directory as the guest should see it) is
 * hle_guest_path, for GetCurrentDirectoryA and GetModuleFileNameA.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <dirent.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/stat.h>
#include "win32hle.h"
#include <iconv.h>
#include <errno.h>

/* 宿主侧路径是 UTF-8；guest 侧按 GetACP()=936(GBK) 解释。
 * 不转换会让引擎拿到 UTF-8 字节却按 GBK 解码，路径错乱。 */
static int cp_convert_cached(iconv_t *slot, const char *from, const char *to, const char *in, char *out, size_t n)
{
    if (!in || !n) { if (n) out[0] = 0; return 1; }
    /* Fast path: pure 7-bit ASCII is identical in UTF-8 and GBK (CP936) */
    const unsigned char *u = (const unsigned char *)in;
    size_t i = 0;
    while (u[i] && u[i] < 0x80u) i++;
    if (!u[i]) {
        if (i >= n) i = n - 1;
        memcpy(out, in, i);
        out[i] = 0;
        return 1;
    }
    iconv_t cd = *slot;
    if (cd == (iconv_t)-1) {
        cd = iconv_open(to, from);
        if (cd == (iconv_t)-1) { snprintf(out, n, "%s", in); return 0; }
        *slot = cd;
    } else {
        iconv(cd, NULL, NULL, NULL, NULL);
    }
    char *ip = (char *)in, *op = out;
    size_t il = i + strlen(in + i), ol = n - 1;
    size_t r = iconv(cd, &ip, &il, &op, &ol);
    *op = 0;
    return r != (size_t)-1;
}
void hle_utf8_to_guest(const char *in, char *out, size_t n)
{
    static __thread iconv_t tl_u8_to_gbk = (iconv_t)-1;
    if (!cp_convert_cached(&tl_u8_to_gbk, "UTF-8", "GBK", in, out, n)) snprintf(out, n, "%s", in);
}
void hle_guest_to_utf8(const char *in, char *out, size_t n)
{
    static __thread iconv_t tl_gbk_to_u8 = (iconv_t)-1;
    if (!cp_convert_cached(&tl_gbk_to_u8, "GBK", "UTF-8", in, out, n)) snprintf(out, n, "%s", in);
}

static char *g_drive[26];
static uint8_t g_drive_immutable[26];
static char *g_overlay_base, *g_overlay;
static struct { char *source,*target; } g_redirect[8];
static char *g_user_data_root;

void hle_set_drive(char letter, const char *host_root) {
    int i = (letter | 0x20) - 'a';
    if (i < 0 || i >= 26) return;
    free(g_drive[i]);
    g_drive[i] = host_root ? realpath(host_root, NULL) : NULL;
    /* Mutable by default; hosts opt in read-only packaged asset roots explicitly via hle_set_drive_immutable. */
    g_drive_immutable[i] = 0u;
    hle_path_changed();
}

void hle_set_drive_immutable(char letter, int immutable) {
    int i = (letter | 0x20) - 'a';
    if (i < 0 || i >= 26) return;
    __atomic_store_n(&g_drive_immutable[i], (uint8_t)(immutable != 0), __ATOMIC_RELEASE);
    hle_path_changed();
}

int hle_is_drive_immutable(char letter) {
    int i = (letter | 0x20) - 'a';
    if (i < 0 || i >= 26) return 0;
    return __atomic_load_n(&g_drive_immutable[i], __ATOMIC_ACQUIRE) != 0u;
}

static const char *drive_root(int i) {
    if (g_drive[i]) return g_drive[i];
    return i == 'z' - 'a' ? "" : NULL;          /* Z: is the host's root */
}

static int at_or_under(const char *path, const char *root) {
    if (!path || !root || !*root) return 0;
    size_t len = strlen(root);
    if (strncmp(path, root, len)) return 0;
    if (len == 1 && root[0] == '/') return path[0] == '/';
    return path[len] == '/' || path[len] == 0;
}

/* Returns 1 ONLY when `dir` is an absolute path strictly inside an explicitly
 * immutable drive root and NOT inside user_data_root, mod overlay, or a
 * redirected writable target. Mutable paths re-verify negative misses and
 * lstat positive hits so external file creations/deletions are never hidden. */
static int is_immutable_dir(const char *dir) {
    if (!dir || dir[0] != '/') return 0;
    if (g_user_data_root && at_or_under(dir, g_user_data_root)) return 0;
    if (g_overlay && at_or_under(dir, g_overlay)) return 0;
    for (int i = 0; i < 8; i++) {
        if (g_redirect[i].target && at_or_under(dir, g_redirect[i].target))
            return 0;
    }
    int matched = 0;
    size_t best_len = 0;
    for (int i = 0; i < 26; i++) {
        const char *r = g_drive[i];
        if (!r || !*r) continue;
        size_t l = strlen(r);
        if (at_or_under(dir, r) && l >= best_len) {
            best_len = l;
            matched = __atomic_load_n(&g_drive_immutable[i], __ATOMIC_ACQUIRE) != 0u;
        }
    }
    return matched;
}

/* ---- directory listings, kept with memory budget & mutability scoping ---- */
#define DIR_CACHE 256
#define DIR_CACHE_DEFAULT_BYTES   (4u * 1024u * 1024u)
#define DIR_CACHE_DEFAULT_MAX_ENT 16384
typedef struct { char *name; uint32_t ci_hash; int is_dir; } dent_t;
static struct {
    char    *dir;
    dent_t  *ents;
    int      n;
    unsigned gen;
    uint64_t lru;
    size_t   bytes;
} g_dc[DIR_CACHE];
static uint64_t g_dc_clock;
static unsigned g_path_gen = 1u;
static pthread_mutex_t g_dc_lock = PTHREAD_MUTEX_INITIALIZER;

static int      g_dc_policy_inited = 0;
static int      g_dc_max_slots = DIR_CACHE;
static size_t   g_dc_max_bytes = DIR_CACHE_DEFAULT_BYTES;
static int      g_dc_max_entries_per_dir = DIR_CACHE_DEFAULT_MAX_ENT;
static size_t   g_dc_used_bytes = 0;
static int      g_dc_used_slots = 0;
static uint64_t g_dc_hits, g_dc_misses, g_dc_neg_rescans, g_dc_evictions;
static uint64_t g_dc_opendir_calls, g_dc_opendir_errors;

void hle_path_changed(void) {
    __atomic_add_fetch(&g_path_gen, 1u, __ATOMIC_ACQ_REL);
}

static void dc_init_policy_locked(void) {
    if (g_dc_policy_inited) return;
    g_dc_policy_inited = 1;
    const char *env_kb = getenv("HLE_PATH_CACHE_KB");
    if (env_kb && *env_kb) {
        long kb = atol(env_kb);
        if (kb <= 0) {
            g_dc_max_slots = 0;
            g_dc_max_bytes = 0;
        } else {
            g_dc_max_bytes = (size_t)kb * 1024u;
        }
    }
}

static inline uint32_t ci_fnv1a(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + 32u);
        h ^= (uint32_t)c;
        h *= 16777619u;
    }
    return h;
}

static void dc_drop(int i) {
    if (!g_dc[i].dir && !g_dc[i].ents) return;
    if (g_dc[i].dir) {
        if (g_dc_used_slots > 0) g_dc_used_slots--;
        if (g_dc_used_bytes >= g_dc[i].bytes) g_dc_used_bytes -= g_dc[i].bytes;
        else g_dc_used_bytes = 0;
    }
    for (int k = 0; k < g_dc[i].n; k++) free(g_dc[i].ents[k].name);
    free(g_dc[i].ents);
    free(g_dc[i].dir);
    g_dc[i].ents = NULL;
    g_dc[i].dir = NULL;
    g_dc[i].n = 0;
    g_dc[i].lru = 0;
    g_dc[i].bytes = 0;
}

static int dc_evict_oldest_locked(void) {
    int victim = -1;
    uint64_t best_lru = UINT64_MAX;
    for (int i = 0; i < DIR_CACHE; i++) {
        if (g_dc[i].dir && g_dc[i].lru < best_lru) {
            best_lru = g_dc[i].lru;
            victim = i;
        }
    }
    if (victim < 0) return 0;
    dc_drop(victim);
    g_dc_evictions++;
    return 1;
}

void hle_path_set_cache_budget(int max_slots, size_t max_bytes, int max_entries_per_dir) {
    pthread_mutex_lock(&g_dc_lock);
    g_dc_policy_inited = 1;
    if (max_slots < 0) max_slots = 0;
    if (max_slots > DIR_CACHE) max_slots = DIR_CACHE;
    g_dc_max_slots = max_slots;
    g_dc_max_bytes = max_bytes;
    g_dc_max_entries_per_dir = max_entries_per_dir > 0 ? max_entries_per_dir : DIR_CACHE_DEFAULT_MAX_ENT;
    while ((g_dc_used_slots > g_dc_max_slots || g_dc_used_bytes > g_dc_max_bytes) &&
           dc_evict_oldest_locked()) {}
    pthread_mutex_unlock(&g_dc_lock);
}

size_t hle_path_trim_cache(size_t target_bytes) {
    pthread_mutex_lock(&g_dc_lock);
    dc_init_policy_locked();
    size_t before = g_dc_used_bytes;
    while (g_dc_used_bytes > target_bytes && dc_evict_oldest_locked()) {}
    size_t freed = before >= g_dc_used_bytes ? (before - g_dc_used_bytes) : 0;
    pthread_mutex_unlock(&g_dc_lock);
    return freed;
}

void hle_path_get_cache_stats(hle_path_cache_stats_t *out) {
    if (!out) return;
    pthread_mutex_lock(&g_dc_lock);
    dc_init_policy_locked();
    out->slots_used = (size_t)g_dc_used_slots;
    out->bytes_used = g_dc_used_bytes;
    out->max_slots = (size_t)g_dc_max_slots;
    out->max_bytes = g_dc_max_bytes;
    out->max_entries_per_dir = (size_t)g_dc_max_entries_per_dir;
    out->hits = g_dc_hits;
    out->misses = g_dc_misses;
    out->negative_rescan = g_dc_neg_rescans;
    out->evictions = g_dc_evictions;
    out->opendir_calls = g_dc_opendir_calls;
    out->opendir_errors = g_dc_opendir_errors;
    pthread_mutex_unlock(&g_dc_lock);
}

static int exact_stat_fallback(const char *dir, const char *want, char *name, size_t n, int *is_dir) {
    char full[1024];
    struct stat st;
    snprintf(full, sizeof full, "%s/%s", strcmp(dir, "/") ? dir : "", want);
    if (lstat(full, &st) == 0) {
        int d = S_ISDIR(st.st_mode);
        if (S_ISLNK(st.st_mode) && stat(full, &st) == 0) d = S_ISDIR(st.st_mode);
        snprintf(name, n, "%s", want);
        if (is_dir) *is_dir = d;
        return 1;
    }
    return 0;
}

static int uncached_dir_scan(const char *dir, const char *want, uint32_t want_hash,
                             char *name, size_t n, int *is_dir, int *out_err) {
    DIR *d = opendir(dir);
    if (!d) {
        if (out_err) *out_err = errno;
        return -1;
    }
    if (out_err) *out_err = 0;
    struct dirent *e;
    int found = 0;
    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (ci_fnv1a(e->d_name) == want_hash && !strcasecmp(e->d_name, want)) {
            snprintf(name, n, "%s", e->d_name);
            int t = e->d_type == DT_DIR ? 1 : (e->d_type == DT_UNKNOWN || e->d_type == DT_LNK) ? -1 : 0;
            if (t < 0) {
                char full[1024];
                struct stat st;
                snprintf(full, sizeof full, "%s/%s", strcmp(dir, "/") ? dir : "", e->d_name);
                t = stat(full, &st) == 0 && S_ISDIR(st.st_mode);
            }
            if (is_dir) *is_dir = t;
            found = 1;
            break;
        }
    }
    closedir(d);
    return found;
}

static int dc_populate_slot_locked(const char *dir, unsigned gen, int *out_opendir_err) {
    *out_opendir_err = 0;
    if (g_dc_max_slots <= 0 || g_dc_max_bytes == 0) return -1;
    g_dc_opendir_calls++;
    DIR *d = opendir(dir);
    if (!d) {
        *out_opendir_err = errno;
        g_dc_opendir_errors++;
        return -1; /* NEVER cache opendir failure (EMFILE/EACCES/ENOENT) as an empty directory! */
    }
    int cap = 64, cnt = 0;
    int overflow_or_oom = 0;
    size_t str_bytes = strlen(dir) + 1u;
    dent_t *ents = (dent_t *)malloc(sizeof *ents * (size_t)cap);
    if (!ents) overflow_or_oom = 1;
    struct dirent *e;
    while (!overflow_or_oom && (e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (cnt >= g_dc_max_entries_per_dir) {
            overflow_or_oom = 1;
            break;
        }
        if (cnt == cap) {
            int new_cap = cap * 2;
            dent_t * grown = (dent_t *)realloc(ents, sizeof *ents * (size_t)new_cap);
            if (!grown) { overflow_or_oom = 1; break; }
            ents = grown;
            cap = new_cap;
        }
        size_t nlen = strlen(e->d_name) + 1u;
        if (str_bytes + nlen + sizeof(*ents) * (size_t)(cnt + 1) > g_dc_max_bytes) {
            overflow_or_oom = 1;
            break;
        }
        char *dup = strdup(e->d_name);
        if (!dup) { overflow_or_oom = 1; break; }
        str_bytes += nlen;
        ents[cnt].name = dup;
        ents[cnt].ci_hash = ci_fnv1a(e->d_name);
        int t = e->d_type == DT_DIR ? 1 : (e->d_type == DT_UNKNOWN || e->d_type == DT_LNK) ? -1 : 0;
        if (t < 0) {
            char full[1024];
            struct stat st;
            snprintf(full, sizeof full, "%s/%s", strcmp(dir, "/") ? dir : "", e->d_name);
            t = stat(full, &st) == 0 && S_ISDIR(st.st_mode);
        }
        ents[cnt++].is_dir = t;
    }
    closedir(d);
    size_t slot_bytes = str_bytes + sizeof(*ents) * (size_t)cnt;
    char *dir_dup = overflow_or_oom ? NULL : strdup(dir);
    if (overflow_or_oom || !dir_dup) {
        free(dir_dup);
        if (ents) {
            for (int k = 0; k < cnt; k++) free(ents[k].name);
            free(ents);
        }
        return -2; /* directory exceeded budget or hit OOM: caller scans uncached */
    }
    while ((g_dc_used_slots >= g_dc_max_slots || g_dc_used_bytes + slot_bytes > g_dc_max_bytes) &&
           dc_evict_oldest_locked()) {}
    if (g_dc_used_slots >= g_dc_max_slots || g_dc_used_bytes + slot_bytes > g_dc_max_bytes) {
        free(dir_dup);
        for (int k = 0; k < cnt; k++) free(ents[k].name);
        free(ents);
        return -2;
    }
    int slot = -1;
    for (int i = 0; i < DIR_CACHE; i++) {
        if (!g_dc[i].dir) { slot = i; break; }
    }
    if (slot < 0) {
        dc_evict_oldest_locked();
        for (int i = 0; i < DIR_CACHE; i++) {
            if (!g_dc[i].dir) { slot = i; break; }
        }
    }
    if (slot < 0) {
        free(dir_dup);
        for (int k = 0; k < cnt; k++) free(ents[k].name);
        free(ents);
        return -2;
    }
    g_dc[slot].dir = dir_dup;
    g_dc[slot].ents = ents;
    g_dc[slot].n = cnt;
    g_dc[slot].gen = gen;
    g_dc[slot].bytes = slot_bytes;
    g_dc_used_slots++;
    g_dc_used_bytes += slot_bytes;
    return slot;
}

static int dc_lookup_slot_locked(int slot, const char *want, uint32_t want_hash,
                                 char *name, size_t n, int *is_dir) {
    g_dc[slot].lru = ++g_dc_clock;
    for (int k = 0; k < g_dc[slot].n; k++) {
        if (g_dc[slot].ents[k].ci_hash == want_hash && !strcasecmp(g_dc[slot].ents[k].name, want)) {
            snprintf(name, n, "%s", g_dc[slot].ents[k].name);
            if (is_dir) *is_dir = g_dc[slot].ents[k].is_dir;
            return 1;
        }
    }
    return 0;
}

/* The entry of dir named want (case aside): its name as the directory has
 * it, and whether it is a directory; 0 when there is none. */
static int dir_find(const char *dir, const char *want, char *name, size_t n, int *is_dir) {
    unsigned gen = __atomic_load_n(&g_path_gen, __ATOMIC_ACQUIRE);
    uint32_t want_hash = ci_fnv1a(want);
    int immutable = is_immutable_dir(dir);

    pthread_mutex_lock(&g_dc_lock);
    dc_init_policy_locked();
    int slot = -1;
    for (int i = 0; i < DIR_CACHE; i++)
        if (g_dc[i].dir && !strcmp(g_dc[i].dir, dir)) { slot = i; break; }
    if (slot >= 0 && g_dc[slot].gen != gen) { dc_drop(slot); slot = -1; }

    int freshly_scanned = 0;
    int opendir_err = 0;
    if (slot < 0) {
        g_dc_misses++;
        slot = dc_populate_slot_locked(dir, gen, &opendir_err);
        freshly_scanned = 1;
    } else {
        g_dc_hits++;
    }

    if (slot >= 0) {
        int found = dc_lookup_slot_locked(slot, want, want_hash, name, n, is_dir);
        if (!immutable && !freshly_scanned) {
            if (!found) {
                /* Mutable directory negative miss: external process/sync may have created a file. */
                g_dc_neg_rescans++;
                dc_drop(slot);
                slot = dc_populate_slot_locked(dir, gen, &opendir_err);
                if (slot >= 0) found = dc_lookup_slot_locked(slot, want, want_hash, name, n, is_dir);
            } else {
                /* Mutable directory positive hit: verify entry wasn't externally unlinked/replaced. */
                char full[1024];
                struct stat st;
                snprintf(full, sizeof full, "%s/%s", strcmp(dir, "/") ? dir : "", name);
                if (lstat(full, &st) != 0) {
                    dc_drop(slot);
                    slot = dc_populate_slot_locked(dir, gen, &opendir_err);
                    found = (slot >= 0) ? dc_lookup_slot_locked(slot, want, want_hash, name, n, is_dir) : 0;
                }
            }
        }
        if (slot >= 0) {
            pthread_mutex_unlock(&g_dc_lock);
            return found;
        }
    }
    pthread_mutex_unlock(&g_dc_lock);

    /* Uncached fallback: either cache budget is 0/exceeded (slot == -2) or opendir failed (slot == -1). */
    if (slot == -2 || g_dc_max_slots <= 0 || g_dc_max_bytes == 0) {
        int uerr = 0;
        int r = uncached_dir_scan(dir, want, want_hash, name, n, is_dir, &uerr);
        if (r >= 0) return r;
        opendir_err = uerr;
    }
    if (opendir_err && opendir_err != ENOENT && opendir_err != ENOTDIR) {
        /* EMFILE / ENFILE / EACCES (+x without +r) / ENOMEM: stat exact candidate directly. */
        return exact_stat_fallback(dir, want, name, n, is_dir);
    }
    return 0;
}
/* stat, through the listings: 1 if there, with whether it is a directory. */
static int cached_stat(const char *path, int *is_dir) {
    const char *slash = strrchr(path, '/');
    if (!slash || !slash[1]) { struct stat st; int r = stat(path, &st) == 0; if (r && is_dir) *is_dir = S_ISDIR(st.st_mode); return r; }
    char dir[1024], name[512];
    size_t dl = (size_t)(slash - path);
    if (dl >= sizeof dir) return 0;
    memcpy(dir, path, dl), dir[dl] = 0;
    return dir_find(dl ? dir : "/", slash + 1, name, sizeof name, is_dir) && !strcmp(name, slash + 1);
}

/* Append one component to out (which holds an existing directory, or ""
 * for the cwd), matching it without case if it is not there as spelled.
 * Returns 1 if the result exists. An optional anchor clamps lexical parent
 * traversal at a mapped root. This does not sandbox symlink targets. */
static int join_component(char *out, size_t n, const char *anchor, const char *comp, size_t clen,
                          int *missing_depth, int *cur_is_dir, int *exact_known) {
    size_t len = strlen(out);
    if (clen == 1 && comp[0] == '.') return *missing_depth == 0;
    if (clen == 2 && comp[0] == '.' && comp[1] == '.') {
        if (exact_known) *exact_known = 0;
        if (*missing_depth > 0) --(*missing_depth);
        if (*missing_depth == 0 && cur_is_dir) *cur_is_dir = 1;
        if (anchor) {
            size_t root_len = strlen(anchor);
            if (!at_or_under(out, anchor) || len <= root_len) {
                snprintf(out, n, "%s", anchor);
                return *missing_depth == 0;
            }
            char *slash = strrchr(out, '/');
            if (!slash || (size_t)(slash - out) < root_len) snprintf(out, n, "%s", anchor);
            else if (slash == out) slash[1] = 0;
            else *slash = 0;
            if (!at_or_under(out, anchor)) snprintf(out, n, "%s", anchor);
            return *missing_depth == 0;
        }
        if (!len || !strcmp(out, ".") ) { snprintf(out, n, ".."); return *missing_depth == 0; }
        char *slash = strrchr(out, '/');
        if (slash && strcmp(slash + 1, "..")) { if (slash == out) slash[1] = 0; else *slash = 0; return *missing_depth == 0; }
        snprintf(out + len, n - len, "%s..", len && out[len - 1] != '/' ? "/" : "");
        return *missing_depth == 0;
    }
    char want[512];
    if (clen >= sizeof want) clen = sizeof want - 1;
    memcpy(want, comp, clen), want[clen] = 0;
    const char *sep = len && out[len - 1] != '/' ? "/" : "";
    /* Skip opendir/dir_find entirely once an ancestor directory is already missing (or a regular file)!
     * Prevents FUSE opendir storms and DIR_CACHE eviction when games probe missing loose asset folders. */
    if (*missing_depth > 0 || (cur_is_dir && !*cur_is_dir)) {
        ++(*missing_depth);
        if (exact_known) *exact_known = 1;
        snprintf(out + len, n - len, "%s%s", sep, want);
        return 0;
    }
    char name[512];
    int ent_dir = 0;
    int found = dir_find(len ? out : ".", want, name, sizeof name, &ent_dir);
    snprintf(out + len, n - len, "%s%s", sep, found ? name : want);
    if (!found) *missing_depth = 1;
    else if (cur_is_dir) *cur_is_dir = ent_dir;
    if (exact_known) *exact_known = 1;
    return found;
}

/* ---- an overlay: a mod's folder laid over the game's ----
 *
 * With hle_set_overlay(base, overlay), a file under base is looked for in
 * overlay first (at the same relative path, without case), so a mod's
 * rules.ini or map is read instead of the game's. Writes to files under base
 * go to the overlay (hle_host_path_for_write), so playing a mod never changes
 * the game's own files; FindFirstFileA lists both, the overlay's first. */
void hle_set_overlay(const char *base, const char *overlay) {
    free(g_overlay_base), free(g_overlay);
    g_overlay_base = base && overlay ? realpath(base, NULL) : NULL;
    g_overlay = base && overlay ? realpath(overlay, NULL) : NULL;
    if (!g_overlay_base || !g_overlay) free(g_overlay_base), free(g_overlay), g_overlay_base = g_overlay = NULL;
    hle_path_changed();
}

/* host as an absolute path, if it is relative (to the cwd). */
static void absolute(const char *host, char *out, size_t n) {
    char cwd[768];
    if (host[0] == '/' || !getcwd(cwd, sizeof cwd)) snprintf(out, n, "%s", host);
    else snprintf(out, n, "%s/%s", cwd, strcmp(host, ".") ? host : "");
    size_t l = strlen(out);
    while (l > 1 && out[l - 1] == '/') out[--l] = 0;
}

static int under(const char *path, const char *dir) {
    size_t l = strlen(dir);
    if (l == 1 && dir[0] == '/') return path[0] == '/';
    return !strncmp(path, dir, l) && (path[l] == '/' || !path[l]);
}

/* Lexically canonicalize an absolute POSIX path without resolving symlinks.
 * This is used for overlay prefix classification, not filesystem isolation. */
static int normalize_absolute(const char *path, char *out, size_t n) {
    if (!path || path[0] != '/' || !n) return 0;
    if (snprintf(out, n, "/") >= (int)n) return 0;
    const char *p = path;
    while (*p == '/') p++;
    while (*p) {
        const char *e = p;
        while (*e && *e != '/') e++;
        size_t len = (size_t)(e - p);
        if (len == 1 && p[0] == '.') {
            /* skip */
        } else if (len == 2 && p[0] == '.' && p[1] == '.') {
            if (strcmp(out, "/")) {
                char *slash = strrchr(out, '/');
                if (!slash || slash == out) snprintf(out, n, "/");
                else *slash = 0;
            }
        } else if (len) {
            size_t used = strlen(out);
            int wrote = snprintf(out + used, n - used, "%s%.*s", used > 1 ? "/" : "", (int)len, p);
            if (wrote < 0 || (size_t)wrote >= n - used) return 0;
        }
        p = e;
        while (*p == '/') p++;
    }
    return 1;
}

/* Startup-only persistent subtree mappings, separate from the optional mod
 * overlay. Applies to directories too, so FindFirstFile/rename/delete agree. */
const char *hle_user_data_root(void) { return g_user_data_root; }
int hle_set_user_data_root(const char *root) {
    char *p=root ? realpath(root,NULL) : NULL;
    if(root && !p) return 0;
    free(g_user_data_root); g_user_data_root=p;
    hle_set_drive('U',root); /* guest-visible ASCII path, even for emoji host usernames */
    return 1;
}
int hle_redirect_path(const char *source,const char *target) {
    char abs[1024],norm[1024],resolved_src[1024];
    absolute(source,abs,sizeof abs);
    if(!normalize_absolute(abs,norm,sizeof norm)) return 0;
    /* Resolve symlinks on existing ancestor prefix (e.g. macOS /tmp -> /private/tmp)
     * even when the leaf redirected folder (such as <rom>/save) does not exist on disk. */
    snprintf(resolved_src, sizeof resolved_src, "%s", norm);
    {
        char probe[1024];
        snprintf(probe, sizeof probe, "%s", norm);
        for (;;) {
            char *rp = realpath(probe, NULL);
            if (rp) {
                const char *tail = norm + strlen(probe);
                if (!strcmp(probe, "/")) tail = norm + 1;
                snprintf(resolved_src, sizeof resolved_src, "%s%s%s",
                         rp, (*tail && *tail != '/') ? "/" : "", tail);
                free(rp);
                break;
            }
            char *sl = strrchr(probe, '/');
            if (!sl) break;
            if (sl == probe) { probe[1] = 0; }
            else *sl = 0;
        }
    }
    char *dst=realpath(target,NULL),*src=strdup(resolved_src);
    if(!dst || !src) { free(dst);free(src);return 0; }
    for(int i=0;i<8;i++) if(!g_redirect[i].source) {
        g_redirect[i].source=src;g_redirect[i].target=dst;hle_path_changed();return 1;
    }
    free(dst);free(src);return 0;
}
static int redirected(char *path, size_t n, int *out_missing, int *out_exact) {
    if (!g_redirect[0].source) return 0;
    char abs[1024],norm[1024]; absolute(path,abs,sizeof abs);
    if(!normalize_absolute(abs,norm,sizeof norm)) return 0;
    for(int i=0;i<8;i++) {
        const char *src=g_redirect[i].source,*dst=g_redirect[i].target;
        if(!src || !under(norm,src)) continue;
        const char *p=norm+strlen(src);
        snprintf(path,n,"%s",dst);
        int mdepth = 0, is_dir = 1, exact = 0;
        while(*p) {
            while(*p=='/')p++;
            const char *e=p;while(*e && *e!='/')e++;
            if(e>p) join_component(path,n,dst,p,(size_t)(e-p),&mdepth,&is_dir,&exact);
            p=e;
        }
        *out_missing = mdepth;
        *out_exact = exact;
        return 1;
    }
    return 0;
}

int hle_overlay_of(const char *host, char *out, size_t n) {
    char abs[1024], normalized[1024];
    out[0] = 0;
    if (!g_overlay) return -1;
    absolute(host, abs, sizeof abs);
    if (!normalize_absolute(abs, normalized, sizeof normalized) ||
        under(normalized, g_overlay) || !under(normalized, g_overlay_base)) return -1;
    snprintf(out, n, "%s", g_overlay);
    const char *p = normalized + strlen(g_overlay_base);
    int mdepth = 0, is_dir = 1, exact = 0;
    while (*p) {
        while (*p == '/') p++;
        const char *e = p;
        while (*e && *e != '/') e++;
        if (e > p) join_component(out, n, g_overlay, p, (size_t)(e - p), &mdepth, &is_dir, &exact);
        p = e;
    }
    return mdepth == 0;
}

/* The path a write to guest should go to: the overlay's copy when the file is
 * the game's (its directories made; with keep, the game's file copied there
 * first, so a write into the middle of it keeps the rest). */
int hle_host_path_for_write(const char *guest, char *out, size_t n, int keep) {
    int exists = hle_host_path(guest, out, n);
    char ov[1024];
    if (hle_overlay_of(out, ov, sizeof ov) < 0) return exists;
    for (char *s = ov + strlen(g_overlay); *s && (s = strchr(s + 1, '/')); ) {   /* mkdir -p its directory */
        *s = 0;
        mkdir(ov, 0755);
        *s = '/';
    }
    if (keep && exists) {
        FILE *in = fopen(out, "rb"), *to = in ? fopen(ov, "wb") : NULL;
        char buf[65536];
        size_t r;
        while (to && (r = fread(buf, 1, sizeof buf, in)) > 0) fwrite(buf, 1, r, to);
        if (in) fclose(in);
        if (to) fclose(to);
    }
    hle_path_changed();                                    /* what the caller writes next is new */
    snprintf(out, n, "%s", ov);
    return keep && exists;
}

static int host_path_plain(const char *guest, char *out, size_t n);

int hle_host_path(const char *guest, char *out, size_t n) {
    /* guest 传的是 GBK 字节，宿主文件系统是 UTF-8 */
    char u8[1024];
    hle_guest_to_utf8(guest, u8, sizeof u8);
    int exists = host_path_plain(u8, out, n);
    char ov[1024];
    struct stat st;
    /* A file only: a directory stays the game's (the cwd is set through here,
     * and FindFirstFileA lists both) */
    int is_dir = 0;
    (void)st;
    if (g_overlay && hle_overlay_of(out, ov, sizeof ov) == 1 && cached_stat(ov, &is_dir) && !is_dir) {
        snprintf(out, n, "%s", ov);
        return 1;
    }
    return exists;
}

/* The game's own path for guest, ignoring any overlay. */
int hle_host_path_base(const char *guest, char *out, size_t n) {
    char u8[1024];hle_guest_to_utf8(guest,u8,sizeof u8);return host_path_plain(u8,out,n);
}

static int host_path_plain(const char *guest, char *out, size_t n) {
    out[0] = 0;
    if (!guest) return 0;
    const char *p = guest;
    const char *anchor = NULL;
    if (((p[0] | 0x20) >= 'a' && (p[0] | 0x20) <= 'z') && p[1] == ':') {
        const char *root = drive_root((p[0] | 0x20) - 'a');
        if (!root) return 0;
        anchor = *root ? root : "/";
        snprintf(out, n, "%s", anchor);
        p += 2;
        while (*p == '\\' || *p == '/') p++;
    } else if (*p == '\\' || *p == '/') {
        /* rooted without a drive: the C: drive's root, if there is one */
        const char *root = drive_root(2);
        anchor = root && *root ? root : "/";
        snprintf(out, n, "%s", anchor);
        while (*p == '\\' || *p == '/') p++;
    }
    int mdepth = 0, is_dir = 1, exact = 0;
    while (*p) {
        const char *e = p;
        while (*e && *e != '\\' && *e != '/') e++;
        if (e > p) join_component(out, n, anchor, p, (size_t)(e - p), &mdepth, &is_dir, &exact);
        p = e;
        while (*p == '\\' || *p == '/') p++;
    }
    if (!out[0]) snprintf(out, n, ".");
    redirected(out, n, &mdepth, &exact);
    if (mdepth > 0) return 0;
    if (exact) return 1;
    /* Through the kept listings (#148), not a stat per probe; a listing has
     * broken symlinks too, as lstat would (#146). */
    return cached_stat(out, NULL);
}

/* A host path (absolute) as the guest sees it: under a mapped drive, that
 * drive; otherwise Z: and the whole path. Backslashes. */
void hle_guest_path(const char *host, char *out, size_t n) {
    char abs[1024];
    if (host[0] != '/') {
        char cwd[768];
        if (!getcwd(cwd, sizeof cwd)) cwd[0] = 0;
        snprintf(abs, sizeof abs, "%s/%s", cwd, host);
    } else {
        snprintf(abs, sizeof abs, "%s", host);
    }
    char *real = realpath(abs, NULL);
    const char *h = real ? real : abs;
    int best = -1;
    size_t best_len = 0;
    for (int i = 0; i < 26; i++) {
        const char *r = g_drive[i];
        size_t l = r ? strlen(r) : 0;
        if (r && !strncmp(h, r, l) && (h[l] == '/' || !h[l]) && l >= best_len) best = i, best_len = l;
    }
    const char *rest = best >= 0 ? h + best_len : h;
    { char u8[1024];
      snprintf(u8, sizeof u8, "%c:%s", best >= 0 ? 'A' + best : 'Z', *rest ? "" : "\\");
      size_t k = strlen(u8);
      for (; *rest && k + 1 < sizeof u8; rest++) u8[k++] = *rest == '/' ? '\\' : *rest;
      u8[k] = 0;
      hle_utf8_to_guest(u8, out, n);        /* UTF-8 -> GBK，guest 才会按 ACP 正确解码 */
    }
    free(real);
}
