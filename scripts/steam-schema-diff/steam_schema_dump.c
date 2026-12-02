/*
 * Differential test harness: load the 32-bit Linux steamclient.so into this
 * process, locate Steam's own UserGameStats schema loader by signature, run it
 * on schema files, and print what Steam derived from them as JSON.
 *
 * Build: gcc -m32 -O1 -o steam_schema_dump steam_schema_dump.c -ldl
 * Usage: steam_schema_dump <steamclient.so> <out_dir> <schema.bin>...
 *
 * Every string is emitted as lowercase hex of its raw bytes because Steam
 * schemas are not guaranteed to be valid UTF-8.
 *
 * Nothing here talks to Steam servers or touches the Steam installation; the
 * library is only mapped and a few pure parsing functions are called. Steam's
 * assertion handler would otherwise upload a crash report when a malformed
 * schema trips an assertion, so the process installs a seccomp filter that
 * refuses socket creation before steamclient.so is loaded. The filter is
 * inherited by every child, including breakpad's out-of-process uploader.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <link.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define FATAL(...)                                                             \
    do {                                                                       \
        fprintf(stderr, "steam_schema_dump: " __VA_ARGS__);                    \
        fputc('\n', stderr);                                                   \
        exit(2);                                                               \
    } while (0)

/* ------------------------------------------------------------------------ */
/* Module layout                                                            */

struct segment {
    uintptr_t start;
    uintptr_t end;
    int exec;
};

static struct segment g_segs[16];
static int g_nsegs;
static uintptr_t g_base;
static const char *g_module_path;

static int phdr_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    (void)data;
    if (!info->dlpi_name || !strstr(info->dlpi_name, "steamclient.so"))
        return 0;
    g_base = info->dlpi_addr;
    for (int i = 0; i < info->dlpi_phnum && g_nsegs < 16; i++) {
        const Elf32_Phdr *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD)
            continue;
        g_segs[g_nsegs].start = g_base + ph->p_vaddr;
        g_segs[g_nsegs].end = g_base + ph->p_vaddr + ph->p_memsz;
        g_segs[g_nsegs].exec = (ph->p_flags & PF_X) != 0;
        g_nsegs++;
    }
    return 1;
}

static struct segment *text_segment(void) {
    for (int i = 0; i < g_nsegs; i++)
        if (g_segs[i].exec)
            return &g_segs[i];
    FATAL("no executable segment in steamclient.so");
}

static int in_text(uintptr_t addr) {
    struct segment *t = text_segment();
    return addr >= t->start && addr < t->end;
}

static uintptr_t rel32_target(uintptr_t call_insn) {
    int32_t rel;
    memcpy(&rel, (const void *)(call_insn + 1), 4);
    return call_insn + 5 + (uintptr_t)rel;
}

/* ------------------------------------------------------------------------ */
/* Signature scanning                                                       */

/*
 * Pattern tokens, separated by spaces:
 *   "8b"  literal byte
 *   "??"  any byte
 *   "C"   call rel32 (e8 + 4 bytes); the call target is captured
 *   "D"   4 wildcard bytes; their little-endian value is captured
 */
#define MAX_PAT 256
#define MAX_CAP 16

struct pattern {
    uint8_t bytes[MAX_PAT];
    uint8_t mask[MAX_PAT];
    int len;
    int cap_kind[MAX_CAP]; /* 'C' or 'D' */
    int cap_off[MAX_CAP];
    int ncap;
};

static void compile_pattern(const char *src, struct pattern *p) {
    memset(p, 0, sizeof(*p));
    const char *s = src;
    while (*s) {
        while (*s == ' ')
            s++;
        if (!*s)
            break;
        if (*s == 'C' || *s == 'D') {
            if (p->ncap >= MAX_CAP || p->len + 5 > MAX_PAT)
                FATAL("pattern too long: %s", src);
            p->cap_kind[p->ncap] = *s;
            if (*s == 'C') {
                p->bytes[p->len] = 0xe8;
                p->mask[p->len] = 1;
                p->len++;
            }
            p->cap_off[p->ncap++] = p->len;
            p->len += 4;
            s++;
            continue;
        }
        if (s[0] == '?' && s[1] == '?') {
            p->len++;
            s += 2;
            continue;
        }
        char hex[3] = {s[0], s[1], 0};
        char *end;
        long v = strtol(hex, &end, 16);
        if (end != hex + 2)
            FATAL("bad pattern token in: %s", src);
        p->bytes[p->len] = (uint8_t)v;
        p->mask[p->len] = 1;
        p->len++;
        s += 2;
    }
}

static int pattern_at(const struct pattern *p, uintptr_t at) {
    const uint8_t *m = (const uint8_t *)at;
    for (int i = 0; i < p->len; i++)
        if (p->mask[i] && m[i] != p->bytes[i])
            return 0;
    return 1;
}

static void pattern_captures(const struct pattern *p, uintptr_t at, uintptr_t *out) {
    for (int i = 0; i < p->ncap; i++) {
        uintptr_t field = at + p->cap_off[i];
        if (p->cap_kind[i] == 'C') {
            out[i] = rel32_target(field - 1);
        } else {
            uint32_t v;
            memcpy(&v, (const void *)field, 4);
            out[i] = v;
        }
    }
}

/*
 * Find a pattern inside [lo, hi). With `same_captures` set, several matches are
 * accepted as long as every match captures the same values; otherwise the
 * match must be unique.
 */
static uintptr_t find_pattern(const char *what, const char *src, uintptr_t lo, uintptr_t hi,
                              uintptr_t *caps, int same_captures) {
    struct pattern p;
    compile_pattern(src, &p);
    uintptr_t found = 0, first[MAX_CAP], cur[MAX_CAP];
    int count = 0;
    for (uintptr_t a = lo; a + p.len <= hi; a++) {
        if (!pattern_at(&p, a))
            continue;
        pattern_captures(&p, a, cur);
        if (!count) {
            found = a;
            memcpy(first, cur, sizeof cur);
        } else if (!same_captures || memcmp(first, cur, p.ncap * sizeof *cur)) {
            FATAL("signature '%s' matched more than once with different results", what);
        }
        count++;
    }
    if (!count)
        FATAL("signature '%s' not found", what);
    if (caps)
        memcpy(caps, first, p.ncap * sizeof *caps);
    return found;
}

static uintptr_t find_unique(const char *what, const char *src, uintptr_t lo, uintptr_t hi,
                             uintptr_t *caps) {
    return find_pattern(what, src, lo, hi, caps, 0);
}

/* ------------------------------------------------------------------------ */
/* PIC helpers                                                              */

static uintptr_t g_got;

/* `call __x86.get_pc_thunk.reg` followed by `add reg, imm32`. */
static int thunk_add_at(uintptr_t a, uintptr_t *value) {
    const uint8_t *b = (const uint8_t *)a;
    if (b[0] != 0xe8)
        return 0;
    uintptr_t thunk = rel32_target(a);
    if (!in_text(thunk))
        return 0;
    const uint8_t *t = (const uint8_t *)thunk;
    /* mov reg, [esp]; ret */
    if (!(t[0] == 0x8b && (t[1] & 0xc7) == 0x04 && t[2] == 0x24 && t[3] == 0xc3))
        return 0;
    int reg = (t[1] >> 3) & 7;
    int32_t imm;
    if (reg == 0 && b[5] == 0x05) {
        memcpy(&imm, b + 6, 4);
    } else if (b[5] == 0x81 && b[6] == (0xc0 | reg)) {
        memcpy(&imm, b + 7, 4);
    } else {
        return 0;
    }
    *value = a + 5 + (uintptr_t)imm;
    return 1;
}

static void resolve_got(void *handle) {
    uintptr_t ci = (uintptr_t)dlsym(handle, "CreateInterface");
    if (!ci)
        FATAL("CreateInterface export not found");
    for (uintptr_t a = ci; a < ci + 32; a++) {
        uintptr_t v;
        if (thunk_add_at(a, &v)) {
            g_got = v;
            return;
        }
    }
    FATAL("could not derive the GOT base from CreateInterface");
}

/* Address of a NUL-terminated string that is also NUL-preceded. */
static uintptr_t find_cstring(const char *s) {
    size_t n = strlen(s) + 1;
    uintptr_t found = 0;
    int count = 0;
    for (int i = 0; i < g_nsegs; i++) {
        if (g_segs[i].exec)
            continue;
        for (uintptr_t a = g_segs[i].start + 1; a + n <= g_segs[i].end; a++) {
            const char *m = (const char *)a;
            if (m[0] == s[0] && m[-1] == 0 && memcmp(m, s, n) == 0) {
                if (!count)
                    found = a;
                count++;
            }
        }
    }
    if (count != 1)
        FATAL("string \"%s\" found %d times (expected exactly 1)", s, count);
    return found;
}

/* Whether a GOT-relative displacement points at the given string. */
static int disp_is_string(uintptr_t disp, const char *s) {
    uintptr_t addr = g_got + (uint32_t)disp;
    for (int i = 0; i < g_nsegs; i++)
        if (!g_segs[i].exec && addr >= g_segs[i].start && addr + strlen(s) < g_segs[i].end)
            return strcmp((const char *)addr, s) == 0;
    return 0;
}

/* The unique `lea r32, [reg + disp32]` whose target is `addr`. */
static uintptr_t find_lea_xref(const char *what, uintptr_t addr) {
    struct segment *t = text_segment();
    uint32_t disp = (uint32_t)(addr - g_got);
    uintptr_t found = 0;
    int count = 0;
    for (uintptr_t a = t->start; a + 6 <= t->end; a++) {
        const uint8_t *b = (const uint8_t *)a;
        if (b[0] != 0x8d || (b[1] >> 6) != 2 || (b[1] & 7) == 4)
            continue;
        uint32_t d;
        memcpy(&d, b + 2, 4);
        if (d == disp) {
            if (!count)
                found = a;
            count++;
        }
    }
    if (count != 1)
        FATAL("reference to \"%s\" found %d times (expected exactly 1)", what, count);
    return found;
}

/*
 * Walk back from an instruction inside a function to the function entry. The
 * functions of interest are 16-byte aligned and their entry is a short run of
 * register pushes and `mov ebp, esp` followed by the PIC thunk call.
 */
static uintptr_t function_start(const char *what, uintptr_t inside) {
    for (uintptr_t a = inside; a > inside - 0x4000; a--) {
        uintptr_t v;
        if (!thunk_add_at(a, &v) || v != g_got)
            continue;
        for (uintptr_t s = a & ~(uintptr_t)15; s + 16 > a && s >= a - 16; s -= 16) {
            const uint8_t *b = (const uint8_t *)s;
            uintptr_t i = 0, n = a - s;
            while (i < n) {
                if (b[i] == 0x55 || b[i] == 0x53 || b[i] == 0x56 || b[i] == 0x57)
                    i++;
                else if (b[i] == 0x89 && b[i + 1] == 0xe5)
                    i += 2;
                else
                    break;
            }
            if (i == n)
                return s;
        }
    }
    FATAL("could not find the entry of %s", what);
}

/* ------------------------------------------------------------------------ */
/* Steam functions (i386 cdecl, `this` is the first stack argument)        */

typedef void *(*fn_new_t)(size_t);
typedef void (*fn_kv_ctor_t)(void *kv, const char *name);
typedef char (*fn_read_binary_t)(void *kv, void *buf, int depth, int a, int b);
typedef void *(*fn_find_key4_t)(void *kv, const char *name, int create, int unused);
typedef void *(*fn_find_key_t)(void *kv, const char *path);
typedef const char *(*fn_get_string_t)(void *kv, const char *def);
typedef int (*fn_get_int_t)(void *kv, const char *key, int def);
typedef void *(*fn_kv_iter_t)(void *kv);
typedef const char *(*fn_get_name_t)(void *kv);
typedef int (*fn_type_from_string_t)(const char *s);
typedef void (*fn_schema_ctor_t)(void *schema);
typedef char (*fn_schema_init_t)(void *schema, void *buf);
typedef void (*fn_buffer_ctor_t)(void *buf, const void *data, int size, int flags);
/* V_atoi(str, end): Steam passes NULL for the optional end pointer. */
typedef int (*fn_atoi_t)(const char *s, const char **end);

static struct {
    fn_new_t op_new;
    fn_kv_ctor_t kv_ctor;
    fn_read_binary_t read_binary;
    fn_find_key4_t find_key4;
    fn_find_key_t find_key;
    fn_get_string_t get_string;
    fn_get_int_t get_int;
    fn_kv_iter_t first_sub;
    fn_kv_iter_t next_key;
    fn_get_name_t get_name;
    fn_type_from_string_t type_from_string;
    fn_schema_ctor_t schema_ctor;
    fn_schema_init_t schema_init;
    fn_buffer_ctor_t buffer_ctor;
    fn_atoi_t v_atoi;
    uint32_t schema_size;
    uint32_t ach_base_off;
    uint32_t ach_alloc_off;
    uint32_t ach_count_off;
} S;

static void log_fn(const char *name, const void *p) {
    fprintf(stderr, "  %-22s steamclient+0x%lx\n", name, (unsigned long)((uintptr_t)p - g_base));
}

static void resolve_all(void *handle) {
    resolve_got(handle);
    fprintf(stderr, "resolved steamclient.so base=0x%lx got=+0x%lx\n", (unsigned long)g_base,
            (unsigned long)(g_got - g_base));

    uintptr_t s_fail = find_cstring("Failed to parse the schema KV buffer");
    uintptr_t init = function_start("schema InitFromBuffer",
                                    find_lea_xref("Failed to parse the schema KV buffer", s_fail));
    S.schema_init = (fn_schema_init_t)init;
    uintptr_t lo = init, hi = init + 0x1400;
    uintptr_t c[MAX_CAP];

    /* new KeyValues("ClUserGameStats"); kv->ReadAsBinary(buf, 0, 0, 0) */
    find_unique("schema root KeyValues",
                "6a 10 C 89 c6 89 85 ?? ?? ?? ?? 58 5a 8d 83 D 50 56 C "
                "c7 04 24 00 00 00 00 6a 00 6a 00 ff b5 ?? ?? ?? ?? 56 C",
                lo, hi, c);
    if (!disp_is_string(c[1], "ClUserGameStats"))
        FATAL("schema root KeyValues name mismatch");
    S.op_new = (fn_new_t)c[0];
    S.kv_ctor = (fn_kv_ctor_t)c[2];
    S.read_binary = (fn_read_binary_t)c[3];

    /* root->FindKey("stats", false) */
    find_unique("stats FindKey", "8d 83 D 50 ff b5 ?? ?? ?? ?? C 89 85", lo, hi, c);
    if (!disp_is_string(c[0], "stats"))
        FATAL("stats FindKey string mismatch");
    S.find_key4 = (fn_find_key4_t)c[1];

    /* stat->FindKey("type")->GetString(""); StatTypeFromString(...) */
    find_unique("stat type lookup",
                "8d 8b D 8d b3 D 51 ff b5 ?? ?? ?? ?? 89 b5 ?? ?? ?? ?? 89 8d ?? ?? ?? ?? "
                "C 59 5a 56 50 C 89 04 24 C",
                lo, hi, c);
    if (!disp_is_string(c[0], "type"))
        FATAL("stat type string mismatch");
    S.find_key = (fn_find_key_t)c[2];
    S.get_string = (fn_get_string_t)c[3];
    S.type_from_string = (fn_type_from_string_t)c[4];

    /* stat->FindKey("type")->GetInt(NULL, 0) */
    find_unique("stat numeric type", "ff b5 ?? ?? ?? ?? C 83 c4 0c 6a 00 6a 00 50 C", lo, hi, c);
    if ((uintptr_t)S.find_key != c[0])
        FATAL("numeric type FindKey differs from the string type FindKey");
    S.get_int = (fn_get_int_t)c[1];

    /* stat = stat->GetNextKey(); if (!stat) break; V_atoi(stat->GetName()) */
    find_unique("stat iteration",
                "ff b5 ?? ?? ?? ?? C 89 85 ?? ?? ?? ?? 83 c4 10 85 c0 0f 84 ?? ?? ?? ?? "
                "8b 9d ?? ?? ?? ?? 83 ec 0c 50 C 59 5e 6a 00 50 e8",
                lo, hi, c);
    S.next_key = (fn_kv_iter_t)c[0];
    S.get_name = (fn_get_name_t)c[1];

    /* stat->FindKey("bits", true)->GetFirstSubKey() */
    find_unique("bits iteration", "8d 83 D 50 ff b5 ?? ?? ?? ?? C 89 04 24 C", lo, hi, c);
    if (!disp_is_string(c[0], "bits"))
        FATAL("bits string mismatch");
    if (c[1] != (uintptr_t)S.find_key4)
        FATAL("bits FindKey differs from the stats FindKey");
    S.first_sub = (fn_kv_iter_t)c[2];

    /* m_vecAchievements.AddToTail(): count, allocation count, base */
    find_unique("achievement vector",
                "8b 87 D 8b 8f D 8d 50 01 39 ca 0f 8f ?? ?? ?? ?? c1 e0 04 03 87 D", lo, hi, c);
    S.ach_count_off = c[0];
    S.ach_alloc_off = c[1];
    S.ach_base_off = c[2];

    /* Caller: new ClUserGameStatsSchema (size), ctor, InitFromBuffer */
    struct segment *t = text_segment();
    struct pattern p;
    compile_pattern("68 D C 89 c7 89 04 24 C 59 5b ff 75 ?? 57 C", &p);
    int matches = 0;
    for (uintptr_t a = t->start; a + p.len <= t->end; a++) {
        if (!pattern_at(&p, a))
            continue;
        pattern_captures(&p, a, c);
        if (c[3] != init)
            continue;
        if (c[1] != (uintptr_t)S.op_new)
            FATAL("schema allocation uses a different operator new");
        if (matches && (c[0] != S.schema_size || c[2] != (uintptr_t)S.schema_ctor))
            FATAL("schema allocation sites disagree");
        S.schema_size = c[0];
        S.schema_ctor = (fn_schema_ctor_t)c[2];
        matches++;
    }
    if (!matches)
        FATAL("no schema allocation site calls InitFromBuffer");

    /*
     * CUtlBuffer::CUtlBuffer(const void *pBuffer, int nSize, int nFlags). The
     * compiler emits the complete and base object constructors as two identical
     * bodies, so the first match is used.
     */
    S.buffer_ctor = (fn_buffer_ctor_t)find_pattern(
        "CUtlBuffer external constructor",
        "55 89 e5 57 e8 ?? ?? ?? ?? 81 c7 ?? ?? ?? ?? 56 53 83 ec ?? 8b 75 08 8b 45 0c "
        "8b 55 14 89 06 8b 45 10 89 d1 83 e1 08 85 c0 89 46 04 0f 88 ?? ?? ?? ?? 31 db "
        "c7 46 08 ff ff ff ff c6 46 1a 00 c7 46 0c 00 00 00 00 c7 46 10 00 00 00 00",
        t->start, t->end, NULL, 1);

    S.v_atoi = (fn_atoi_t)dlsym(handle, "V_atoi");
    if (!S.v_atoi)
        FATAL("V_atoi not found");

    /* Sanity checks on tiny accessors: their bodies are well known. */
    static const uint8_t first_sub_body[] = {0x8b, 0x54, 0x24, 0x04, 0x31, 0xc0, 0xf6, 0x42,
                                             0x0b, 0x1e, 0x75, 0x02, 0x8b, 0x02, 0xc3};
    static const uint8_t next_key_body[] = {0x8b, 0x44, 0x24, 0x04, 0x8b, 0x40, 0x0c, 0xc3};
    if (memcmp((void *)S.first_sub, first_sub_body, sizeof first_sub_body))
        FATAL("GetFirstSubKey body changed; the KeyValues layout may differ");
    if (memcmp((void *)S.next_key, next_key_body, sizeof next_key_body))
        FATAL("GetNextKey body changed; the KeyValues layout may differ");

    log_fn("InitFromBuffer", (void *)S.schema_init);
    log_fn("schema ctor", (void *)S.schema_ctor);
    log_fn("operator new", (void *)S.op_new);
    log_fn("KeyValues ctor", (void *)S.kv_ctor);
    log_fn("ReadAsBinary", (void *)S.read_binary);
    log_fn("FindKey(name,create)", (void *)S.find_key4);
    log_fn("FindKey(name)", (void *)S.find_key);
    log_fn("GetString", (void *)S.get_string);
    log_fn("GetInt", (void *)S.get_int);
    log_fn("GetFirstSubKey", (void *)S.first_sub);
    log_fn("GetNextKey", (void *)S.next_key);
    log_fn("GetName", (void *)S.get_name);
    log_fn("StatTypeFromString", (void *)S.type_from_string);
    log_fn("CUtlBuffer ctor", (void *)S.buffer_ctor);
    fprintf(stderr, "  schema size=0x%x achievements base=+0x%x alloc=+0x%x count=+0x%x\n",
            S.schema_size, S.ach_base_off, S.ach_alloc_off, S.ach_count_off);
}

/* ------------------------------------------------------------------------ */
/* JSON output                                                              */

static FILE *g_out;

static void put_hex(const char *s) {
    static const char digits[] = "0123456789abcdef";
    fputc('"', g_out);
    if (s)
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            fputc(digits[*p >> 4], g_out);
            fputc(digits[*p & 15], g_out);
        }
    fputc('"', g_out);
}

/* KeyValues data type, stored in bits 1..4 of byte 11 (see GetFirstSubKey). */
static int kv_type(void *kv) { return (((const uint8_t *)kv)[11] >> 1) & 0xf; }

static uint32_t kv_raw32(void *kv) { return *(const uint32_t *)kv; }

static void dump_tree(void *kv, int depth) {
    fputc('[', g_out);
    int first = 1;
    for (void *child = S.first_sub(kv); child; child = S.next_key(child)) {
        if (!first)
            fputc(',', g_out);
        first = 0;
        int type = kv_type(child);
        fprintf(g_out, "{\"k\":");
        put_hex(S.get_name(child));
        fprintf(g_out, ",\"t\":%d", type);
        switch (type) {
        case 0:
            fprintf(g_out, ",\"c\":");
            dump_tree(child, depth + 1);
            break;
        case 1:
            fprintf(g_out, ",\"s\":");
            put_hex(S.get_string(child, ""));
            break;
        case 2:
            fprintf(g_out, ",\"i\":%d", S.get_int(child, NULL, 0));
            break;
        default:
            fprintf(g_out, ",\"raw\":%u", kv_raw32(child));
            break;
        }
        fputc('}', g_out);
    }
    fputc(']', g_out);
}

/*
 * One display attribute as Steam's achievement display reader sees it: when
 * the attribute has subkeys it is localized and read per language, otherwise
 * the attribute's own string value is used.
 */
static void dump_display_attr(void *display, const char *attr) {
    void *node = S.find_key(display, attr);
    fprintf(g_out, "\"%s\":", attr);
    if (!node) {
        fprintf(g_out, "null");
        return;
    }
    if (S.first_sub(node)) {
        fprintf(g_out, "{\"localized\":[");
        int first = 1;
        for (void *lang = S.first_sub(node); lang; lang = S.next_key(lang)) {
            if (!first)
                fputc(',', g_out);
            first = 0;
            fputc('[', g_out);
            put_hex(S.get_name(lang));
            fputc(',', g_out);
            put_hex(S.get_string(lang, ""));
            fputc(']', g_out);
        }
        fprintf(g_out, "]}");
    } else {
        fprintf(g_out, "{\"type\":%d,\"int\":%d,\"value\":", kv_type(node),
                S.get_int(node, NULL, 0));
        put_hex(S.get_string(node, ""));
        fputc('}', g_out);
    }
}

static int dump_file(const char *path, const char *out_dir) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "%s: %s\n", path, strerror(errno));
        return 1;
    }
    long size = -1;
    if (fseek(f, 0, SEEK_END) == 0)
        size = ftell(f);
    if (size < 0 || fseek(f, 0, SEEK_SET) != 0)
        FATAL("cannot size %s", path);
    unsigned char *data = malloc((size_t)size + 1);
    if (!data)
        FATAL("out of memory for %s", path);
    if (fread(data, 1, (size_t)size, f) != (size_t)size)
        FATAL("short read on %s", path);
    fclose(f);

    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    char out_path[4096];
    snprintf(out_path, sizeof out_path, "%s/%.*s.json", out_dir,
             (int)(strlen(base) - (strstr(base, ".bin") ? 4 : 0)), base);
    g_out = fopen(out_path, "w");
    if (!g_out)
        FATAL("cannot write %s", out_path);

    /* Semantic pass: Steam's own schema loader. */
    void *schema = S.op_new(S.schema_size);
    S.schema_ctor(schema);
    uint8_t buf[0x80];
    memset(buf, 0, sizeof buf);
    S.buffer_ctor(buf, data, (int)size, 8 /* READ_ONLY */);
    if (*(uint32_t *)(buf + 0x10) != (uint32_t)size)
        FATAL("CUtlBuffer put offset is not the data size; layout changed");
    int ok = S.schema_init(schema, buf) & 0xff;

    fprintf(g_out, "{\"file\":");
    put_hex(base);
    fprintf(g_out, ",\"size\":%ld,\"init_ok\":%s", size, ok ? "true" : "false");

    void *stats = ((void **)schema)[1];
    fprintf(g_out, ",\"stats\":[");
    int first = 1;
    for (void *stat = stats ? S.first_sub(stats) : NULL; stat; stat = S.next_key(stat)) {
        if (!first)
            fputc(',', g_out);
        first = 0;
        const char *key = S.get_name(stat);
        fprintf(g_out, "{\"key\":");
        put_hex(key);
        fprintf(g_out, ",\"node_type\":%d,\"id\":%d", kv_type(stat), S.v_atoi(key, NULL));
        if (kv_type(stat) == 0) {
            /*
             * Repeat InitFromBuffer's acceptance test with Steam's own helpers:
             * the stat id is V_atoi(key) and must fit in 16 bits, and the type
             * is resolved by name (INT, FLOAT, AVGRATE, ACHIEVEMENTS) or else
             * read as an integer, and must be 1..4. Steam writes the resolved
             * type to "type_int" for every accepted stat, which is checked
             * below as a consistency test of this replay.
             */
            int id = S.v_atoi(key, NULL);
            void *type = S.find_key(stat, "type");
            int steam_type = S.type_from_string(S.get_string(type, ""));
            if (!steam_type)
                steam_type = S.get_int(S.find_key(stat, "type"), NULL, 0);
            int accepted = !(id & 0xffff0000) && steam_type >= 1 && steam_type <= 4;
            void *type_int = S.find_key(stat, "type_int");
            int type_int_value = type_int ? S.get_int(type_int, NULL, 0) : -1;
            if (accepted && type_int_value != steam_type)
                FATAL("%s stat %s: type_int %d disagrees with the replayed type %d", base, key,
                      type_int_value, steam_type);
            fprintf(g_out, ",\"steam_type\":%d,\"accepted\":%s", steam_type,
                    accepted ? "true" : "false");
            if (type) {
                fprintf(g_out, ",\"type\":");
                put_hex(S.get_string(type, ""));
            }
            void *name = S.find_key(stat, "name");
            if (name) {
                fprintf(g_out, ",\"name\":");
                put_hex(S.get_string(name, ""));
            }
            static const char *extra[] = {"min", "max", "default", "maxchange", "incrementonly",
                                          "permission", "windowsize", "displayname"};
            for (unsigned i = 0; i < sizeof extra / sizeof *extra; i++) {
                void *node = S.find_key(stat, extra[i]);
                if (node && !S.first_sub(node)) {
                    fprintf(g_out, ",\"%s\":", extra[i]);
                    put_hex(S.get_string(node, ""));
                }
            }
        }
        fputc('}', g_out);
    }
    fprintf(g_out, "]");

    uint8_t *ach = *(uint8_t **)((uint8_t *)schema + S.ach_base_off);
    int ach_count = *(int *)((uint8_t *)schema + S.ach_count_off);
    fprintf(g_out, ",\"achievements\":[");
    for (int i = 0; i < ach_count; i++) {
        uint8_t *e = ach + i * 16;
        const char *name = *(const char **)e;
        unsigned stat_id = *(uint16_t *)(e + 4);
        unsigned bit = *(uint32_t *)(e + 8);
        if (i)
            fputc(',', g_out);
        fprintf(g_out, "{\"name\":");
        put_hex(name);
        fprintf(g_out, ",\"stat_id\":%u,\"bit\":%u", stat_id, bit);

        /* Same lookup path Steam uses: stats/<id>/bits/<bit>/display */
        char key[32];
        snprintf(key, sizeof key, "%u", stat_id);
        void *node = stats ? S.find_key(stats, key) : NULL;
        node = node ? S.find_key(node, "bits") : NULL;
        snprintf(key, sizeof key, "%u", bit);
        node = node ? S.find_key(node, key) : NULL;
        void *display = node ? S.find_key(node, "display") : NULL;
        fprintf(g_out, ",\"display\":");
        if (!display) {
            fprintf(g_out, "null}");
            continue;
        }
        fputc('{', g_out);
        dump_display_attr(display, "name");
        fputc(',', g_out);
        dump_display_attr(display, "desc");
        fputc(',', g_out);
        dump_display_attr(display, "icon");
        fputc(',', g_out);
        dump_display_attr(display, "icon_gray");
        fputc(',', g_out);
        dump_display_attr(display, "hidden");
        fprintf(g_out, "}}");
    }
    fprintf(g_out, "]");

    /* KeyValues pass: an untouched tree read by KeyValues::ReadAsBinary. */
    void *kv = S.op_new(0x10);
    S.kv_ctor(kv, "root");
    memset(buf, 0, sizeof buf);
    S.buffer_ctor(buf, data, (int)size, 8);
    int read_ok = S.read_binary(kv, buf, 0, 0, 0) & 0xff;
    fprintf(g_out, ",\"kv_read_ok\":%s,\"kv_get\":%d,\"kv_root\":", read_ok ? "true" : "false",
            *(int *)(buf + 0xc));
    put_hex(S.get_name(kv));
    fprintf(g_out, ",\"kv_root_has_peer\":%s,\"tree\":", S.next_key(kv) ? "true" : "false");
    dump_tree(kv, 0);
    fprintf(g_out, "}\n");
    fclose(g_out);
    fprintf(stderr, "%s: init_ok=%d achievements=%d\n", base, ok, ach_count);
    return 0;
}

/*
 * Refuse every socket with EPERM. On i386 socket(2) may arrive either as its
 * own syscall or through socketcall(2), whose arguments live in user memory
 * and cannot be inspected, so both are refused outright. Parsing needs no
 * sockets of any family.
 */
static void deny_network(void) {
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#ifdef __NR_socketcall
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socketcall, 3, 0),
#endif
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socketpair, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    };
    struct sock_fprog prog = {sizeof filter / sizeof *filter, filter};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog))
        FATAL("cannot install the network filter: %s", strerror(errno));
    if (socket(AF_INET, SOCK_STREAM, 0) >= 0 || errno != EPERM)
        FATAL("network filter is not effective");
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <steamclient.so> <out_dir> <schema.bin>...\n", argv[0]);
        return 2;
    }
    g_module_path = argv[1];
    deny_network();
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!handle)
        FATAL("dlopen failed: %s", dlerror());
    dl_iterate_phdr(phdr_cb, NULL);
    if (!g_nsegs)
        FATAL("steamclient.so segments not found");
    resolve_all(handle);
    mkdir(argv[2], 0755);

    int failures = 0;
    for (int i = 3; i < argc; i++) {
        fflush(stderr);
        pid_t pid = fork();
        if (pid == 0)
            _exit(dump_file(argv[i], argv[2]));
        int status = 0;
        if (pid < 0 || waitpid(pid, &status, 0) != pid) {
            fprintf(stderr, "%s: harness did not run: %s\n", argv[i], strerror(errno));
            failures++;
            continue;
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status)) {
            fprintf(stderr, "%s: harness failed (status 0x%x)\n", argv[i], status);
            failures++;
        }
    }
    return failures ? 1 : 0;
}
