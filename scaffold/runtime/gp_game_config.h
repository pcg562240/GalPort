/*
 * gp_game_config.h — Game-independent descriptor contract between a generic
 * Win32/SDL2 compatibility host and per-title configuration/override tables.
 *
 * Upgraded for F06 identity binding:
 *   - Retains positional compatibility for `{ va, native_fn, symbol_name, category }`.
 *   - Adds optional/strict module identity (`module_name`, `module_sha256`,
 *     `module_base`, `rva`), original x86 prologue bytes (`prologue_len`,
 *     `expected_prologue[16]`), ABI/calling-convention metadata, and differential
 *     test reference ID so native replacements cannot silently drift across patches.
 */
#ifndef GP_GAME_CONFIG_H
#define GP_GAME_CONFIG_H

#include <stddef.h>
#include <stdint.h>

typedef void (*gp_guest_fn_t)(void);

typedef enum {
    GP_CC_UNSPECIFIED = 0,
    GP_CC_CDECL       = 1,
    GP_CC_STDCALL     = 2,
    GP_CC_THISCALL    = 3,
    GP_CC_FASTCALL    = 4,
    GP_CC_CUSTOM      = 5,
} gp_calling_conv_t;

/* Bitmask constants for register_clobbers */
#define GP_REG_EAX (1u << 0)
#define GP_REG_ECX (1u << 1)
#define GP_REG_EDX (1u << 2)
#define GP_REG_EBX (1u << 3)
#define GP_REG_ESP (1u << 4)
#define GP_REG_EBP (1u << 5)
#define GP_REG_ESI (1u << 6)
#define GP_REG_EDI (1u << 7)
#define GP_REG_X87 (1u << 8)
#define GP_REG_MMX (1u << 9)
#define GP_REG_XMM (1u << 10)

/* Bitmask constants for defined_flags */
#define GP_FLAG_CF (1u << 0)
#define GP_FLAG_PF (1u << 2)
#define GP_FLAG_AF (1u << 4)
#define GP_FLAG_ZF (1u << 6)
#define GP_FLAG_SF (1u << 7)
#define GP_FLAG_OF (1u << 11)

typedef struct {
    uint32_t va;
    gp_guest_fn_t native_fn;
    const char *symbol_name;
    const char *category;              /* e.g. "crt", "math", "engine", "vstub" */
    const char *module_name;           /* Owning PE module basename, e.g. "Game.exe" */
    const char *module_sha256;         /* Expected 64-char lowercase hex SHA-256 of PE */
    uint32_t module_base;              /* Expected mapped base VA (when rva != 0, module_base + rva == va) */
    uint32_t rva;                      /* Function entry RVA inside owning PE module */
    uint8_t prologue_len;              /* 0..16 expected original x86 bytes at entry */
    uint8_t expected_prologue[16];     /* Original x86 bytes verified against mapped PE image */
    gp_calling_conv_t calling_conv;    /* Calling convention contract */
    uint32_t register_clobbers;        /* GP_REG_* bitmask */
    uint32_t defined_flags;            /* GP_FLAG_* bitmask */
    const char *differential_test_id;  /* Regression/differential test ID covering this replacement */
} gp_native_override_t;

typedef struct {
    int show_quick_bar_default;        /* 1 = show top-right quick bar by default, 0 = hidden */
    int swipe_left_action;             /* hle_quick_action_t (0 = default HLE_QA_SAVE) */
    int swipe_right_action;            /* hle_quick_action_t (0 = default HLE_QA_LOAD) */
    const char *auto_key;              /* SDL key name for Auto (NULL = default "A") */
    const char *skip_key;              /* SDL key name for Skip hold (NULL = default "Left Ctrl") */
    const char *confirm_key;           /* SDL key name for Confirm (NULL = default "Return") */
    const char *save_key;              /* SDL key name for Save (NULL = default "S") */
    const char *load_key;              /* SDL key name for Load (NULL = default "L") */
    const char *settings_key;          /* SDL key name for Settings (NULL = default "O") */
    const char *return_title_key;      /* SDL key name for Return to Title (NULL = default "T") */
} gp_ux_bindings_t;

typedef struct {
    int has_mobile_launcher;           /* 1 = project uses mobile launcher & quick-bar UX */
    int dialogue_font_scale;           /* 1 = GDI or custom hook dynamically scales dialogue text */
    int urgent_save_flush;             /* 1 = adapter registers urgent save flush hook */
    int qa_auto;                       /* 1 = HLE_QA_AUTO supported */
    int qa_skip;                       /* 1 = HLE_QA_SKIP_TOGGLE supported */
    int qa_confirm;                    /* 1 = HLE_QA_CONFIRM supported */
    int qa_context_menu;               /* 1 = HLE_QA_CONTEXT_MENU supported */
    int qa_save;                       /* 1 = HLE_QA_SAVE supported */
    int qa_load;                       /* 1 = HLE_QA_LOAD supported */
    int qa_settings;                   /* 1 = HLE_QA_SETTINGS supported */
    int qa_return_title;               /* 1 = HLE_QA_RETURN_TITLE supported */
    int qa_quit_game;                  /* 1 = HLE_QA_QUIT_GAME supported */
} gp_ux_capabilities_t;

typedef struct {
    const char *game_id;               /* e.g. "my_game", "my_game_fd" */
    const char *display_title;         /* UTF-8 window/log title */
    const char *pref_dir_name;         /* Desktop user preference directory name */
    const char *save_subpath;          /* Relative under U:\, e.g. "Brand/Title/Save" */
    const char *default_exe;           /* Primary entry executable name */
    const char *const *exe_candidates; /* NULL-terminated fallback EXE names */
    int logic_width;
    int logic_height;
    uint32_t cpuid_edx1_mask;          /* Leaf 1 EDX mask (e.g. 0xFFFFFFFFu) */
    uint32_t cpuid_ecx1_mask;          /* Leaf 1 ECX mask (clear AVX bit 28 if unused) */
    uint32_t cpuid_edx_ext_mask;       /* Leaf 0x80000001 EDX mask (clear 3DNow! bits 30-31) */
    const gp_native_override_t *overrides;
    size_t override_count;
    gp_ux_bindings_t ux;               /* Touch gesture & top-right 9-action quick-bar bindings */
    gp_ux_capabilities_t capabilities; /* Honest per-feature & per-action capability contract */
} gp_game_config_t;

/* Implemented strictly under games/ (never inside the generic host layer). */
const gp_game_config_t *gp_active_game_config(void);

#endif /* GP_GAME_CONFIG_H */
