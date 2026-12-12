/*
 * gp_game_config.example.c — Per-title configuration & verified native overrides.
 *
 * Copy into src/<engine>_runtime/games/ and customize per title. All title names,
 * EXE filenames, save subpaths, module SHA-256 digests, and guest VAs belong strictly
 * in this file so the generic host layer remains 100% title-agnostic.
 */
#include "gp_game_config.h"
#include "recomp_types.h"
#if defined(__has_include)
#if __has_include("generated_ux_config.h")
#include "generated_ux_config.h"
#endif
#endif

#ifndef GP_UX_SHOW_QUICK_BAR_DEFAULT
#define GP_UX_SHOW_QUICK_BAR_DEFAULT 1
#define GP_UX_SWIPE_LEFT_ACTION      5
#define GP_UX_SWIPE_RIGHT_ACTION     6
#define GP_UX_AUTO_KEY               "A"
#define GP_UX_SKIP_KEY               "Left Ctrl"
#define GP_UX_CONFIRM_KEY            "Return"
#define GP_UX_SAVE_KEY               "S"
#define GP_UX_LOAD_KEY               "L"
#define GP_UX_SETTINGS_KEY           "O"
#define GP_UX_RETURN_TITLE_KEY       "T"
#define GP_CAP_HAS_MOBILE_LAUNCHER   1
#define GP_CAP_DIALOGUE_FONT_SCALE   0
#define GP_CAP_URGENT_SAVE_FLUSH     0
#define GP_CAP_QA_AUTO               1
#define GP_CAP_QA_SKIP               1
#define GP_CAP_QA_CONFIRM            1
#define GP_CAP_QA_CONTEXT_MENU       1
#define GP_CAP_QA_SAVE               1
#define GP_CAP_QA_LOAD               1
#define GP_CAP_QA_SETTINGS           1
#define GP_CAP_QA_RETURN_TITLE       1
#define GP_CAP_QA_QUIT_GAME          1
#endif

/*
 * Example verified native override #1 (cdecl/thiscall virtual stub `or eax, -1; ret` = 83 C8 FF C3):
 * Always bind module_sha256 + rva + expected_prologue, preserve exact guest register & flag
 * semantics, AND cover with differential tests before registering in production tables.
 */
static void gp_example_ret_neg1(void)
{
    g_eax = 0xFFFFFFFFu;
    g_flag_k = FK_TEST;
    g_flag_a = 0xFFFFFFFFu;
    g_flag_b = 0xFFFFFFFFu;
    g_flag_cf = 0u;
    g_esp += 4u;
}

static const char *const k_exe_candidates[] = {
    "__EXE_NAME__",
    NULL,
};

static const gp_native_override_t k_overrides[] = {
    /*
     * Example identity-bound entry (activate once real module SHA-256 & VA are verified):
     * {
     *     .va = 0x00454BD0u,
     *     .native_fn = gp_example_ret_neg1,
     *     .symbol_name = "vstub_ret_neg1",
     *     .category = "vstub",
     *     .module_name = "__EXE_NAME__",
     *     .module_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
     *     .module_base = 0x00400000u,
     *     .rva = 0x00054BD0u,
     *     .prologue_len = 4,
     *     .expected_prologue = { 0x83, 0xC8, 0xFF, 0xC3 },
     *     .calling_conv = GP_CC_THISCALL,
     *     .register_clobbers = GP_REG_EAX | GP_REG_ESP,
     *     .defined_flags = GP_FLAG_CF | GP_FLAG_ZF | GP_FLAG_SF | GP_FLAG_OF | GP_FLAG_PF,
     *     .differential_test_id = "diff_vstub_ret_neg1",
     * },
     */
    { 0u, gp_example_ret_neg1, "example_unused_placeholder", "example",
      NULL, NULL, 0u, 0u, 0u, {0}, GP_CC_UNSPECIFIED, 0u, 0u, NULL },
};

static const gp_game_config_t k_game_config = {
    .game_id = "__GAME_ID__",
    .display_title = "__DISPLAY_TITLE__",
    .pref_dir_name = "__PREF_DIR_NAME__",
    .save_subpath = "__SAVE_SUBPATH__",
    .default_exe = "__EXE_NAME__",
    .exe_candidates = k_exe_candidates,
    .logic_width = __LOGIC_WIDTH__,
    .logic_height = __LOGIC_HEIGHT__,
    .cpuid_edx1_mask = 0xFFFFFFFFu,
    .cpuid_ecx1_mask = ~(1u << 28),      /* mask AVX */
    .cpuid_edx_ext_mask = ~(3u << 30),   /* mask AMD 3DNow! & 3DNow!Ext */
    .overrides = NULL,                   /* point to k_overrides once real entries are verified */
    .override_count = 0,
    .ux = {
        .show_quick_bar_default = GP_UX_SHOW_QUICK_BAR_DEFAULT,
        .swipe_left_action = GP_UX_SWIPE_LEFT_ACTION,
        .swipe_right_action = GP_UX_SWIPE_RIGHT_ACTION,
        .auto_key = GP_UX_AUTO_KEY,
        .skip_key = GP_UX_SKIP_KEY,
        .confirm_key = GP_UX_CONFIRM_KEY,
        .save_key = GP_UX_SAVE_KEY,
        .load_key = GP_UX_LOAD_KEY,
        .settings_key = GP_UX_SETTINGS_KEY,
        .return_title_key = GP_UX_RETURN_TITLE_KEY,
    },
    .capabilities = {
        .has_mobile_launcher = GP_CAP_HAS_MOBILE_LAUNCHER,
        .dialogue_font_scale = GP_CAP_DIALOGUE_FONT_SCALE,
        .urgent_save_flush = GP_CAP_URGENT_SAVE_FLUSH,
        .qa_auto = GP_CAP_QA_AUTO,
        .qa_skip = GP_CAP_QA_SKIP,
        .qa_confirm = GP_CAP_QA_CONFIRM,
        .qa_context_menu = GP_CAP_QA_CONTEXT_MENU,
        .qa_save = GP_CAP_QA_SAVE,
        .qa_load = GP_CAP_QA_LOAD,
        .qa_settings = GP_CAP_QA_SETTINGS,
        .qa_return_title = GP_CAP_QA_RETURN_TITLE,
        .qa_quit_game = GP_CAP_QA_QUIT_GAME,
    },
};

const gp_game_config_t *gp_active_game_config(void)
{
    (void)k_overrides;
    return &k_game_config;
}
