/*
 * dsound.c - DirectSound on SDL2 audio: IDirectSound and IDirectSoundBuffer,
 * with a software mixer.
 *
 * A secondary buffer is guest memory the game Locks and writes, as it would
 * be on Windows; the mixer (SDL's audio thread) reads it at the buffer's
 * frequency, volume and pan and moves its play cursor in real time, so a
 * game that streams into a looping buffer by watching GetCurrentPosition
 * keeps doing so. The primary buffer is only its format: everything is mixed
 * at the device's rate. One mutex covers the buffers' state, between the
 * mixer and the shims.
 *
 * With no audio device (SDL_AUDIODRIVER=dummy, a headless box) SDL's dummy
 * driver still runs the callback in real time, so the cursors still move.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <limits.h>
#include <pthread.h>
#include <SDL2/SDL.h>
#if defined(__ANDROID__)
#include <sys/system_properties.h>
#endif
#if defined(__ANDROID__) && defined(AP_ANDROID_AUDIO_DIAGNOSTICS)
#include <android/log.h>
#define AP_AUDIO_DIAG 1
#endif
#include "win32hle.h"

#define DS_OK               0u
#define DSERR_INVALIDPARAM  0x80070057u
#define DSERR_NODRIVER      0x88780078u
#define DSERR_INVALIDCALL   0x88780032u
#define DSERR_PRIOLEVELNEEDED 0x88780046u
#define DSERR_BUFFERLOST    0x88780096u
#define DSBCAPS_PRIMARYBUFFER 0x00000001u
#define DSBPLAY_LOOPING     0x00000001u
#define DSBSTATUS_PLAYING   0x00000001u
#define DSBSTATUS_LOOPING   0x00000004u

#ifdef __ANDROID__
#define OUT_RATE 48000
#else
#define OUT_RATE 44100
#endif
#define MAX_NOTIFIES 16

static int g_out_rate = OUT_RATE;
static int g_out_samples = 0;
static char g_audio_driver[64] = "none";
static uint64_t g_total_mix_callbacks;
static uint64_t g_total_stream_underruns;
static uint64_t g_total_stream_dropped;

typedef struct {
    uint8_t *data;              /* the samples, guest-visible */
    int *data_refs;             /* shared with duplicates */
    uint32_t bytes, flags;
    int channels, bits, rate, block;
    int playing, looping, primary;
    double pos;                 /* where the mixer has read to, in frames */
    double pos0;                /* ...and where its last mix began */
    int mixed;                  /* pos0 is from the last mix (not set since) */
    int volume, pan;            /* hundredths of a dB; -10000..10000 */
    float gl, gr;
    struct { uint32_t offset; uint64_t event; } notifies[MAX_NOTIFIES];
    int nnotifies;
} dsbuf;

static pthread_mutex_t g_mix = PTHREAD_MUTEX_INITIALIZER;
#define MAX_BUFS 256
static dsbuf *g_buf[MAX_BUFS];
static SDL_AudioDeviceID g_dev;
static int g_audio_ok = -1;
static float g_master = 1.0f;
static uint64_t g_mix_at;       /* when the last mix ran (SDL's counter) */
static int g_mix_frames;        /* ...and how many output frames it made */
void hle_dsound_set_master(float gain) { g_master = gain; }

static void gains(dsbuf *b) {
    float v = b->volume <= -10000 ? 0.0f : powf(10.0f, (float)b->volume / 2000.0f);
    float l = 1.0f, r = 1.0f;
    if (b->pan < 0) r = b->pan <= -10000 ? 0.0f : powf(10.0f, (float)b->pan / 2000.0f);
    if (b->pan > 0) l = b->pan >= 10000 ? 0.0f : powf(10.0f, (float)-b->pan / 2000.0f);
    b->gl = v * l, b->gr = v * r;
}

static inline float sample(const dsbuf *b, uint32_t frame, int ch) {
    const uint8_t *p = b->data + (size_t)frame * (uint32_t)b->block + (b->channels > 1 ? (size_t)ch * (uint32_t)(b->bits / 8) : 0);
    return b->bits == 16 ? (float)*(const int16_t *)p / 32768.0f : ((float)*p - 128.0f) / 128.0f;
}

static int audio_open(void);
static pthread_mutex_t g_audio_open_lock = PTHREAD_MUTEX_INITIALIZER;
static int audio_open_once(void) {
    pthread_mutex_lock(&g_audio_open_lock);
    int ok = audio_open();
    pthread_mutex_unlock(&g_audio_open_lock);
    return ok;
}

/* Host streams: PCM a host pushes (a movie's sound), mixed with the
 * buffers. A ring of interleaved s16 at the stream's rate, played at that
 * rate. */
#define MAX_STREAMS 4
#define STREAM_FRAMES (1 << 17)
static struct { int used, id, paused, channels, rate; float gain; int16_t *ring; uint32_t rd, wr; double pos; } g_stream[MAX_STREAMS];
/* Opaque positive handles: low 2 bits select a slot, upper bits its generation.
 * Never wrap a generation: a late push/close must not address a recycled stream. */
static uint32_t g_stream_generation[MAX_STREAMS];
/* Track stream starvation across all platforms: an incomplete callback is
 * counted as an underrun only if PCM arrives again (normal EOF is not starvation). */
static struct {
    unsigned callbacks, pending_short, recovered_short, frames, dropped;
} g_stream_metrics[MAX_STREAMS];
static int stream_slot_locked(int id) {
    if (id < 0) return -1;
    int slot = id & (MAX_STREAMS - 1);
    return g_stream[slot].used && g_stream[slot].ring && g_stream[slot].id == id ? slot : -1;
}
int hle_audio_stream_open(int rate, int channels) {
    if (rate <= 0 || (channels != 1 && channels != 2)) return -1;
    if (!audio_open_once()) return -1;
    pthread_mutex_lock(&g_mix);
    int id = -1;
    for (int i = 0; i < MAX_STREAMS && id < 0; i++)
        if (!g_stream[i].used && g_stream_generation[i] < (uint32_t)INT_MAX / MAX_STREAMS) {
            int16_t *ring = (int16_t *)calloc(STREAM_FRAMES * 2, sizeof(int16_t));
            if (!ring) break;
            id = (int)(++g_stream_generation[i] * MAX_STREAMS + (uint32_t)i);
            g_stream[i].id = id;
            g_stream[i].ring = ring;
            g_stream[i].used = 1, g_stream[i].channels = channels, g_stream[i].rate = rate, g_stream[i].gain = 1.0f;
            g_stream[i].paused = 0;
            g_stream[i].rd = g_stream[i].wr = 0, g_stream[i].pos = 0;
            memset(&g_stream_metrics[i], 0, sizeof g_stream_metrics[i]);
        }
    pthread_mutex_unlock(&g_mix);
    return id;
}
void hle_audio_stream_push(int id, const int16_t *pcm, int frames) {
    if (!pcm || frames <= 0) return;
    pthread_mutex_lock(&g_mix);
    id = stream_slot_locked(id);
    if (id < 0) { pthread_mutex_unlock(&g_mix); return; }
    uint32_t before = g_stream[id].wr;
    for (int f = 0; f < frames && g_stream[id].wr - g_stream[id].rd < STREAM_FRAMES - 1; f++, g_stream[id].wr++) {
        uint32_t k = g_stream[id].wr % STREAM_FRAMES;
        g_stream[id].ring[2 * k] = pcm[f * g_stream[id].channels];
        g_stream[id].ring[2 * k + 1] = pcm[f * g_stream[id].channels + (g_stream[id].channels > 1)];
    }
    unsigned accepted = g_stream[id].wr - before;
    if (accepted) {
        g_stream_metrics[id].recovered_short += g_stream_metrics[id].pending_short;
        g_total_stream_underruns += g_stream_metrics[id].pending_short;
        g_stream_metrics[id].pending_short = 0;
        g_stream_metrics[id].frames += accepted;
    }
    unsigned drop_now = (unsigned)frames - accepted;
    g_stream_metrics[id].dropped += drop_now;
    g_total_stream_dropped += drop_now;
    pthread_mutex_unlock(&g_mix);
}
int hle_audio_stream_queued(int id) {                    /* frames not yet played */
    pthread_mutex_lock(&g_mix);
    id = stream_slot_locked(id);
    int n = id < 0 ? 0 : (int)(g_stream[id].wr - g_stream[id].rd);
    pthread_mutex_unlock(&g_mix);
    return n;
}
void hle_audio_stream_gain(int id, float gain) {
    pthread_mutex_lock(&g_mix);
    id = stream_slot_locked(id);
    if (id >= 0) g_stream[id].gain = isfinite(gain) && gain > 0.0f ? gain : 0.0f;
    pthread_mutex_unlock(&g_mix);
}
void hle_audio_stream_pause(int id, int paused) {
    pthread_mutex_lock(&g_mix);
    id = stream_slot_locked(id);
    if (id >= 0) g_stream[id].paused = paused != 0;
    pthread_mutex_unlock(&g_mix);
}
void hle_audio_stream_close(int id) {
    unsigned callbacks = 0, gaps = 0, frames = 0, dropped = 0;
    pthread_mutex_lock(&g_mix);
    id = stream_slot_locked(id);
    if (id >= 0) {
        callbacks = g_stream_metrics[id].callbacks;
        gaps = g_stream_metrics[id].recovered_short;
        frames = g_stream_metrics[id].frames;
        dropped = g_stream_metrics[id].dropped;
        free(g_stream[id].ring);
        memset(&g_stream[id], 0, sizeof g_stream[id]);
    }
    pthread_mutex_unlock(&g_mix);
    (void)callbacks; (void)gaps; (void)frames; (void)dropped;
#ifdef AP_AUDIO_DIAG
    if (id >= 0) __android_log_print(ANDROID_LOG_INFO, "GalPortAudio",
        "PCM summary: callbacks=%u recovered_underruns=%u frames=%u dropped=%u",
        callbacks, gaps, frames, dropped);
#endif
}

void hle_dsound_get_stats(hle_audio_stats_t *out) {
    if (!out) return;
    pthread_mutex_lock(&g_mix);
    out->out_rate = g_out_rate;
    out->buffer_samples = g_out_samples;
    snprintf(out->driver_name, sizeof out->driver_name, "%s", g_audio_driver);
    out->mix_callbacks = g_total_mix_callbacks;
    out->stream_underruns = g_total_stream_underruns;
    out->stream_dropped_frames = g_total_stream_dropped;
    pthread_mutex_unlock(&g_mix);
}

static void mix(void *ud, Uint8 *stream, int len) {
    (void)ud;
    int frames = len / 4;
    static float acc[2 * 8192];
    if (frames > 8192) frames = 8192;
    if (len > 4 * frames) memset(stream + 4 * frames, 0, (size_t)(len - 4 * frames));
    memset(acc, 0, sizeof(float) * 2 * (size_t)frames);
    uint64_t fire_evs[128];
    int nfire = 0;
    double out_rate = g_out_rate > 0 ? (double)g_out_rate : (double)OUT_RATE;
    pthread_mutex_lock(&g_mix);
    for (int i = 0; i < MAX_BUFS; i++) {
        dsbuf *b = g_buf[i];
        if (!b || !b->playing || b->primary || !b->block) continue;
        uint32_t nframes = b->bytes / (uint32_t)b->block;
        double step = (double)b->rate / out_rate;
        b->pos0 = b->pos, b->mixed = 1;
        uint32_t prev_byte = ((uint32_t)b->pos * (uint32_t)b->block) % (b->bytes ? b->bytes : 1);
        for (int f = 0; f < frames && b->playing; f++) {
            uint32_t at = (uint32_t)b->pos;
            if (at >= nframes) {
                if (b->looping) { b->pos -= nframes; at = (uint32_t)b->pos; if (at >= nframes) b->pos = 0, at = 0; }
                else {
                    b->playing = 0; b->pos = 0;
                    for (int k = 0; k < b->nnotifies; k++)
                        if (b->notifies[k].offset == 0xFFFFFFFFu && b->notifies[k].event && nfire < 128)
                            fire_evs[nfire++] = b->notifies[k].event;
                    break;
                }
            }
            float l = sample(b, at, 0), r = b->channels > 1 ? sample(b, at, 1) : l;
            if (step != 1.0 && nframes > 1u) {
                float frac = (float)(b->pos - (double)at);
                if (frac > 0.0f) {
                    uint32_t at1 = (at + 1u < nframes) ? (at + 1u) : (b->looping ? 0u : at);
                    if (at1 != at) {
                        float l1 = sample(b, at1, 0);
                        float r1 = b->channels > 1 ? sample(b, at1, 1) : l1;
                        l += (l1 - l) * frac;
                        r += (r1 - r) * frac;
                    }
                }
            }
            acc[2 * f] += l * b->gl;
            acc[2 * f + 1] += r * b->gr;
            b->pos += step;
        }
        if (b->playing && b->nnotifies > 0 && b->bytes > 0) {
            uint32_t cur_byte = (((uint32_t)b->pos % (nframes ? nframes : 1)) * (uint32_t)b->block) % b->bytes;
            for (int k = 0; k < b->nnotifies; k++) {
                uint32_t off = b->notifies[k].offset;
                uint64_t ev = b->notifies[k].event;
                if (!ev || off == 0xFFFFFFFFu || prev_byte == cur_byte) continue;
                /* [prev_byte, cur_byte): fire offset 0 at playback start as well as wrap so 3/4-prefilled rings fill chunk 3 before t=3s. */
                int crossed = (prev_byte < cur_byte)
                            ? (off >= prev_byte && off < cur_byte)
                            : (off >= prev_byte || off < cur_byte);
                if (crossed && nfire < 128) fire_evs[nfire++] = ev;
            }
        }
    }
    g_mix_at = SDL_GetPerformanceCounter(), g_mix_frames = frames;
    g_total_mix_callbacks++;
    for (int i = 0; i < MAX_STREAMS; i++) {
        if (!g_stream[i].used || g_stream[i].paused) continue;
        double step = (double)g_stream[i].rate / out_rate;
        int f = 0;
        for (; f < frames && g_stream[i].wr - g_stream[i].rd > 0; f++) {
            uint32_t avail = g_stream[i].wr - g_stream[i].rd;
            uint32_t k0 = g_stream[i].rd % STREAM_FRAMES;
            float l0 = (float)g_stream[i].ring[2 * k0];
            float r0 = (float)g_stream[i].ring[2 * k0 + 1];
            float frac = (float)g_stream[i].pos;
            if (avail > 1 && frac > 0.0f) {
                uint32_t k1 = (g_stream[i].rd + 1u) % STREAM_FRAMES;
                l0 += ((float)g_stream[i].ring[2 * k1] - l0) * frac;
                r0 += ((float)g_stream[i].ring[2 * k1 + 1] - r0) * frac;
            }
            float scale = (1.0f / 32768.0f) * g_stream[i].gain;
            acc[2 * f] += l0 * scale;
            acc[2 * f + 1] += r0 * scale;
            g_stream[i].pos += step;
            while (g_stream[i].pos >= 1.0 && g_stream[i].wr - g_stream[i].rd > 0) g_stream[i].pos -= 1.0, g_stream[i].rd++;
        }
        g_stream_metrics[i].callbacks++;
        g_stream_metrics[i].pending_short += f < frames;
    }
    pthread_mutex_unlock(&g_mix);
    for (int k = 0; k < nfire; k++) hle_set_event_token(fire_evs[k]);
    int16_t *out = (int16_t *)stream;
    for (int k = 0; k < 2 * frames; k++) {
        float v = acc[k] * g_master * 32767.0f;
        out[k] = (int16_t)(v > 32767.0f ? 32767 : v < -32768.0f ? -32768 : v);
    }
}

#ifdef __EMSCRIPTEN__
/* In a browser SDL's audio cannot be opened from the game's thread (its
 * Emscripten driver keeps its state on the page's thread), so the mixer
 * feeds a ring of stereo s16 frames in shared memory from a thread of its
 * own, and an AudioWorklet on the page's thread (plain JS, started here)
 * plays the ring out. [0] is the read index (the worklet's), [1] the
 * write index (the feeder's), both free-running frame counts. */
#include <emscripten.h>
#include <emscripten/threading.h>
#include <unistd.h>
#define RING_FRAMES 16384u                                /* 370 ms; the feeder keeps ~90 ms queued */
#define RING_KEEP   4096u
static int16_t g_ring[RING_FRAMES * 2];
static uint32_t g_ring_idx[2];
EM_JS(void, web_audio_start_js, (int rate, void *ring, int frames, void *idx), {
    try {
        var ctx = new AudioContext({ sampleRate: rate, latencyHint: 'interactive' });
        var code = "class R extends AudioWorkletProcessor {" +
            " constructor(o) { super(); var p = o.processorOptions; this.pcm = new Int16Array(p.buffer, p.ring, p.frames * 2); this.idx = new Uint32Array(p.buffer, p.idx, 2); this.mask = p.frames - 1; }" +
            " process(inputs, outputs) { var out = outputs[0], L = out[0], R = out[1] || out[0], n = L.length;" +
            "  var rd = Atomics.load(this.idx, 0), wr = Atomics.load(this.idx, 1), avail = (wr - rd) >>> 0, take = Math.min(n, avail), i;" +
            "  for (i = 0; i < take; i++) { var f = ((rd + i) & this.mask) * 2; L[i] = this.pcm[f] / 32768; R[i] = this.pcm[f + 1] / 32768; }" +
            "  for (; i < n; i++) { L[i] = 0; R[i] = 0; }" +
            "  Atomics.store(this.idx, 0, (rd + take) >>> 0); return true; } }" +
            " registerProcessor('ra2-ring', R);";
        var url = URL.createObjectURL(new Blob([code], { type: 'text/javascript' }));
        ctx.audioWorklet.addModule(url).then(function() {
            var node = new AudioWorkletNode(ctx, 'ra2-ring', { numberOfInputs: 0, numberOfOutputs: 1, outputChannelCount: [2],
                processorOptions: { buffer: wasmMemory.buffer, ring: ring, frames: frames, idx: idx } });
            node.connect(ctx.destination);
        }).catch(function(e) { err('[dsound] worklet: ' + e); });
        var resume = function() { if (ctx.state !== 'running') ctx.resume(); };
        document.addEventListener('click', resume);
        document.addEventListener('keydown', resume);
        resume();
        Module['ra2Audio'] = ctx;
    } catch (e) { err('[dsound] web audio: ' + e); }
});
static void web_audio_start(int rate, void *ring, int frames, void *idx) {
    /* on the page's thread, which owns the AudioContext */
    emscripten_async_run_in_main_runtime_thread(EM_FUNC_SIG_VIIII, web_audio_start_js, rate, ring, frames, idx);
}
static void *audio_feeder(void *arg) {
    (void)arg;
    uint8_t chunk[1024 * 4];
    uint32_t last_rd = 0, moved_at = hle_ticks_ms();
    for (;;) {
        uint32_t rd = __atomic_load_n(&g_ring_idx[0], __ATOMIC_ACQUIRE), wr = g_ring_idx[1];
        uint32_t used = wr - rd, now = hle_ticks_ms();
        if (rd != last_rd) last_rd = rd, moved_at = now;
        if (used < RING_KEEP && RING_FRAMES - used >= 1024u) {
            mix(NULL, chunk, sizeof chunk);
            for (uint32_t i = 0; i < 1024u; i++) {
                uint32_t f = (wr + i) & (RING_FRAMES - 1);
                g_ring[2 * f] = ((int16_t *)chunk)[2 * i];
                g_ring[2 * f + 1] = ((int16_t *)chunk)[2 * i + 1];
            }
            __atomic_store_n(&g_ring_idx[1], wr + 1024u, __ATOMIC_RELEASE);
        } else if (now - moved_at > 500) {
            /* the page is not playing (its AudioContext suspended, the tab in
             * the background): the mixer runs anyway, into nothing, so the
             * buffers' play cursors keep moving and a game watching them
             * (streaming music, waiting for a sound to end) goes on */
            mix(NULL, chunk, sizeof chunk);
            usleep(1024u * 1000u / OUT_RATE * 1000u);
        } else {
            usleep(5000);
        }
    }
    return NULL;
}
static int audio_open(void) {
    if (g_audio_ok >= 0) return g_audio_ok;
    g_audio_ok = 0;
    pthread_t t;
    if (pthread_create(&t, NULL, audio_feeder, NULL) != 0) { fprintf(stderr, "[dsound] no feeder thread: silent\n"); return 0; }
    pthread_detach(t);
    web_audio_start(OUT_RATE, g_ring, (int)RING_FRAMES, g_ring_idx);
    fprintf(stderr, "[dsound] web audio, %d Hz\n", OUT_RATE);
    return g_audio_ok = 1;
}
#else
static int audio_open(void) {
    if (g_audio_ok >= 0) return g_audio_ok;
    g_audio_ok = 0;
    SDL_SetHint(SDL_HINT_NO_SIGNAL_HANDLERS, "1");      /* SIGINT and SIGTERM end the process, not WM_CLOSE */
    int want_rate = OUT_RATE;
    const char *env_rate = getenv("HLE_AUDIO_RATE");
    if (env_rate && atoi(env_rate) >= 8000 && atoi(env_rate) <= 192000)
        want_rate = atoi(env_rate);
#ifdef __ANDROID__
    int want_samples = (want_rate >= 44100) ? 2048 : 1024;
    const char *env_samples = getenv("HLE_AUDIO_SAMPLES");
    if (env_samples && atoi(env_samples) >= 256 && atoi(env_samples) <= 8192)
        want_samples = atoi(env_samples);
    int sdk_ver = 28;
    char sdk_prop[PROP_VALUE_MAX] = {0};
    if (__system_property_get("ro.build.version.sdk", sdk_prop) > 0 && atoi(sdk_prop) > 0)
        sdk_ver = atoi(sdk_prop);
    const char *env_drv = getenv("HLE_ANDROID_AUDIODRIVER");
    if (!SDL_GetHint(SDL_HINT_AUDIODRIVER) && !getenv("SDL_AUDIODRIVER")) {
        /* Android < 8.1 (API < 27) falls back to OpenSL ES first to avoid early Oreo AAudio bugs. */
        const char *drv_order = (env_drv && *env_drv) ? env_drv
                              : (sdk_ver >= 27 ? "aaudio,openslES,android" : "openslES,android");
        SDL_SetHint(SDL_HINT_AUDIODRIVER, drv_order);
    }
    int allow_changes = SDL_AUDIO_ALLOW_FREQUENCY_CHANGE | SDL_AUDIO_ALLOW_SAMPLES_CHANGE;
#else
    int want_samples = 1024;
    const char *env_samples = getenv("HLE_AUDIO_SAMPLES");
    if (env_samples && atoi(env_samples) >= 256 && atoi(env_samples) <= 8192)
        want_samples = atoi(env_samples);
    int allow_changes = 0;
#endif
    SDL_AudioSpec want, have;
    SDL_zero(want);
    SDL_zero(have);
    want.freq = want_rate;
    want.format = AUDIO_S16SYS;
    want.channels = 2;
    want.samples = (Uint16)want_samples;
    want.callback = mix;
    if (SDL_InitSubSystem(SDL_INIT_AUDIO) == 0) g_dev = SDL_OpenAudioDevice(NULL, 0, &want, &have, allow_changes);
#ifdef __ANDROID__
    if (!g_dev && !getenv("SDL_AUDIODRIVER")) {
        const char *fallbacks[] = { "openslES", "android", NULL };
        for (int fi = 0; !g_dev && fallbacks[fi]; fi++) {
            SDL_QuitSubSystem(SDL_INIT_AUDIO);
            SDL_SetHint(SDL_HINT_AUDIODRIVER, fallbacks[fi]);
            if (SDL_InitSubSystem(SDL_INIT_AUDIO) == 0)
                g_dev = SDL_OpenAudioDevice(NULL, 0, &want, &have, allow_changes);
        }
    }
#endif
    if (!g_dev) {
        /* No sound card (a server, a container): a silent device whose
         * cursors still move, rather than DirectSound failing. A game whose
         * sound DLL takes the failure for granted (Civilization III's
         * sound.dll) would fault on it. */
        fprintf(stderr, "[dsound] no audio device (%s): silent\n", SDL_GetError());
        SDL_QuitSubSystem(SDL_INIT_AUDIO);
        SDL_setenv("SDL_AUDIODRIVER", "dummy", 1);
        if (SDL_InitSubSystem(SDL_INIT_AUDIO) == 0) g_dev = SDL_OpenAudioDevice(NULL, 0, &want, &have, 0);
        if (!g_dev) { fprintf(stderr, "[dsound] no audio: %s\n", SDL_GetError()); return 0; }
    }
    if (have.freq > 0) g_out_rate = have.freq;
    g_out_samples = have.samples > 0 ? (int)have.samples : want_samples;
    const char *cur_drv = SDL_GetCurrentAudioDriver();
    snprintf(g_audio_driver, sizeof g_audio_driver, "%s", cur_drv ? cur_drv : "unknown");
    SDL_PauseAudioDevice(g_dev, 0);
    fprintf(stderr, "[dsound] %s, %d Hz (samples=%d)\n", g_audio_driver, g_out_rate, g_out_samples);
#ifdef AP_AUDIO_DIAG
    __android_log_print(ANDROID_LOG_INFO, "GalPortAudio", "Audio device: %s, %d Hz (samples=%d)",
                        g_audio_driver, g_out_rate, g_out_samples);
#endif
    return g_audio_ok = 1;
}
#endif

/* The play cursor, in bytes. The mixer reads a callback's worth at a time,
 * but a sound card's cursor moves smoothly: between mixes it is moved on by
 * the time since the last one, up to where that mix read to. A game that
 * streams by the cursor counts on that: one that refills the buffer when the
 * cursor reaches its own write position would otherwise find them equal,
 * take the buffer for empty and write over a lap not yet played. Under
 * g_mix. */
static uint32_t cursor(const dsbuf *b) {
    if (!b->block || !b->bytes) return 0;
    double pos = b->pos;
    if (b->playing && b->mixed && g_mix_frames) {
        double out_rate = g_out_rate > 0 ? (double)g_out_rate : (double)OUT_RATE;
        double out = (double)(SDL_GetPerformanceCounter() - g_mix_at) * out_rate / (double)SDL_GetPerformanceFrequency();
        if (out > g_mix_frames) out = g_mix_frames;
        double nframes = (double)(b->bytes / (uint32_t)b->block);
        double end = b->pos < b->pos0 ? b->pos + nframes : b->pos;   /* the mix wrapped */
        pos = b->pos0 + out * (double)b->rate / out_rate;
        if (pos > end) pos = end;
        if (pos >= nframes) pos -= nframes;
    }
    return ((uint32_t)pos * (uint32_t)b->block) % b->bytes;
}

/* the object: vtable, refs, then the buffer slot */
#define SLOT(self) MEM32((self) + 8)
static dsbuf *buf_of(uint32_t self) { uint32_t i = SLOT(self); return i < MAX_BUFS ? g_buf[i] : NULL; }

static uint32_t g_vt_ds, g_vt_buf, g_vt_notify;
static uint32_t new_buffer(dsbuf *b) {
    pthread_mutex_lock(&g_mix);
    int slot = -1;
    for (int i = 0; i < MAX_BUFS && slot < 0; i++) if (!g_buf[i]) slot = i;
    if (slot >= 0) g_buf[slot] = b;
    pthread_mutex_unlock(&g_mix);
    if (slot < 0) return 0;
    uint32_t o = hle_com_new(g_vt_buf, 12);
    SLOT(o) = (uint32_t)slot;
    return o;
}

/* ---- IDirectSoundBuffer ---- */
static void b_Release(void) {
    uint32_t self = A32(0), n = --MEM32(self + 4);
    if (!n) {
        pthread_mutex_lock(&g_mix);
        dsbuf *b = buf_of(self);
        g_buf[SLOT(self)] = NULL;
        pthread_mutex_unlock(&g_mix);
        if (b) {
            if (--*b->data_refs == 0) { hle_free(b->data); free(b->data_refs); }
            free(b);
        }
        hle_com_free(self);
    }
    RET(n, 1);
}
static void b_GetCaps(void) {                            /* (this, &DSBCAPS) */
    dsbuf *b = buf_of(A32(0));
    uint32_t c = A32(1);
    if (!b || !c) RET(DSERR_INVALIDPARAM, 2);
    MEM32(c + 4) = b->flags | 0x8u /* LOCSOFTWARE */, MEM32(c + 8) = b->bytes, MEM32(c + 12) = 0, MEM32(c + 16) = 0;
    RET(DS_OK, 2);
}
static void b_GetCurrentPosition(void) {                 /* (this, &play, &write) */
    dsbuf *b = buf_of(A32(0));
    if (!b) RET(DSERR_INVALIDPARAM, 3);
    pthread_mutex_lock(&g_mix);
    uint32_t play = cursor(b);
    uint32_t lead = b->block ? (uint32_t)(b->rate / 100) * (uint32_t)b->block : 0;   /* 10 ms ahead */
    pthread_mutex_unlock(&g_mix);
    if (b->bytes) play %= b->bytes;
    if (A32(1)) MEM32(A32(1)) = play;
    if (A32(2)) MEM32(A32(2)) = b->bytes ? (play + (b->playing ? lead : 0)) % b->bytes : 0;
    RET(DS_OK, 3);
}
static void b_GetFormat(void) {                          /* (this, &wfx, size, &written) */
    dsbuf *b = buf_of(A32(0));
    uint32_t w = A32(1);
    if (!b) RET(DSERR_INVALIDPARAM, 4);
    if (w && A32(2) >= 16) {
        MEM16(w) = 1, MEM16(w + 2) = (uint16_t)b->channels, MEM32(w + 4) = (uint32_t)b->rate;
        MEM32(w + 8) = (uint32_t)(b->rate * b->block), MEM16(w + 12) = (uint16_t)b->block, MEM16(w + 14) = (uint16_t)b->bits;
        if (A32(2) >= 18) MEM16(w + 16) = 0;
    }
    if (A32(3)) MEM32(A32(3)) = 18;
    RET(DS_OK, 4);
}
static void b_GetVolume(void)    { dsbuf *b = buf_of(A32(0)); if (A32(1) && b) MEM32(A32(1)) = (uint32_t)b->volume; RET(b ? DS_OK : DSERR_INVALIDPARAM, 2); }
static void b_GetPan(void)       { dsbuf *b = buf_of(A32(0)); if (A32(1) && b) MEM32(A32(1)) = (uint32_t)b->pan; RET(b ? DS_OK : DSERR_INVALIDPARAM, 2); }
static void b_GetFrequency(void) { dsbuf *b = buf_of(A32(0)); if (A32(1) && b) MEM32(A32(1)) = (uint32_t)b->rate; RET(b ? DS_OK : DSERR_INVALIDPARAM, 2); }
static void b_GetStatus(void) {
    dsbuf *b = buf_of(A32(0));
    if (A32(1) && b) MEM32(A32(1)) = (b->playing ? DSBSTATUS_PLAYING : 0u) | (b->playing && b->looping ? DSBSTATUS_LOOPING : 0u);
    RET(b ? DS_OK : DSERR_INVALIDPARAM, 2);
}
static void b_Initialize(void) { RET(DSERR_INVALIDCALL, 3); }   /* already initialized */
static void b_Lock(void) {                               /* (this, offset, bytes, &p1, &n1, &p2, &n2, flags) */
    dsbuf *b = buf_of(A32(0));
    if (!b || b->primary) RET(b ? DSERR_PRIOLEVELNEEDED : DSERR_INVALIDPARAM, 8);
    uint32_t off = A32(1), n = A32(2), fl = A32(7);
    if (fl & 2u) off = 0, n = b->bytes;                  /* DSBLOCK_ENTIREBUFFER */
    else if (fl & 1u) {                                  /* DSBLOCK_FROMWRITECURSOR */
        pthread_mutex_lock(&g_mix);
        off = b->block ? (cursor(b) + (uint32_t)(b->rate / 100) * (uint32_t)b->block) % b->bytes : 0;
        pthread_mutex_unlock(&g_mix);
    }
    if (off >= b->bytes || n > b->bytes) RET(DSERR_INVALIDPARAM, 8);
    uint32_t n1 = off + n <= b->bytes ? n : b->bytes - off;
    if (A32(3)) MEM32(A32(3)) = hle_va(b->data + off);
    if (A32(4)) MEM32(A32(4)) = n1;
    if (A32(5)) MEM32(A32(5)) = n1 < n ? hle_va(b->data) : 0;
    if (A32(6)) MEM32(A32(6)) = n - n1;
    RET(DS_OK, 8);
}
static void b_Unlock(void) { RET(DS_OK, 5); }            /* (this, p1, n1, p2, n2): the memory is the buffer */
static void b_Play(void) {                               /* (this, reserved, priority, flags) */
    dsbuf *b = buf_of(A32(0));
    if (!b) RET(DSERR_INVALIDPARAM, 4);
    pthread_mutex_lock(&g_mix);
    if (!b->playing) b->mixed = 0;
    b->playing = 1, b->looping = (A32(3) & DSBPLAY_LOOPING) != 0;
    pthread_mutex_unlock(&g_mix);
    RET(DS_OK, 4);
}
static void b_SetCurrentPosition(void) {
    dsbuf *b = buf_of(A32(0));
    if (!b || !b->block) RET(DSERR_INVALIDPARAM, 2);
    pthread_mutex_lock(&g_mix);
    b->pos = (double)((A32(1) % (b->bytes ? b->bytes : 1)) / (uint32_t)b->block), b->mixed = 0;
    pthread_mutex_unlock(&g_mix);
    RET(DS_OK, 2);
}
static void b_SetFormat(void) {                          /* the primary's: the mix is at the device rate anyway */
    dsbuf *b = buf_of(A32(0));
    uint32_t w = A32(1);
    if (b && w) b->channels = MEM16(w + 2), b->rate = (int)MEM32(w + 4), b->bits = MEM16(w + 14), b->block = MEM16(w + 12);
    RET(DS_OK, 2);
}
static void b_SetVolume(void) {
    dsbuf *b = buf_of(A32(0));
    if (!b) RET(DSERR_INVALIDPARAM, 2);
    pthread_mutex_lock(&g_mix);
    b->volume = (int)A32(1);
    gains(b);
    pthread_mutex_unlock(&g_mix);
    RET(DS_OK, 2);
}
static void b_SetPan(void) {
    dsbuf *b = buf_of(A32(0));
    if (!b) RET(DSERR_INVALIDPARAM, 2);
    pthread_mutex_lock(&g_mix);
    b->pan = (int)A32(1);
    gains(b);
    pthread_mutex_unlock(&g_mix);
    RET(DS_OK, 2);
}
static void b_SetFrequency(void) {
    dsbuf *b = buf_of(A32(0));
    if (!b) RET(DSERR_INVALIDPARAM, 2);
    pthread_mutex_lock(&g_mix);
    if (A32(1)) b->rate = (int)A32(1);
    pthread_mutex_unlock(&g_mix);
    RET(DS_OK, 2);
}
static void b_Stop(void) {
    dsbuf *b = buf_of(A32(0));
    if (!b) RET(DSERR_INVALIDPARAM, 1);
    uint64_t fire_evs[MAX_NOTIFIES];
    int nfire = 0;
    pthread_mutex_lock(&g_mix);
    int was_playing = b->playing;
    b->playing = 0;
    if (was_playing) {
        for (int k = 0; k < b->nnotifies; k++)
            if (b->notifies[k].offset == 0xFFFFFFFFu && b->notifies[k].event && nfire < MAX_NOTIFIES)
                fire_evs[nfire++] = b->notifies[k].event;
    }
    pthread_mutex_unlock(&g_mix);
    for (int k = 0; k < nfire; k++) hle_set_event_token(fire_evs[k]);
    RET(DS_OK, 1);
}
static void b_Restore(void) { RET(DS_OK, 1); }

/* ---- IDirectSoundNotify ---- */
static const uint8_t IID_IDirectSoundNotify[16] = {
    0x83, 0x07, 0x21, 0xB0, 0xCD, 0x89, 0xD0, 0x11,
    0xAF, 0x08, 0x00, 0xA0, 0xC9, 0x25, 0xCD, 0x16
};

static void b_QueryInterface(void) {                     /* (this, riid, &out) */
    uint32_t self = A32(0), riid = A32(1), out = A32(2);
    if (!out) RET(DSERR_INVALIDPARAM, 3);
    if (riid && !memcmp(hle_ptr(riid), IID_IDirectSoundNotify, 16)) {
        uint32_t nobj = hle_com_new(g_vt_notify, 12);
        if (!nobj) { MEM32(out) = 0; RET(DSERR_INVALIDPARAM, 3); }
        SLOT(nobj) = SLOT(self);
        MEM32(out) = nobj;
        RET(DS_OK, 3);
    }
    hle_com_QueryInterface();
}

static void n_SetNotificationPositions(void) {           /* (this, count, notifies) */
    dsbuf *b = buf_of(A32(0));
    uint32_t count = A32(1), list = A32(2);
    if (!b || count > MAX_NOTIFIES || (count > 0 && !list))
        RET(DSERR_INVALIDPARAM, 3);
    pthread_mutex_lock(&g_mix);
    b->nnotifies = (int)count;
    for (uint32_t i = 0; i < count; i++) {
        b->notifies[i].offset = MEM32(list + 8 * i);
        b->notifies[i].event = hle_handle_token(MEM32(list + 8 * i + 4),HLE_H_EVENT);
    }
    pthread_mutex_unlock(&g_mix);
    RET(DS_OK, 3);
}

/* ---- IDirectSound ---- */
static void d_Release(void) {
    uint32_t self = A32(0), n = --MEM32(self + 4);
    if (!n) hle_com_free(self);
    RET(n, 1);
}
static void d_CreateSoundBuffer(void) {                  /* (this, &DSBUFFERDESC, &out, outer) */
    uint32_t d = A32(1), out = A32(2);
    if (!d || !out) RET(DSERR_INVALIDPARAM, 4);
    uint32_t flags = MEM32(d + 4), bytes = MEM32(d + 8), wfx = MEM32(d + 16);
    dsbuf *b = (dsbuf *)calloc(1, sizeof *b);
    b->flags = flags, b->primary = (flags & DSBCAPS_PRIMARYBUFFER) != 0;
    b->channels = 2, b->bits = 16, b->rate = 22050, b->block = 4;
    if (wfx) {
        b->channels = MEM16(wfx + 2), b->rate = (int)MEM32(wfx + 4), b->block = MEM16(wfx + 12), b->bits = MEM16(wfx + 14);
        if (MEM16(wfx) != 1 || (b->bits != 8 && b->bits != 16) || b->channels < 1 || b->channels > 2) {
            fprintf(stderr, "[dsound] buffer format tag %u, %d bits, %d channels: not PCM this mixer plays\n", MEM16(wfx), b->bits, b->channels);
            free(b);
            RET(DSERR_INVALIDPARAM, 4);
        }
    }
    if (b->primary) bytes = 4096 * 4;
    b->bytes = bytes;
    b->data = (uint8_t *)hle_alloc(bytes ? bytes : 4);
    if (b->bits == 8) memset(b->data, 128, bytes);
    b->data_refs = (int *)malloc(sizeof(int));
    *b->data_refs = 1;
    gains(b);
    uint32_t o = new_buffer(b);
    if (!o) { hle_free(b->data); free(b->data_refs); free(b); RET(DSERR_INVALIDPARAM, 4); }
    MEM32(out) = o;
    RET(DS_OK, 4);
}
static void d_GetCaps(void) {                            /* (this, &DSCAPS) */
    uint32_t c = A32(1);
    if (c) {
        uint32_t size = MEM32(c);
        memset(hle_ptr(c + 4), 0, size > 4 ? size - 4 : 0);
        MEM32(c + 4) = 0x0F5Fu;                          /* the primary/secondary 8/16-bit mono/stereo, continuous rate */
        MEM32(c + 8) = 100, MEM32(c + 12) = 100000;      /* min/max secondary rate */
        MEM32(c + 16) = 1;                               /* primary buffers */
        MEM32(c + 20) = 64, MEM32(c + 24) = 64, MEM32(c + 28) = 64;   /* max hw mixing: all, static, streaming */
        MEM32(c + 32) = 64, MEM32(c + 36) = 64, MEM32(c + 40) = 64;   /* free hw */
    }
    RET(DS_OK, 2);
}
static void d_DuplicateSoundBuffer(void) {               /* (this, original, &out) */
    dsbuf *src = buf_of(A32(1));
    if (!src || !A32(2)) RET(DSERR_INVALIDPARAM, 3);
    dsbuf *b = (dsbuf *)malloc(sizeof *b);
    pthread_mutex_lock(&g_mix);
    *b = *src;
    (*b->data_refs)++;
    pthread_mutex_unlock(&g_mix);
    b->playing = 0, b->pos = 0;
    uint32_t o = new_buffer(b);
    MEM32(A32(2)) = o;
    RET(o ? DS_OK : DSERR_INVALIDPARAM, 3);
}
static void d_SetCooperativeLevel(void) { RET(DS_OK, 3); }
static void d_Compact(void) { RET(DS_OK, 1); }
static void d_GetSpeakerConfig(void) { if (A32(1)) MEM32(A32(1)) = 4; RET(DS_OK, 2); }   /* DSSPEAKER_STEREO */
static void d_SetSpeakerConfig(void) { RET(DS_OK, 2); }
static void d_Initialize(void) { RET(DS_OK, 2); }
static void d_VerifyCertification(void) {
    uint32_t out = A32(1);
    if (out >= 0x10000u && out < 0xFFFF0000u) MEM32(out) = 0u;
    RET(DS_OK, 2);
}

static void vtables(void) {
    if (g_vt_ds) return;
    static const win32hle_shim ds[] = {
        { "IDirectSound::QueryInterface", hle_com_QueryInterface }, { "IDirectSound::AddRef", hle_com_AddRef },
        { "IDirectSound::Release", d_Release }, { "IDirectSound::CreateSoundBuffer", d_CreateSoundBuffer },
        { "IDirectSound::GetCaps", d_GetCaps }, { "IDirectSound::DuplicateSoundBuffer", d_DuplicateSoundBuffer },
        { "IDirectSound::SetCooperativeLevel", d_SetCooperativeLevel }, { "IDirectSound::Compact", d_Compact },
        { "IDirectSound::GetSpeakerConfig", d_GetSpeakerConfig }, { "IDirectSound::SetSpeakerConfig", d_SetSpeakerConfig },
        { "IDirectSound::Initialize", d_Initialize }, { "IDirectSound8::VerifyCertification", d_VerifyCertification }, { 0, 0 } };
    static const win32hle_shim buf[] = {
        { "IDirectSoundBuffer::QueryInterface", b_QueryInterface }, { "IDirectSoundBuffer::AddRef", hle_com_AddRef },
        { "IDirectSoundBuffer::Release", b_Release }, { "IDirectSoundBuffer::GetCaps", b_GetCaps },
        { "IDirectSoundBuffer::GetCurrentPosition", b_GetCurrentPosition }, { "IDirectSoundBuffer::GetFormat", b_GetFormat },
        { "IDirectSoundBuffer::GetVolume", b_GetVolume }, { "IDirectSoundBuffer::GetPan", b_GetPan },
        { "IDirectSoundBuffer::GetFrequency", b_GetFrequency }, { "IDirectSoundBuffer::GetStatus", b_GetStatus },
        { "IDirectSoundBuffer::Initialize", b_Initialize }, { "IDirectSoundBuffer::Lock", b_Lock },
        { "IDirectSoundBuffer::Play", b_Play }, { "IDirectSoundBuffer::SetCurrentPosition", b_SetCurrentPosition },
        { "IDirectSoundBuffer::SetFormat", b_SetFormat }, { "IDirectSoundBuffer::SetVolume", b_SetVolume },
        { "IDirectSoundBuffer::SetPan", b_SetPan }, { "IDirectSoundBuffer::SetFrequency", b_SetFrequency },
        { "IDirectSoundBuffer::Stop", b_Stop }, { "IDirectSoundBuffer::Unlock", b_Unlock },
        { "IDirectSoundBuffer::Restore", b_Restore }, { 0, 0 } };
    static const win32hle_shim notify[] = {
        { "IDirectSoundNotify::QueryInterface", hle_com_QueryInterface },
        { "IDirectSoundNotify::AddRef", hle_com_AddRef },
        { "IDirectSoundNotify::Release", hle_com_Release },
        { "IDirectSoundNotify::SetNotificationPositions", n_SetNotificationPositions },
        { 0, 0 } };
    g_vt_ds = hle_com_vtable(ds);
    g_vt_buf = hle_com_vtable(buf);
    g_vt_notify = hle_com_vtable(notify);
}

static void s_DirectSoundCreate(void) {                  /* (guid, &out, outer) */
    vtables();
    if (!A32(1)) RET(DSERR_INVALIDPARAM, 3);
    if (!audio_open_once()) { MEM32(A32(1)) = 0; RET(DSERR_NODRIVER, 3); }
    MEM32(A32(1)) = hle_com_new(g_vt_ds, 12);
    RET(DS_OK, 3);
}
static void s_DirectSoundEnumerateA(void) {              /* (callback, context): the one device */
    static uint32_t desc, mod;                           /* the guest may keep them */
    if (!desc) desc = hle_guest_strdup("Primary Sound Driver"), mod = hle_guest_strdup("");
    uint32_t a[4] = { 0, desc, mod, A32(1) };
    if (A32(0)) hle_call_guest(A32(0), 4, a);
    RET(DS_OK, 2);
}

/* CoCreateInstance(CLSID_DirectSound): the object DirectSoundCreate makes;
 * the caller's IDirectSound::Initialize follows. */
static uint32_t ds_create(const uint8_t *iid, uint32_t *out) {
    (void)iid;
    vtables();
    if (!audio_open_once()) { *out = 0; return DSERR_NODRIVER; }
    *out = hle_com_new(g_vt_ds, 12);
    return DS_OK;
}
void hle_dsound_register_com(void) {
    static const uint8_t CLSID_DirectSound[16] = { 0x46, 0xD9, 0xD4, 0x47, 0xE8, 0x62, 0xCF, 0x11,
                                                   0x93, 0xBC, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 };
    hle_com_register_class(CLSID_DirectSound, ds_create);
}

const win32hle_shim win32hle_dsound[] = {
    { "dsound.dll#1", s_DirectSoundCreate }, { "DirectSoundCreate", s_DirectSoundCreate },
    { "dsound.dll#11", s_DirectSoundCreate }, { "DirectSoundCreate8", s_DirectSoundCreate },
    { "dsound.dll#2", s_DirectSoundEnumerateA }, { "DirectSoundEnumerateA", s_DirectSoundEnumerateA },
    { 0, 0 }
};
