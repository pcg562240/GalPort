#ifndef HLE_TOUCH_GESTURE_H
#define HLE_TOUCH_GESTURE_H
#include <stdint.h>
#include <math.h>

/* Touch never sends a left press until a one-finger tap is recognized.
 * Positive wheel notches match Windows scroll up, not content direction. */
enum { TG_DOWN, TG_MOVE, TG_UP };
enum { TG_NONE, TG_LEFT, TG_RIGHT, TG_WHEEL, TG_SAVE_MENU, TG_LOAD_MENU };
#define TG_SWIPE_LEFT  TG_SAVE_MENU
#define TG_SWIPE_RIGHT TG_LOAD_MENU
enum { TG_AXIS_NONE, TG_AXIS_VERTICAL, TG_AXIS_HORIZONTAL };
#if defined(__ANDROID__) || defined(AP_IOS) || defined(AP_MOBILE_TOUCH_SIM)
/* Optional host bridge; only the SDL thread calls it. TG_NONE cancels. */
extern void (*hle_touch_menu_request)(int action);
#endif
typedef struct {
    int n, peak, moved, blocked, axis;
    int64_t id[2];
    float x[2], y[2], consumed;
    uint32_t began;
} HleTouch;
typedef struct { int action, wheel; } HleTouchResult;
static inline HleTouchResult hle_touch(HleTouch *s,int phase,int64_t id,
                                      float x,float y,uint32_t ms,int inside) {
    HleTouchResult r={TG_NONE,0};
    if(phase==TG_DOWN) {
        if(!s->n) { *s=(HleTouch){0};s->began=ms; }
        if(s->n>0 && s->peak>s->n)s->blocked=1;
        if(s->n<2) { s->id[s->n]=id;s->x[s->n]=x;s->y[s->n]=y; }
        s->n++;
        if(s->n>s->peak)s->peak=s->n;
        if(!inside || s->n>2 || (s->n==2 && (s->moved || ms-s->began>230)))s->blocked=1;
        return r;
    }
    if(!s->n)return r;
    int i=id==s->id[0]?0:(s->peak>=2&&id==s->id[1]?1:-1);
    if(i<0 && s->peak<=2)return r;
    if(i>=0) {
        float dx=x-s->x[i],dy=y-s->y[i];
        if(fabsf(dy)>=0.035f || fabsf(dx)>=0.035f)s->moved=1;
        if(s->peak==1 && !s->blocked) {
            float ax=fabsf(dx),ay=fabsf(dy);
            if(s->axis==TG_AXIS_NONE) {
                if(ax>=.05f && ax>ay*1.30f)s->axis=TG_AXIS_HORIZONTAL;
                else if(ay>=.035f && ay>ax*1.25f) {
                    s->axis=TG_AXIS_VERTICAL;
                    r=(HleTouchResult){TG_WHEEL,dy<0?1:-1};s->consumed=dy;
                }
            } else if(s->axis==TG_AXIS_VERTICAL) {
                int steps=(int)((s->consumed-dy)/.09f);
                if(steps){r=(HleTouchResult){TG_WHEEL,steps};s->consumed-=steps*.09f;}
            }
            if(phase==TG_UP && inside && s->axis==TG_AXIS_HORIZONTAL &&
               ax>=.13f && ax>ay*1.45f && ms-s->began<=850)
                r.action=dx<0?TG_SAVE_MENU:TG_LOAD_MENU;
        }
    }
    if(phase==TG_UP && !--s->n && inside && !s->blocked && !s->moved) {
        if(s->peak==1 && ms-s->began<=500)r.action=TG_LEFT;
        if(s->peak==2 && ms-s->began<=360)r.action=TG_RIGHT;
    }
    return r;
}
#endif
