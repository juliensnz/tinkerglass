// SPDX-License-Identifier: AGPL-3.0-or-later
/* tg_ui_frame_get and tg_ui_frame_show on the host; canvas.test.ts looks at the frames it dumps. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tg_ui.h"

static void fill(tg_ui_frame *f, int y, int u, int v) {
    for (int i = 0; i < TG_UI_H; i++) memset(f->luma + (size_t)i * (size_t)f->stride, y, TG_UI_W);
    for (int i = 0; i < TG_UI_H / 2; i++)
        for (int x = 0; x < TG_UI_W; x += 2) {
            f->chroma[(size_t)i * (size_t)f->stride + (size_t)x] = (uint8_t)u;
            f->chroma[(size_t)i * (size_t)f->stride + (size_t)x + 1] = (uint8_t)v;
        }
}

/* the middle of the screenshot a host tool gets now, as RRGGBB */
static unsigned snap(tg_ui *ui) {
    char p[1024];
    snprintf(p, sizeof p, "%s/display/screencap.req", getenv("TG_RUN_ROOT"));
    FILE *f = fopen(p, "w");
    if (!f) return 1;
    fputs("4\n", f);
    fclose(f);
    tg_ui_key(ui, 0);
    snprintf(p, sizeof p, "%s/display/screencap.bgra", getenv("TG_RUN_ROOT"));
    unsigned c = 1;
    if (!(f = fopen(p, "rb"))) return 1;
    if (fseek(f, 4L * (TG_UI_W / 4 * (TG_UI_H / 8) + TG_UI_W / 8), SEEK_SET) || fread(&c, 4, 1, f) != 1) c = 1;
    fclose(f);
    remove(p);
    return c & 0xffffffu;
}

int main(void) {
    tg_ui_frame f, again;
    tg_ui *canvas = tg_ui_open_canvas("frame");
    if (!canvas) return 1;
    const int none = tg_ui_frame_get(canvas, &f);
    tg_ui_close(canvas);
    tg_ui *ui = tg_ui_open("frame");                /* dumps its empty first frame */
    if (!ui) return 1;
    const int early = tg_ui_frame_show(ui), got = tg_ui_frame_get(ui, &f);
    if (got) return 1;
    const int same = tg_ui_frame_get(ui, &again) == 0 && again.luma == f.luma;
    fill(&f, 63, 102, 240);                         /* red */
    tg_ui_rect(ui, 0, 0, TG_UI_W, TG_UI_H, 0, 0xff0000ffu);     /* the canvas is the app's own: not shown */
    const int shown = tg_ui_frame_show(ui), twice = tg_ui_frame_show(ui), present = tg_ui_present(ui);
    printf("canvas=%d early=%d same=%d shown=%d twice=%d present=%d\n", none, early, same, shown, twice, present);

    /* a screenshot is of the frame shown last: not of one being filled, nor of one that failed to show */
    char dump[1024];
    snprintf(dump, sizeof dump, "%s", getenv("TG_UI_DUMP"));
    if (tg_ui_frame_get(ui, &f)) return 1;
    fill(&f, 63, 102, 240);
    if (tg_ui_frame_show(ui)) return 1;
    const unsigned red = snap(ui);
    if (tg_ui_frame_get(ui, &f)) return 1;
    fill(&f, 173, 42, 26);                          /* green */
    const unsigned filling = snap(ui);
    setenv("TG_UI_DUMP", "/nonexistent/%d", 1);
    const int fail = tg_ui_frame_show(ui);
    const unsigned failed = snap(ui);
    const int canvas_fail = tg_ui_present(ui);
    const unsigned canvas_failed = snap(ui);
    setenv("TG_UI_DUMP", "/dev/full", 1);           /* opens, but takes no data */
    const int full = tg_ui_present(ui);
    setenv("TG_UI_DUMP", dump, 1);
    printf("red=%d filling=%d show=%d failed=%d present=%d failed=%d full=%d\n", red >> 16 > 250 && (red & 0xffff) < 0x0600,
           filling == red, fail, failed == red, canvas_fail, canvas_failed == red, full);
    tg_ui_close(ui);

    /* a popup has no frames, also once its card is hidden */
    if (!(ui = tg_ui_open_popup("frame"))) return 1;
    const int card = tg_ui_frame_get(ui, &f);
    tg_ui_hide(ui);
    printf("card=%d hidden=%d\n", card, tg_ui_frame_get(ui, &f));
    tg_ui_close(ui);
    return 0;
}
