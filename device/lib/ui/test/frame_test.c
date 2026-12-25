// SPDX-License-Identifier: AGPL-3.0-or-later
/* tg_ui_frame_get and tg_ui_frame_show on the host; canvas.test.ts looks at the frames it dumps. */
#include <stdio.h>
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
    tg_ui_close(ui);
    return 0;
}
