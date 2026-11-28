#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <input/input.h>
#include <notification/notification_messages.h>
#include <storage/storage.h>
#include <stdio.h>
#include <string.h>

#include "kabel_mag.h"

#define FAJL  APP_DATA_PATH("szint.bin")
#define CSEMPE 12

typedef struct {
    FuriMessageQueue* sor;
    ViewPort* vp;
    FuriMutex* zar;
    NotificationApp* ert;
    Kabel k;
    uint8_t kurzor;
    uint16_t szint;
    uint16_t lepes;
    uint32_t kezdet;
    uint32_t ido;
    bool kesz;
} App;

static const uint8_t meret[][2] = {{4, 3}, {5, 4}, {6, 4}, {6, 5}, {7, 5}, {8, 5}, {9, 5}};

static uint32_t veletlen(void) {
    return furi_hal_random_get();
}

static void palya(App* a) {
    int i = MIN(a->szint, (uint16_t)(COUNT_OF(meret) - 1));
    kabel_general(&a->k, meret[i][0], meret[i][1], veletlen);
    a->kurzor = a->k.szerver;
    a->lepes = 0;
    a->kesz = false;
    a->kezdet = furi_get_tick();
    a->ido = 0;
}

static void fajl(App* a, bool ir) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    File* f = storage_file_alloc(st);
    if(ir) {
        if(storage_file_open(f, FAJL, FSAM_WRITE, FSOM_CREATE_ALWAYS))
            storage_file_write(f, &a->szint, sizeof(a->szint));
    } else if(storage_file_open(f, FAJL, FSAM_READ, FSOM_OPEN_EXISTING)) {
        uint16_t s;
        if(storage_file_read(f, &s, sizeof(s)) == sizeof(s)) a->szint = s;
    }
    storage_file_close(f);
    storage_file_free(f);
    furi_record_close(RECORD_STORAGE);
}

static void rajz(Canvas* c, void* ctx) {
    App* a = ctx;
    furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
    canvas_clear(c);
    const Kabel* k = &a->k;
    int ox = (108 - k->sz * CSEMPE) / 2, oy = (64 - k->m * CSEMPE) / 2;
    for(int i = 0; i < k->sz * k->m; i++) {
        int x = ox + (i % k->sz) * CSEMPE, y = oy + (i / k->sz) * CSEMPE;
        int cx = x + 5, cy = y + 5;
        uint8_t m = k->mezo[i];
        bool aram = k->aram[i];
        int fok = 0;
        for(int d = 0; d < 4; d++) {
            if(!(m & (1 << d))) continue;
            fok++;
            int ex = cx + kabel_dx[d] * 6, ey = cy + kabel_dy[d] * 6;
            if(kabel_dx[d] > 0) ex--;
            if(kabel_dy[d] > 0) ey--;
            if(aram) {
                canvas_draw_box(c, MIN(cx, ex), MIN(cy, ey), abs(ex - cx) + 2, abs(ey - cy) + 2);
            } else {
                canvas_draw_line(c, cx, cy, ex + (kabel_dx[d] > 0), ey + (kabel_dy[d] > 0));
            }
        }
        if(i == k->szerver) {
            canvas_draw_box(c, cx - 3, cy - 3, 8, 8);
            canvas_set_color(c, ColorWhite);
            canvas_draw_box(c, cx - 1, cy - 1, 4, 1);
            canvas_draw_box(c, cx - 1, cy + 2, 4, 1);
            canvas_set_color(c, ColorBlack);
        } else if(fok == 1) {
            if(aram) {
                canvas_draw_box(c, cx - 2, cy - 2, 6, 6);
            } else {
                canvas_set_color(c, ColorWhite);
                canvas_draw_box(c, cx - 2, cy - 2, 5, 5);
                canvas_set_color(c, ColorBlack);
                canvas_draw_frame(c, cx - 2, cy - 2, 5, 5);
            }
        }
        if(i == a->kurzor && !a->kesz) {
            for(int s = 0; s < 4; s++) {
                int kx = x + (s & 1 ? CSEMPE - 1 : 0), ky = y + (s & 2 ? CSEMPE - 1 : 0);
                canvas_draw_line(c, kx, ky, kx + (s & 1 ? -2 : 2), ky);
                canvas_draw_line(c, kx, ky, kx, ky + (s & 2 ? -2 : 2));
            }
        }
    }
    char s[16];
    canvas_set_font(c, FontSecondary);
    canvas_draw_line(c, 108, 0, 108, 63);
    snprintf(s, sizeof(s), "#%u", a->szint + 1);
    canvas_draw_str_aligned(c, 118, 14, AlignCenter, AlignBottom, s);
    snprintf(s, sizeof(s), "%u", a->lepes);
    canvas_draw_str_aligned(c, 118, 36, AlignCenter, AlignBottom, s);
    uint32_t mp = a->ido / 1000;
    snprintf(s, sizeof(s), "%lu:%02lu", (unsigned long)(mp / 60), (unsigned long)(mp % 60));
    canvas_draw_str_aligned(c, 118, 53, AlignCenter, AlignBottom, s);
    if(a->kesz) {
        canvas_set_color(c, ColorWhite);
        canvas_draw_box(c, 8, 22, 92, 20);
        canvas_set_color(c, ColorBlack);
        canvas_draw_rframe(c, 8, 22, 92, 20, 3);
        canvas_set_font(c, FontPrimary);
        canvas_draw_str_aligned(c, 54, 32, AlignCenter, AlignBottom, "Minden gep el!");
        canvas_set_font(c, FontSecondary);
        canvas_draw_str_aligned(c, 54, 40, AlignCenter, AlignBottom, "OK: kovetkezo");
    }
    furi_mutex_release(a->zar);
}

static void bevitel(InputEvent* e, void* ctx) {
    App* a = ctx;
    furi_message_queue_put(a->sor, e, FuriWaitForever);
}

int32_t kabelrendezo_app(void* p) {
    UNUSED(p);
    App* a = malloc(sizeof(App));
    memset(a, 0, sizeof(App));
    fajl(a, false);
    a->sor = furi_message_queue_alloc(8, sizeof(InputEvent));
    a->zar = furi_mutex_alloc(FuriMutexTypeNormal);
    a->ert = furi_record_open(RECORD_NOTIFICATION);
    palya(a);
    a->vp = view_port_alloc();
    view_port_draw_callback_set(a->vp, rajz, a);
    view_port_input_callback_set(a->vp, bevitel, a);
    Gui* gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(gui, a->vp, GuiLayerFullscreen);

    bool fut = true;
    while(fut) {
        InputEvent e;
        FuriStatus st = furi_message_queue_get(a->sor, &e, 500);
        furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
        if(!a->kesz) a->ido = furi_get_tick() - a->kezdet;
        if(st == FuriStatusOk) {
            Kabel* k = &a->k;
            int x = a->kurzor % k->sz, y = a->kurzor / k->sz;
            if(e.key == InputKeyBack && e.type == InputTypeShort) fut = false;
            if(e.key == InputKeyBack && e.type == InputTypeLong && a->szint > 0) {
                a->szint--;
                fajl(a, true);
                palya(a);
            } else if(a->kesz) {
                if(e.key == InputKeyOk && e.type == InputTypeShort) palya(a);
            } else if(e.type == InputTypePress || e.type == InputTypeRepeat) {
                if(e.key == InputKeyLeft) x = (x + k->sz - 1) % k->sz;
                if(e.key == InputKeyRight) x = (x + 1) % k->sz;
                if(e.key == InputKeyUp) y = (y + k->m - 1) % k->m;
                if(e.key == InputKeyDown) y = (y + 1) % k->m;
                a->kurzor = y * k->sz + x;
                if(e.key == InputKeyOk && e.type == InputTypePress) {
                    k->mezo[a->kurzor] = kabel_forgat(k->mezo[a->kurzor]);
                    a->lepes++;
                    if(kabel_aram(k)) {
                        a->kesz = true;
                        a->szint++;
                        fajl(a, true);
                        notification_message(a->ert, &sequence_success);
                    }
                }
            }
        }
        furi_mutex_release(a->zar);
        view_port_update(a->vp);
    }

    gui_remove_view_port(gui, a->vp);
    furi_record_close(RECORD_GUI);
    furi_record_close(RECORD_NOTIFICATION);
    view_port_free(a->vp);
    furi_message_queue_free(a->sor);
    furi_mutex_free(a->zar);
    free(a);
    return 0;
}
