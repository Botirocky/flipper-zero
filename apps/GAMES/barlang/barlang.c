#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <input/input.h>
#include <notification/notification_messages.h>
#include <storage/storage.h>
#include <stdio.h>
#include <string.h>

#define FAJL   APP_DATA_PATH("rekord.bin")
#define HAJO_X 24

typedef enum {
    AllCim,
    AllRepul,
    AllVege,
} Allapot;

typedef struct {
    FuriMessageQueue* sor;
    ViewPort* vp;
    FuriMutex* zar;
    NotificationApp* ert;
    Allapot all;
    uint8_t felso[128];
    uint8_t also[128];
    uint8_t oszlop[128];
    uint8_t fej;
    float kozep;
    float irany;
    float y;
    float vy;
    bool emel;
    uint32_t tav;
    uint32_t rekord;
    bool uj_rekord;
    uint8_t kov_oszlop;
} App;

static uint8_t hely(const App* a, int x) {
    return (a->fej + x) % 128;
}

static void uj_szelet(App* a) {
    int res = MAX(44 - (int)(a->tav / 90), 20);
    a->irany += ((int)(furi_hal_random_get() % 101) - 50) / 160.0f;
    a->irany = CLAMP(a->irany, 1.1f, -1.1f);
    a->kozep += a->irany;
    float fel = res / 2.0f;
    if(a->kozep - fel < 9) {
        a->kozep = 9 + fel;
        a->irany = 0.4f;
    }
    if(a->kozep + fel > 62) {
        a->kozep = 62 - fel;
        a->irany = -0.4f;
    }
    uint8_t i = a->fej;
    a->felso[i] = (uint8_t)(a->kozep - fel);
    a->also[i] = (uint8_t)(a->kozep + fel);
    a->oszlop[i] = 0;
    if(a->kov_oszlop == 0) {
        a->kov_oszlop = 46 + furi_hal_random_get() % 40;
    } else if(--a->kov_oszlop < 3 && a->tav > 120) {
        int sav = res - 16;
        a->oszlop[i] = a->felso[i] + 3 + (a->tav / 7) % MAX(sav, 1);
    }
    a->fej = (a->fej + 1) % 128;
}

static void indit(App* a) {
    a->kozep = 34;
    a->irany = 0;
    a->tav = 0;
    a->fej = 0;
    a->kov_oszlop = 0;
    for(int i = 0; i < 128; i++) uj_szelet(a);
    a->y = 34;
    a->vy = -0.6f;
    a->emel = false;
    a->uj_rekord = false;
    a->all = AllRepul;
}

static void fajl(App* a, bool ir) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    File* f = storage_file_alloc(st);
    if(ir) {
        if(storage_file_open(f, FAJL, FSAM_WRITE, FSOM_CREATE_ALWAYS))
            storage_file_write(f, &a->rekord, sizeof(a->rekord));
    } else if(storage_file_open(f, FAJL, FSAM_READ, FSOM_OPEN_EXISTING)) {
        uint32_t r;
        if(storage_file_read(f, &r, sizeof(r)) == sizeof(r)) a->rekord = r;
    }
    storage_file_close(f);
    storage_file_free(f);
    furi_record_close(RECORD_STORAGE);
}

static bool utkozik(const App* a) {
    for(int dx = -2; dx <= 2; dx++) {
        uint8_t i = hely(a, HAJO_X + dx);
        int y = (int)a->y;
        if(y - 1 <= a->felso[i] || y + 1 >= a->also[i]) return true;
        if(a->oszlop[i] && y + 1 >= a->oszlop[i] && y - 1 <= a->oszlop[i] + 9) return true;
    }
    return false;
}

static void lep(App* a) {
    int sebesseg = a->tav > 1500 ? 3 : 2;
    for(int k = 0; k < sebesseg; k++) {
        a->tav++;
        uj_szelet(a);
    }
    a->vy += a->emel ? -0.075f : 0.045f;
    a->vy = CLAMP(a->vy, 1.4f, -1.4f);
    a->y += a->vy;
    if(utkozik(a)) {
        a->all = AllVege;
        if(a->tav / 10 > a->rekord) {
            a->rekord = a->tav / 10;
            a->uj_rekord = true;
            fajl(a, true);
        }
        notification_message(a->ert, &sequence_double_vibro);
        notification_message(a->ert, &sequence_blink_red_100);
    }
}

static void rajz(Canvas* c, void* ctx) {
    App* a = ctx;
    furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
    canvas_clear(c);
    char s[40];
    if(a->all == AllCim) {
        canvas_set_font(c, FontPrimary);
        canvas_draw_str_aligned(c, 64, 12, AlignCenter, AlignBottom, "Barlang");
        canvas_set_font(c, FontSecondary);
        canvas_draw_str_aligned(c, 64, 28, AlignCenter, AlignBottom, "OK nyomva: emelkedsz");
        canvas_draw_str_aligned(c, 64, 38, AlignCenter, AlignBottom, "elengedve: sullyedsz");
        snprintf(s, sizeof(s), "Rekord: %lu m", (unsigned long)a->rekord);
        canvas_draw_str_aligned(c, 64, 51, AlignCenter, AlignBottom, s);
        canvas_draw_str_aligned(c, 64, 63, AlignCenter, AlignBottom, "OK: indul");
        furi_mutex_release(a->zar);
        return;
    }
    for(int x = 0; x < 128; x++) {
        uint8_t i = hely(a, x);
        canvas_draw_line(c, x, 8, x, a->felso[i]);
        canvas_draw_line(c, x, a->also[i], x, 63);
        if(a->oszlop[i]) canvas_draw_line(c, x, a->oszlop[i], x, a->oszlop[i] + 9);
    }
    int y = (int)a->y;
    canvas_draw_box(c, HAJO_X - 2, y - 1, 4, 3);
    canvas_draw_dot(c, HAJO_X + 2, y);
    if(a->emel && a->all == AllRepul) canvas_draw_line(c, HAJO_X - 5, y + 2, HAJO_X - 3, y + 1);
    canvas_set_color(c, ColorWhite);
    canvas_draw_box(c, 0, 0, 128, 8);
    canvas_set_color(c, ColorBlack);
    canvas_set_font(c, FontSecondary);
    snprintf(s, sizeof(s), "%lu m", (unsigned long)(a->tav / 10));
    canvas_draw_str(c, 0, 7, s);
    snprintf(s, sizeof(s), "rekord %lu", (unsigned long)a->rekord);
    canvas_draw_str_aligned(c, 127, 7, AlignRight, AlignBottom, s);
    if(a->all == AllVege) {
        canvas_set_color(c, ColorWhite);
        canvas_draw_box(c, 14, 20, 100, 26);
        canvas_set_color(c, ColorBlack);
        canvas_draw_rframe(c, 14, 20, 100, 26, 3);
        canvas_set_font(c, FontPrimary);
        canvas_draw_str_aligned(
            c, 64, 32, AlignCenter, AlignBottom, a->uj_rekord ? "Uj rekord!" : "Falnak mentel");
        canvas_set_font(c, FontSecondary);
        canvas_draw_str_aligned(c, 64, 43, AlignCenter, AlignBottom, "OK: ujra");
    }
    furi_mutex_release(a->zar);
}

static void bevitel(InputEvent* e, void* ctx) {
    App* a = ctx;
    furi_message_queue_put(a->sor, e, FuriWaitForever);
}

int32_t barlang_app(void* p) {
    UNUSED(p);
    App* a = malloc(sizeof(App));
    memset(a, 0, sizeof(App));
    fajl(a, false);
    a->sor = furi_message_queue_alloc(8, sizeof(InputEvent));
    a->zar = furi_mutex_alloc(FuriMutexTypeNormal);
    a->ert = furi_record_open(RECORD_NOTIFICATION);
    a->vp = view_port_alloc();
    view_port_draw_callback_set(a->vp, rajz, a);
    view_port_input_callback_set(a->vp, bevitel, a);
    Gui* gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(gui, a->vp, GuiLayerFullscreen);

    bool fut = true;
    uint32_t kov = furi_get_tick();
    while(fut) {
        InputEvent e;
        uint32_t most = furi_get_tick();
        FuriStatus st = furi_message_queue_get(a->sor, &e, kov > most ? kov - most : 0);
        furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
        if(st == FuriStatusOk) {
            if(e.key == InputKeyBack && e.type == InputTypeShort) {
                if(a->all == AllCim)
                    fut = false;
                else
                    a->all = AllCim;
            } else if(e.key == InputKeyOk || e.key == InputKeyUp) {
                if(a->all == AllRepul) {
                    if(e.type == InputTypePress) a->emel = true;
                    if(e.type == InputTypeRelease) a->emel = false;
                } else if(e.type == InputTypeShort) {
                    indit(a);
                }
            }
        }
        if(furi_get_tick() >= kov) {
            kov = furi_get_tick() + 33;
            if(a->all == AllRepul) lep(a);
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
