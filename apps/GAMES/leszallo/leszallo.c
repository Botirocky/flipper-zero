#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <input/input.h>
#include <notification/notification_messages.h>
#include <storage/storage.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define FAJL       APP_DATA_PATH("rekord.bin")
#define HELY_DB    3
#define SZOG_LEPES 0.2618f
#define MAX_VX     5.0f
#define MAX_VY     9.0f

typedef enum {
    AllCim,
    AllRepul,
    AllLandolt,
    AllRobban,
    AllVege,
} Allapot;

typedef struct {
    uint8_t x0;
    uint8_t szel;
    uint8_t szorzo;
} Hely;

typedef struct {
    FuriMessageQueue* sor;
    ViewPort* vp;
    FuriMutex* zar;
    NotificationApp* ert;
    Allapot all;
    uint8_t talaj[128];
    Hely hely[HELY_DB];
    float x, y, vx, vy;
    int8_t doles;
    float uzemanyag;
    bool hajt;
    uint8_t szint;
    uint8_t elet;
    uint32_t pont;
    uint32_t rekord;
    uint32_t szerzett;
    uint32_t all_kezd;
    uint32_t elozo;
    bool uj_rekord;
} App;

static int veletlen(int tol, int ig) {
    return tol + (int)(furi_hal_random_get() % (uint32_t)(ig - tol + 1));
}

static void palya_keszit(App* a) {
    int pont[17];
    pont[0] = veletlen(40, 56);
    for(int i = 1; i < 17; i++) pont[i] = CLAMP(pont[i - 1] + veletlen(-9, 9), 60, 34);
    for(int x = 0; x < 128; x++) {
        int i = x / 8, t = x % 8;
        a->talaj[x] = (pont[i] * (8 - t) + pont[i + 1] * t) / 8;
    }
    static const uint8_t alap_szel[HELY_DB] = {17, 13, 10};
    uint8_t sorrend[HELY_DB] = {0, 1, 2};
    for(int i = HELY_DB - 1; i > 0; i--) {
        int j = veletlen(0, i);
        uint8_t t = sorrend[i];
        sorrend[i] = sorrend[j];
        sorrend[j] = t;
    }
    for(int k = 0; k < HELY_DB; k++) {
        Hely* h = &a->hely[k];
        h->szorzo = sorrend[k] + 1;
        h->szel = MAX(alap_szel[sorrend[k]] - MIN(a->szint, 4), 8);
        h->x0 = veletlen(k * 42 + 3, k * 42 + 40 - h->szel);
        uint8_t m = a->talaj[h->x0 + h->szel / 2];
        for(int x = h->x0; x < h->x0 + h->szel; x++) a->talaj[x] = m;
    }
}

static void hajo_indit(App* a) {
    a->x = veletlen(20, 108);
    a->y = 6;
    a->vx = veletlen(-6, 6);
    a->vy = 0;
    a->doles = 0;
    a->hajt = false;
    a->uzemanyag = MAX(100 - a->szint * 7, 55);
    a->all = AllRepul;
    a->elozo = furi_get_tick();
}

static void jatek_indit(App* a) {
    a->szint = 0;
    a->elet = 3;
    a->pont = 0;
    a->uj_rekord = false;
    palya_keszit(a);
    hajo_indit(a);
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

static void all_valt(App* a, Allapot uj) {
    a->all = uj;
    a->all_kezd = furi_get_tick();
    a->hajt = false;
}

static void erkezes(App* a) {
    int bal = (int)a->x - 4, jobb = (int)a->x + 4;
    const Hely* jo = NULL;
    for(int k = 0; k < HELY_DB; k++) {
        const Hely* h = &a->hely[k];
        if(bal >= h->x0 && jobb < h->x0 + h->szel) jo = h;
    }
    if(jo && a->doles == 0 && fabsf(a->vx) <= MAX_VX && a->vy <= MAX_VY) {
        a->szerzett = 50 * jo->szorzo + (uint32_t)a->uzemanyag;
        a->pont += a->szerzett;
        a->y = a->talaj[(int)a->x] - 4;
        notification_message(a->ert, &sequence_success);
        all_valt(a, AllLandolt);
    } else {
        a->elet--;
        notification_message(a->ert, &sequence_error);
        notification_message(a->ert, &sequence_double_vibro);
        all_valt(a, AllRobban);
    }
}

static void fizika(App* a, float dt) {
    float g = 6.0f + a->szint * 0.7f;
    float szog = a->doles * SZOG_LEPES;
    if(a->hajt && a->uzemanyag > 0) {
        a->vx += sinf(szog) * 17.0f * dt;
        a->vy -= cosf(szog) * 17.0f * dt;
        a->uzemanyag -= 11.0f * dt;
        if(a->uzemanyag < 0) a->uzemanyag = 0;
    }
    a->vy += g * dt;
    a->x += a->vx * dt;
    a->y += a->vy * dt;
    if(a->x < 5) {
        a->x = 5;
        a->vx = 0;
    }
    if(a->x > 122) {
        a->x = 122;
        a->vx = 0;
    }
    if(a->y < -12) {
        a->y = -12;
        a->vy = 0;
    }
    for(int dx = -4; dx <= 4; dx++) {
        if(a->y + 4 >= a->talaj[(int)a->x + dx]) {
            erkezes(a);
            return;
        }
    }
}

static void forgatott(Canvas* c, const App* a, float x1, float y1, float x2, float y2) {
    float szog = a->doles * SZOG_LEPES;
    float s = sinf(szog), k = cosf(szog);
    canvas_draw_line(
        c,
        lroundf(a->x + x1 * k - y1 * s),
        lroundf(a->y + x1 * s + y1 * k),
        lroundf(a->x + x2 * k - y2 * s),
        lroundf(a->y + x2 * s + y2 * k));
}

static void hajo_rajz(Canvas* c, const App* a) {
    if(a->y < -6) {
        canvas_draw_line(c, (int)a->x, 9, (int)a->x - 2, 12);
        canvas_draw_line(c, (int)a->x, 9, (int)a->x + 2, 12);
        return;
    }
    forgatott(c, a, -3, -1, -2, -4);
    forgatott(c, a, -2, -4, 2, -4);
    forgatott(c, a, 2, -4, 3, -1);
    forgatott(c, a, 3, -1, -3, -1);
    forgatott(c, a, -3, -1, -4, 3);
    forgatott(c, a, 3, -1, 4, 3);
    forgatott(c, a, -5, 3, -3, 3);
    forgatott(c, a, 3, 3, 5, 3);
    if(a->hajt && a->uzemanyag > 0 && a->all == AllRepul) {
        float h = 3 + furi_hal_random_get() % 4;
        forgatott(c, a, -1.5f, 0, 0, h);
        forgatott(c, a, 1.5f, 0, 0, h);
    }
}

static void rajz(Canvas* c, void* ctx) {
    App* a = ctx;
    furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
    canvas_clear(c);
    char s[40];
    if(a->all == AllCim) {
        canvas_set_font(c, FontPrimary);
        canvas_draw_str_aligned(c, 64, 11, AlignCenter, AlignBottom, "Leszallo");
        canvas_set_font(c, FontSecondary);
        canvas_draw_str(c, 0, 24, "Bal/jobb: doles");
        canvas_draw_str(c, 0, 34, "OK vagy fel: hajtomu");
        canvas_draw_str(c, 0, 44, "Lassan, fuggolegesen erkezz!");
        snprintf(s, sizeof(s), "Rekord: %lu    OK: indul", (unsigned long)a->rekord);
        canvas_draw_str(c, 0, 62, s);
        furi_mutex_release(a->zar);
        return;
    }
    for(int x = 1; x < 128; x++) canvas_draw_line(c, x - 1, a->talaj[x - 1], x, a->talaj[x]);
    canvas_set_font(c, FontSecondary);
    for(int k = 0; k < HELY_DB; k++) {
        const Hely* h = &a->hely[k];
        int y = a->talaj[h->x0];
        canvas_draw_box(c, h->x0, y, h->szel, 2);
        snprintf(s, sizeof(s), "x%u", h->szorzo);
        canvas_draw_str_aligned(
            c, h->x0 + h->szel / 2, y < 54 ? y + 4 : y - 10, AlignCenter, AlignTop, s);
    }
    canvas_draw_frame(c, 0, 0, 34, 5);
    canvas_draw_box(c, 1, 1, (int)(a->uzemanyag * 32 / 100), 3);
    bool vx_jo = fabsf(a->vx) <= MAX_VX, vy_jo = a->vy <= MAX_VY;
    for(int i = 0; i < 2; i++) {
        bool jo = i == 0 ? vx_jo : vy_jo;
        int x = 38 + i * 26;
        snprintf(s, sizeof(s), "%c%d", i == 0 ? 'H' : 'V', i == 0 ? (int)fabsf(a->vx) : (int)a->vy);
        if(!jo) {
            canvas_draw_box(c, x - 1, 0, canvas_string_width(c, s) + 2, 9);
            canvas_set_color(c, ColorWhite);
        }
        canvas_draw_str(c, x, 8, s);
        canvas_set_color(c, ColorBlack);
    }
    snprintf(s, sizeof(s), "%lu", (unsigned long)a->pont);
    canvas_draw_str_aligned(c, 127, 7, AlignRight, AlignBottom, s);
    for(int i = 0; i < a->elet; i++) canvas_draw_box(c, 124 - i * 5, 9, 3, 3);

    uint32_t eltelt = furi_get_tick() - a->all_kezd;
    if(a->all == AllRobban) {
        int r = eltelt / 60;
        for(int i = 0; i < 10; i++) {
            float szog = i * 0.628f;
            canvas_draw_line(
                c,
                lroundf(a->x + cosf(szog) * r * 0.5f),
                lroundf(a->y + sinf(szog) * r * 0.5f),
                lroundf(a->x + cosf(szog) * r),
                lroundf(a->y + sinf(szog) * r));
        }
    } else {
        hajo_rajz(c, a);
    }
    if(a->all == AllLandolt || a->all == AllVege) {
        canvas_set_color(c, ColorWhite);
        canvas_draw_box(c, 14, 16, 100, 26);
        canvas_set_color(c, ColorBlack);
        canvas_draw_rframe(c, 14, 16, 100, 26, 3);
        canvas_set_font(c, FontPrimary);
        if(a->all == AllLandolt) {
            snprintf(s, sizeof(s), "Leszallt! +%lu", (unsigned long)a->szerzett);
            canvas_draw_str_aligned(c, 64, 28, AlignCenter, AlignBottom, s);
            canvas_set_font(c, FontSecondary);
            canvas_draw_str_aligned(c, 64, 39, AlignCenter, AlignBottom, "OK: kovetkezo palya");
        } else {
            canvas_draw_str_aligned(
                c, 64, 28, AlignCenter, AlignBottom, a->uj_rekord ? "Uj rekord!" : "Vege a jateknak");
            canvas_set_font(c, FontSecondary);
            snprintf(s, sizeof(s), "%lu pont   OK: ujra", (unsigned long)a->pont);
            canvas_draw_str_aligned(c, 64, 39, AlignCenter, AlignBottom, s);
        }
    }
    furi_mutex_release(a->zar);
}

static void bevitel(InputEvent* e, void* ctx) {
    App* a = ctx;
    furi_message_queue_put(a->sor, e, FuriWaitForever);
}

int32_t leszallo_app(void* p) {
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
    while(fut) {
        InputEvent e;
        FuriStatus st = furi_message_queue_get(a->sor, &e, 33);
        furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
        if(st == FuriStatusOk) {
            bool ok = e.key == InputKeyOk && e.type == InputTypeShort;
            if(e.key == InputKeyBack && e.type == InputTypeShort) {
                if(a->all == AllCim)
                    fut = false;
                else
                    a->all = AllCim;
            } else if(a->all == AllCim) {
                if(ok) jatek_indit(a);
            } else if(a->all == AllRepul) {
                if(e.key == InputKeyOk || e.key == InputKeyUp) {
                    if(e.type == InputTypePress) a->hajt = true;
                    if(e.type == InputTypeRelease) a->hajt = false;
                }
                if(e.type == InputTypePress || e.type == InputTypeRepeat) {
                    if(e.key == InputKeyLeft && a->doles > -6) a->doles--;
                    if(e.key == InputKeyRight && a->doles < 6) a->doles++;
                }
            } else if(a->all == AllLandolt && ok) {
                a->szint++;
                palya_keszit(a);
                hajo_indit(a);
            } else if(a->all == AllVege && ok) {
                jatek_indit(a);
            }
        }
        uint32_t most = furi_get_tick();
        if(a->all == AllRepul) {
            float dt = (most - a->elozo) / 1000.0f;
            fizika(a, MIN(dt, 0.1f));
        } else if(a->all == AllRobban && most - a->all_kezd > 1200) {
            if(a->elet == 0) {
                if(a->pont > a->rekord) {
                    a->rekord = a->pont;
                    a->uj_rekord = true;
                    fajl(a, true);
                }
                all_valt(a, AllVege);
            } else {
                hajo_indit(a);
            }
        }
        a->elozo = most;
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
