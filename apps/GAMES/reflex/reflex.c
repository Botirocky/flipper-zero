#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <input/input.h>
#include <notification/notification_messages.h>
#include <storage/storage.h>
#include <stdio.h>
#include <string.h>

#define FAJL    APP_DATA_PATH("rekord.bin")
#define KOROK   5
#define GYOZELEM 5

typedef enum {
    AllMenu,
    AllVar,
    AllJel,
    AllEredmeny,
    AllVege,
} Allapot;

typedef struct {
    InputEvent e;
    uint32_t tick;
} Esemeny;

typedef struct {
    FuriMessageQueue* sor;
    ViewPort* vp;
    FuriMutex* zar;
    NotificationApp* ert;
    Allapot all;
    uint8_t mod;
    uint8_t kor;
    uint16_t ido[KOROK];
    uint8_t pont[2];
    uint32_t hatarido;
    uint32_t jel_tick;
    char uzenet[24];
    char alsor[32];
    uint16_t rekord;
    bool uj_rekord;
} App;

static uint16_t atlag(const App* a) {
    uint32_t ossz = 0;
    for(int i = 0; i < KOROK; i++) ossz += a->ido[i];
    return ossz / KOROK;
}

static void rajz(Canvas* c, void* ctx) {
    App* a = ctx;
    furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
    canvas_clear(c);
    char s[40];
    if(a->all == AllMenu) {
        canvas_set_font(c, FontPrimary);
        canvas_draw_str(c, 0, 9, "Reflex");
        canvas_draw_line(c, 0, 11, 127, 11);
        canvas_set_font(c, FontSecondary);
        static const char* const elem[] = {"Egyeni: 5 kor atlaga", "Parbaj: bal vs jobb gomb"};
        for(int i = 0; i < 2; i++) {
            int y = 25 + i * 12;
            if(i == a->mod) {
                canvas_draw_box(c, 0, y - 9, 128, 12);
                canvas_set_color(c, ColorWhite);
            }
            canvas_draw_str(c, 4, y, elem[i]);
            canvas_set_color(c, ColorBlack);
        }
        if(a->rekord)
            snprintf(s, sizeof(s), "Rekord: %u ms", a->rekord);
        else
            strlcpy(s, "Meg nincs rekord", sizeof(s));
        canvas_draw_str(c, 0, 63, s);
    } else if(a->all == AllJel) {
        canvas_draw_box(c, 0, 0, 128, 64);
        canvas_set_color(c, ColorWhite);
        canvas_set_font(c, FontPrimary);
        canvas_draw_str_aligned(c, 64, 32, AlignCenter, AlignCenter, "MOST!");
        canvas_set_color(c, ColorBlack);
    } else if(a->all == AllVege) {
        canvas_set_font(c, FontPrimary);
        if(a->mod == 0) {
            canvas_draw_str_aligned(c, 64, 10, AlignCenter, AlignBottom, "Atlagod");
            snprintf(s, sizeof(s), "%u", atlag(a));
            canvas_set_font(c, FontBigNumbers);
            canvas_draw_str_aligned(c, 58, 34, AlignCenter, AlignBottom, s);
            canvas_set_font(c, FontSecondary);
            canvas_draw_str(c, 60 + canvas_string_width(c, s) + 12, 34, "ms");
            if(a->uj_rekord)
                strlcpy(s, "Uj rekord!", sizeof(s));
            else
                snprintf(s, sizeof(s), "Rekord: %u ms", a->rekord);
            canvas_draw_str_aligned(c, 64, 47, AlignCenter, AlignBottom, s);
        } else {
            canvas_draw_str_aligned(
                c,
                64,
                14,
                AlignCenter,
                AlignBottom,
                a->pont[0] > a->pont[1] ? "A BAL jatekos nyert!" : "A JOBB jatekos nyert!");
            snprintf(s, sizeof(s), "%u : %u", a->pont[0], a->pont[1]);
            canvas_set_font(c, FontBigNumbers);
            canvas_draw_str_aligned(c, 64, 40, AlignCenter, AlignBottom, s);
        }
        canvas_set_font(c, FontSecondary);
        canvas_draw_str_aligned(c, 64, 62, AlignCenter, AlignBottom, "OK: ujra   Vissza: menu");
    } else {
        canvas_set_font(c, FontSecondary);
        if(a->mod == 0)
            snprintf(
                s,
                sizeof(s),
                "%u/%u. kor",
                a->all == AllVar ? a->kor + 1 : MAX(a->kor, 1),
                KOROK);
        else
            snprintf(s, sizeof(s), "Bal %u : %u Jobb", a->pont[0], a->pont[1]);
        canvas_draw_str_aligned(c, 64, 9, AlignCenter, AlignBottom, s);
        canvas_set_font(c, FontPrimary);
        canvas_draw_str_aligned(
            c, 64, 30, AlignCenter, AlignCenter, a->all == AllVar ? "Varj..." : a->uzenet);
        canvas_set_font(c, FontSecondary);
        if(a->all == AllVar)
            canvas_draw_str_aligned(
                c,
                64,
                54,
                AlignCenter,
                AlignBottom,
                a->mod == 0 ? "Nyomd az OK-t, ha elsotetul!" : "BAL / JOBB gomb, ha elsotetul!");
        else
            canvas_draw_str_aligned(c, 64, 54, AlignCenter, AlignBottom, a->alsor);
    }
    furi_mutex_release(a->zar);
}

static void bevitel(InputEvent* e, void* ctx) {
    App* a = ctx;
    Esemeny es = {.e = *e, .tick = furi_get_tick()};
    furi_message_queue_put(a->sor, &es, FuriWaitForever);
}

static void fajl(App* a, bool ir) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    File* f = storage_file_alloc(st);
    if(ir) {
        if(storage_file_open(f, FAJL, FSAM_WRITE, FSOM_CREATE_ALWAYS))
            storage_file_write(f, &a->rekord, sizeof(a->rekord));
    } else if(storage_file_open(f, FAJL, FSAM_READ, FSOM_OPEN_EXISTING)) {
        uint16_t r;
        if(storage_file_read(f, &r, sizeof(r)) == sizeof(r)) a->rekord = r;
    }
    storage_file_close(f);
    storage_file_free(f);
    furi_record_close(RECORD_STORAGE);
}

static void kor_indit(App* a) {
    a->all = AllVar;
    a->hatarido = furi_get_tick() + 1500 + furi_hal_random_get() % 3000;
}

static void eredmeny(App* a, const char* uzenet, const char* alsor) {
    strlcpy(a->uzenet, uzenet, sizeof(a->uzenet));
    strlcpy(a->alsor, alsor, sizeof(a->alsor));
    notification_message(a->ert, &sequence_reset_rgb);
    a->all = AllEredmeny;
    a->hatarido = furi_get_tick() + 1500;
}

static void jatek_indit(App* a) {
    a->kor = 0;
    a->pont[0] = a->pont[1] = 0;
    a->uj_rekord = false;
    kor_indit(a);
}

static void gomb(App* a, const Esemeny* es) {
    char s[24];
    int jatekos = es->e.key == InputKeyLeft ? 0 : (es->e.key == InputKeyRight ? 1 : -1);
    bool ervenyes = a->mod == 0 ? es->e.key == InputKeyOk : jatekos >= 0;
    if(!ervenyes) return;
    if(a->all == AllVar) {
        if(a->mod == 0) {
            eredmeny(a, "Tul koran!", "Ez a kor ujra indul");
        } else {
            a->pont[1 - jatekos]++;
            eredmeny(
                a, jatekos == 0 ? "Bal tul koran!" : "Jobb tul koran!", "A pont az ellenfele");
        }
        notification_message(a->ert, &sequence_blink_red_100);
    } else if(a->all == AllJel) {
        uint32_t ms = es->tick - a->jel_tick;
        snprintf(s, sizeof(s), "%lu ms", (unsigned long)ms);
        if(a->mod == 0) {
            a->ido[a->kor++] = MIN(ms, 9999u);
            eredmeny(a, s, ms < 200 ? "Villamgyors!" : (ms < 300 ? "Szep!" : "Megy ez jobban is"));
        } else {
            a->pont[jatekos]++;
            eredmeny(a, jatekos == 0 ? "Bal a gyorsabb!" : "Jobb a gyorsabb!", s);
        }
    }
}

int32_t reflex_app(void* p) {
    UNUSED(p);
    App* a = malloc(sizeof(App));
    memset(a, 0, sizeof(App));
    fajl(a, false);
    a->sor = furi_message_queue_alloc(8, sizeof(Esemeny));
    a->zar = furi_mutex_alloc(FuriMutexTypeNormal);
    a->ert = furi_record_open(RECORD_NOTIFICATION);
    a->vp = view_port_alloc();
    view_port_draw_callback_set(a->vp, rajz, a);
    view_port_input_callback_set(a->vp, bevitel, a);
    Gui* gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(gui, a->vp, GuiLayerFullscreen);

    bool fut = true;
    while(fut) {
        Esemeny es;
        uint32_t ido = FuriWaitForever;
        if(a->all == AllVar || a->all == AllJel || a->all == AllEredmeny) {
            uint32_t most = furi_get_tick();
            ido = a->hatarido > most ? a->hatarido - most : 0;
        }
        FuriStatus st = furi_message_queue_get(a->sor, &es, ido);
        furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
        if(st == FuriStatusOk) {
            bool rovid = es.e.type == InputTypeShort;
            bool vissza = es.e.key == InputKeyBack && rovid;
            if(a->all == AllMenu) {
                if(vissza) fut = false;
                if(es.e.type == InputTypePress && (es.e.key == InputKeyUp || es.e.key == InputKeyDown))
                    a->mod ^= 1;
                if(es.e.key == InputKeyOk && rovid) jatek_indit(a);
            } else if(a->all == AllVege) {
                if(vissza) a->all = AllMenu;
                if(es.e.key == InputKeyOk && rovid) jatek_indit(a);
            } else if(vissza) {
                notification_message(a->ert, &sequence_reset_rgb);
                a->all = AllMenu;
            } else if(es.e.type == InputTypePress) {
                gomb(a, &es);
            }
        } else if(a->all == AllVar) {
            a->all = AllJel;
            a->jel_tick = furi_get_tick();
            a->hatarido = a->jel_tick + 3000;
            notification_message(a->ert, &sequence_set_only_green_255);
            notification_message(a->ert, &sequence_single_vibro);
        } else if(a->all == AllJel) {
            eredmeny(a, "Elaludtal?", "Ez a kor ujra indul");
        } else if(a->all == AllEredmeny) {
            bool vege = a->mod == 0 ? a->kor >= KOROK :
                                      (a->pont[0] >= GYOZELEM || a->pont[1] >= GYOZELEM);
            if(!vege) {
                kor_indit(a);
            } else {
                a->all = AllVege;
                if(a->mod == 0 && (a->rekord == 0 || atlag(a) < a->rekord)) {
                    a->rekord = atlag(a);
                    a->uj_rekord = true;
                    fajl(a, true);
                }
                notification_message(a->ert, &sequence_success);
            }
        }
        furi_mutex_release(a->zar);
        view_port_update(a->vp);
    }

    notification_message(a->ert, &sequence_reset_rgb);
    gui_remove_view_port(gui, a->vp);
    furi_record_close(RECORD_GUI);
    furi_record_close(RECORD_NOTIFICATION);
    view_port_free(a->vp);
    furi_message_queue_free(a->sor);
    furi_mutex_free(a->zar);
    free(a);
    return 0;
}
