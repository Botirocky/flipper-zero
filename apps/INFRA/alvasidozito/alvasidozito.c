#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <gui/elements.h>
#include <input/input.h>
#include <dialogs/dialogs.h>
#include <notification/notification_messages.h>
#include <storage/storage.h>
#include <flipper_format/flipper_format.h>
#include <infrared.h>
#include <infrared_transmit.h>
#include <assets_icons.h>
#include <stdio.h>
#include <string.h>

#define MAX_JEL   48
#define NEV_HOSSZ 24
#define MAX_NYERS 1024

typedef enum {
    AllJelek,
    AllIdo,
    AllSzamol,
    AllKesz,
} Allapot;

typedef struct {
    FuriMessageQueue* sor;
    ViewPort* vp;
    FuriMutex* zar;
    NotificationApp* ert;
    Storage* st;
    FuriString* fajl;
    Allapot all;
    char nev[MAX_JEL][NEV_HOSSZ];
    uint8_t jel_db;
    uint8_t valasztott;
    uint16_t perc;
    uint32_t veg;
    bool nyers;
    InfraredMessage uzenet;
    uint32_t* idozites;
    uint32_t idozites_db;
    uint32_t frekvencia;
    float kitoltes;
    DateTime kuldve;
} App;

static void nevek_olvas(App* a) {
    FlipperFormat* ff = flipper_format_buffered_file_alloc(a->st);
    FuriString* s = furi_string_alloc();
    a->jel_db = 0;
    if(flipper_format_buffered_file_open_existing(ff, furi_string_get_cstr(a->fajl))) {
        while(a->jel_db < MAX_JEL && flipper_format_read_string(ff, "name", s))
            strlcpy(a->nev[a->jel_db++], furi_string_get_cstr(s), NEV_HOSSZ);
    }
    furi_string_free(s);
    flipper_format_free(ff);
}

static bool jel_olvas(App* a) {
    FlipperFormat* ff = flipper_format_buffered_file_alloc(a->st);
    FuriString* s = furi_string_alloc();
    bool jo = false;
    if(a->idozites) free(a->idozites);
    a->idozites = NULL;
    do {
        if(!flipper_format_buffered_file_open_existing(ff, furi_string_get_cstr(a->fajl))) break;
        bool megvan = true;
        for(int i = 0; i <= a->valasztott && megvan; i++)
            megvan = flipper_format_read_string(ff, "name", s);
        if(!megvan || !flipper_format_read_string(ff, "type", s)) break;
        if(furi_string_equal(s, "parsed")) {
            uint8_t cim[4], parancs[4];
            if(!flipper_format_read_string(ff, "protocol", s)) break;
            a->uzenet.protocol = infrared_get_protocol_by_name(furi_string_get_cstr(s));
            if(!infrared_is_protocol_valid(a->uzenet.protocol)) break;
            if(!flipper_format_read_hex(ff, "address", cim, 4)) break;
            if(!flipper_format_read_hex(ff, "command", parancs, 4)) break;
            memcpy(&a->uzenet.address, cim, 4);
            memcpy(&a->uzenet.command, parancs, 4);
            a->uzenet.repeat = false;
            a->nyers = false;
            jo = true;
        } else {
            uint32_t db = 0;
            if(!flipper_format_read_uint32(ff, "frequency", &a->frekvencia, 1)) break;
            if(!flipper_format_read_float(ff, "duty_cycle", &a->kitoltes, 1)) break;
            if(!flipper_format_get_value_count(ff, "data", &db) || db == 0 || db > MAX_NYERS) break;
            a->idozites = malloc(db * sizeof(uint32_t));
            if(!flipper_format_read_uint32(ff, "data", a->idozites, db)) break;
            a->idozites_db = db;
            a->nyers = true;
            jo = true;
        }
    } while(false);
    furi_string_free(s);
    flipper_format_free(ff);
    return jo;
}

static void kuld(App* a) {
    if(a->nyers)
        infrared_send_raw_ext(a->idozites, a->idozites_db, true, a->frekvencia, a->kitoltes);
    else
        infrared_send(&a->uzenet, 1);
    notification_message(a->ert, &sequence_blink_magenta_100);
}

static void fejlec(Canvas* c, const char* cim) {
    canvas_set_font(c, FontPrimary);
    canvas_draw_str(c, 0, 9, cim);
    canvas_draw_line(c, 0, 11, 127, 11);
    canvas_set_font(c, FontSecondary);
}

static void rajz(Canvas* c, void* ctx) {
    App* a = ctx;
    furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
    canvas_clear(c);
    char s[48];
    if(a->all == AllJelek) {
        fejlec(c, "Melyik gombot kuldjem?");
        if(!a->jel_db) canvas_draw_str(c, 0, 26, "Ebben a fajlban nincs jel.");
        int elso = a->valasztott >= 5 ? a->valasztott - 4 : 0;
        for(int i = 0; i < 5 && elso + i < a->jel_db; i++) {
            int y = 22 + i * 10;
            if(elso + i == a->valasztott) {
                canvas_draw_box(c, 0, y - 8, 124, 10);
                canvas_set_color(c, ColorWhite);
            }
            canvas_draw_str(c, 4, y, a->nev[elso + i]);
            canvas_set_color(c, ColorBlack);
        }
        if(a->jel_db > 5) elements_scrollbar_pos(c, 127, 13, 50, a->valasztott, a->jel_db);
    } else if(a->all == AllIdo) {
        fejlec(c, "Mennyi ido mulva?");
        snprintf(s, sizeof(s), "Gomb: %s", a->nev[a->valasztott]);
        canvas_draw_str(c, 0, 21, s);
        snprintf(s, sizeof(s), "%u", a->perc);
        canvas_set_font(c, FontBigNumbers);
        canvas_draw_str_aligned(c, 58, 39, AlignCenter, AlignBottom, s);
        int w = canvas_string_width(c, s);
        canvas_set_font(c, FontSecondary);
        canvas_draw_str(c, 60 + w / 2 + 2, 39, "perc");
        canvas_draw_str_aligned(c, 64, 50, AlignCenter, AlignBottom, "OK hosszan: proba-kuldes");
        elements_button_left(c, "-5");
        elements_button_center(c, "Indit");
        elements_button_right(c, "+5");
    } else if(a->all == AllSzamol) {
        fejlec(c, "Idozito fut");
        uint32_t most = furi_get_tick();
        uint32_t mp = a->veg > most ? (a->veg - most + 999) / 1000 : 0;
        if(mp >= 3600)
            snprintf(s, sizeof(s), "%lu:%02lu:%02lu", (unsigned long)(mp / 3600), (unsigned long)((mp / 60) % 60), (unsigned long)(mp % 60));
        else
            snprintf(s, sizeof(s), "%02lu:%02lu", (unsigned long)(mp / 60), (unsigned long)(mp % 60));
        canvas_set_font(c, FontBigNumbers);
        canvas_draw_str_aligned(c, 64, 32, AlignCenter, AlignBottom, s);
        canvas_set_font(c, FontSecondary);
        snprintf(s, sizeof(s), "Utana megy: %s", a->nev[a->valasztott]);
        canvas_draw_str_aligned(c, 64, 43, AlignCenter, AlignBottom, s);
        canvas_draw_str_aligned(c, 64, 53, AlignCenter, AlignBottom, "Iranyitsd a keszulekre!");
        canvas_draw_str_aligned(c, 64, 63, AlignCenter, AlignBottom, "Vissza: megse");
    } else {
        fejlec(c, "Elkuldve");
        snprintf(s, sizeof(s), "%s  %02d:%02d-kor", a->nev[a->valasztott], a->kuldve.hour, a->kuldve.minute);
        canvas_draw_str_aligned(c, 64, 30, AlignCenter, AlignBottom, s);
        canvas_draw_str_aligned(c, 64, 46, AlignCenter, AlignBottom, "Jo ejszakat!");
        canvas_draw_str_aligned(c, 64, 62, AlignCenter, AlignBottom, "OK: uj idozites   Vissza: kilep");
    }
    furi_mutex_release(a->zar);
}

static void bevitel(InputEvent* e, void* ctx) {
    App* a = ctx;
    furi_message_queue_put(a->sor, e, FuriWaitForever);
}

int32_t alvasidozito_app(void* p) {
    UNUSED(p);
    App* a = malloc(sizeof(App));
    memset(a, 0, sizeof(App));
    a->perc = 30;
    a->st = furi_record_open(RECORD_STORAGE);
    a->fajl = furi_string_alloc_set("/ext/infrared");
    DialogsApp* parbeszed = furi_record_open(RECORD_DIALOGS);
    DialogsFileBrowserOptions opciok;
    dialog_file_browser_set_basic_options(&opciok, ".ir", &I_ir_10px);
    opciok.base_path = "/ext/infrared";
    bool valasztott = dialog_file_browser_show(parbeszed, a->fajl, a->fajl, &opciok);
    furi_record_close(RECORD_DIALOGS);

    if(valasztott) {
        nevek_olvas(a);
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
            FuriStatus st = furi_message_queue_get(a->sor, &e, 200);
            furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
            if(st == FuriStatusOk) {
                bool rovid = e.type == InputTypeShort;
                bool nyom = e.type == InputTypePress || e.type == InputTypeRepeat;
                bool ok = e.key == InputKeyOk && rovid;
                bool vissza = e.key == InputKeyBack && rovid;
                if(a->all == AllJelek) {
                    if(vissza) fut = false;
                    if(nyom && a->jel_db) {
                        if(e.key == InputKeyUp)
                            a->valasztott = (a->valasztott + a->jel_db - 1) % a->jel_db;
                        if(e.key == InputKeyDown) a->valasztott = (a->valasztott + 1) % a->jel_db;
                    }
                    if(ok && a->jel_db) {
                        if(jel_olvas(a))
                            a->all = AllIdo;
                        else
                            notification_message(a->ert, &sequence_error);
                    }
                } else if(a->all == AllIdo) {
                    int lepes = e.type == InputTypeRepeat ? 15 : 5;
                    if(vissza) a->all = AllJelek;
                    if(nyom && e.key == InputKeyLeft) a->perc = a->perc > lepes ? a->perc - lepes : 1;
                    if(nyom && e.key == InputKeyRight)
                        a->perc = MIN((a->perc == 1 ? 0 : a->perc) + lepes, 600);
                    if(nyom && e.key == InputKeyUp && a->perc < 600) a->perc++;
                    if(nyom && e.key == InputKeyDown && a->perc > 1) a->perc--;
                    if(e.key == InputKeyOk && e.type == InputTypeLong) kuld(a);
                    if(ok) {
                        a->veg = furi_get_tick() + (uint32_t)a->perc * 60000u;
                        a->all = AllSzamol;
                    }
                } else if(a->all == AllSzamol) {
                    if(vissza) a->all = AllIdo;
                } else {
                    if(vissza) fut = false;
                    if(ok) a->all = AllIdo;
                }
            }
            if(a->all == AllSzamol && furi_get_tick() >= a->veg) {
                kuld(a);
                furi_hal_rtc_get_datetime(&a->kuldve);
                notification_message(a->ert, &sequence_single_vibro);
                a->all = AllKesz;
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
    }
    if(a->idozites) free(a->idozites);
    furi_string_free(a->fajl);
    furi_record_close(RECORD_STORAGE);
    free(a);
    return 0;
}
