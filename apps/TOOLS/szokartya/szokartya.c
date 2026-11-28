#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <gui/elements.h>
#include <input/input.h>
#include <storage/storage.h>
#include <stdio.h>
#include <string.h>

#include "leitner.h"

#define MAPPA_ADAT  STORAGE_APP_DATA_PATH_PREFIX
#define MAPPA_BEEP  STORAGE_APP_ASSETS_PATH_PREFIX
#define MAX_PAKLI   16
#define MAX_KARTYA  250
#define MAX_FAJL    16384
#define NEV_HOSSZ   32

typedef enum {
    AllPaklik,
    AllInfo,
    AllKerdes,
    AllValasz,
    AllVege,
} Allapot;

typedef struct {
    FuriMessageQueue* sor;
    ViewPort* vp;
    FuriMutex* zar;
    Storage* st;
    Allapot all;
    char pakli[MAX_PAKLI][NEV_HOSSZ];
    bool beepitett[MAX_PAKLI];
    uint8_t pakli_db;
    uint8_t valasztott;
    char* szoveg;
    uint16_t kerdes[MAX_KARTYA];
    uint16_t valasz[MAX_KARTYA];
    uint8_t doboz[MAX_KARTYA];
    uint16_t kartya_db;
    uint16_t kor;
    uint16_t sorrend[MAX_KARTYA];
    uint16_t sor_db;
    uint16_t sor_hely;
    uint16_t tudta;
    bool forditva;
} App;

static void utvonal(const App* a, char* ki, size_t n, bool allas) {
    snprintf(
        ki,
        n,
        "%s/%s.%s",
        !allas && a->beepitett[a->valasztott] ? MAPPA_BEEP : MAPPA_ADAT,
        a->pakli[a->valasztott],
        allas ? "all" : "txt");
}

static void paklik_keres(App* a) {
    File* d = storage_file_alloc(a->st);
    a->pakli_db = 0;
    for(int forras = 0; forras < 2; forras++) {
        if(storage_dir_open(d, forras == 0 ? MAPPA_ADAT : MAPPA_BEEP)) {
            FileInfo info;
            char nev[64];
            while(a->pakli_db < MAX_PAKLI && storage_dir_read(d, &info, nev, sizeof(nev))) {
                size_t h = strlen(nev);
                if(file_info_is_dir(&info) || h < 5 || h - 4 >= NEV_HOSSZ ||
                   strcmp(nev + h - 4, ".txt") != 0)
                    continue;
                nev[h - 4] = 0;
                a->beepitett[a->pakli_db] = forras == 1;
                strlcpy(a->pakli[a->pakli_db++], nev, NEV_HOSSZ);
            }
        }
        storage_dir_close(d);
    }
    storage_file_free(d);
}

static void allas_ment(App* a) {
    char ut[96];
    utvonal(a, ut, sizeof(ut), true);
    File* f = storage_file_alloc(a->st);
    if(storage_file_open(f, ut, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        storage_file_write(f, &a->kartya_db, sizeof(a->kartya_db));
        storage_file_write(f, &a->kor, sizeof(a->kor));
        storage_file_write(f, a->doboz, a->kartya_db);
    }
    storage_file_close(f);
    storage_file_free(f);
}

static bool pakli_tolt(App* a) {
    char ut[96];
    utvonal(a, ut, sizeof(ut), false);
    File* f = storage_file_alloc(a->st);
    a->kartya_db = 0;
    a->kor = 0;
    if(a->szoveg) free(a->szoveg);
    a->szoveg = NULL;
    if(storage_file_open(f, ut, FSAM_READ, FSOM_OPEN_EXISTING)) {
        size_t meret = MIN((size_t)storage_file_size(f), (size_t)MAX_FAJL);
        a->szoveg = malloc(meret + 1);
        meret = storage_file_read(f, a->szoveg, meret);
        a->szoveg[meret] = 0;
        char* s = a->szoveg;
        while(s && *s && a->kartya_db < MAX_KARTYA) {
            char* veg = strchr(s, '\n');
            if(veg) *veg = 0;
            size_t h = strlen(s);
            if(h && s[h - 1] == '\r') s[h - 1] = 0;
            char* elv = strchr(s, ';');
            if(!elv) elv = strchr(s, '\t');
            if(elv && elv != s && elv[1]) {
                *elv = 0;
                a->kerdes[a->kartya_db] = s - a->szoveg;
                a->valasz[a->kartya_db] = elv + 1 - a->szoveg;
                a->doboz[a->kartya_db] = 0;
                a->kartya_db++;
            }
            s = veg ? veg + 1 : NULL;
        }
    }
    storage_file_close(f);
    utvonal(a, ut, sizeof(ut), true);
    if(a->kartya_db && storage_file_open(f, ut, FSAM_READ, FSOM_OPEN_EXISTING)) {
        uint16_t db = 0, kor = 0;
        uint8_t doboz[MAX_KARTYA];
        if(storage_file_read(f, &db, sizeof(db)) == sizeof(db) && db == a->kartya_db &&
           storage_file_read(f, &kor, sizeof(kor)) == sizeof(kor) &&
           storage_file_read(f, doboz, db) == db) {
            a->kor = kor;
            for(int i = 0; i < db; i++) a->doboz[i] = MIN(doboz[i], LEITNER_DOBOZ - 1);
        }
    }
    storage_file_close(f);
    storage_file_free(f);
    return a->kartya_db > 0;
}

static uint16_t esedekes_db(const App* a) {
    uint16_t db = 0;
    for(int i = 0; i < a->kartya_db; i++) db += leitner_esedekes(a->doboz[i], a->kor);
    return db;
}

static void kor_indit(App* a) {
    a->sor_db = 0;
    for(int i = 0; i < a->kartya_db; i++)
        if(leitner_esedekes(a->doboz[i], a->kor)) a->sorrend[a->sor_db++] = i;
    for(int i = a->sor_db - 1; i > 0; i--) {
        int j = furi_hal_random_get() % (i + 1);
        uint16_t t = a->sorrend[i];
        a->sorrend[i] = a->sorrend[j];
        a->sorrend[j] = t;
    }
    a->sor_hely = 0;
    a->tudta = 0;
    a->all = AllKerdes;
}

static void kozepre(Canvas* c, int y, int magassag, const char* s) {
    elements_multiline_text_aligned(c, 64, y + magassag / 2, AlignCenter, AlignCenter, s);
}

static void tordel(Canvas* c, char* ki, size_t n, const char* be) {
    size_t hossz = 0, sor_kezd = 0, utolso_szokoz = 0;
    for(size_t i = 0; be[i] && hossz + 2 < n; i++) {
        ki[hossz++] = be[i];
        ki[hossz] = 0;
        if(be[i] == ' ') utolso_szokoz = hossz - 1;
        if(canvas_string_width(c, ki + sor_kezd) > 122) {
            if(utolso_szokoz > sor_kezd) {
                ki[utolso_szokoz] = '\n';
                sor_kezd = utolso_szokoz + 1;
            } else {
                ki[hossz] = ki[hossz - 1];
                ki[hossz - 1] = '\n';
                sor_kezd = hossz;
                hossz++;
                ki[hossz] = 0;
            }
        }
    }
}

static void rajz(Canvas* c, void* ctx) {
    App* a = ctx;
    furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
    canvas_clear(c);
    char s[160];
    if(a->all == AllPaklik) {
        canvas_set_font(c, FontPrimary);
        canvas_draw_str(c, 0, 9, "Szokartya");
        canvas_draw_line(c, 0, 11, 127, 11);
        canvas_set_font(c, FontSecondary);
        if(!a->pakli_db) {
            canvas_draw_str(c, 0, 24, "Nincs pakli. Tegyel .txt fajlt ide:");
            canvas_draw_str(c, 0, 36, "SD/apps_data/szokartya/");
            canvas_draw_str(c, 0, 50, "Soronkent: kerdes;valasz");
        }
        int elso = a->valasztott >= 5 ? a->valasztott - 4 : 0;
        for(int i = 0; i < 5 && elso + i < a->pakli_db; i++) {
            int y = 22 + i * 10;
            if(elso + i == a->valasztott) {
                canvas_draw_box(c, 0, y - 8, 128, 10);
                canvas_set_color(c, ColorWhite);
            }
            canvas_draw_str(c, 4, y, a->pakli[elso + i]);
            canvas_set_color(c, ColorBlack);
        }
    } else if(a->all == AllInfo) {
        canvas_set_font(c, FontPrimary);
        canvas_draw_str(c, 0, 9, a->pakli[a->valasztott]);
        canvas_draw_line(c, 0, 11, 127, 11);
        canvas_set_font(c, FontSecondary);
        snprintf(s, sizeof(s), "%u kartya, most esedekes: %u", a->kartya_db, esedekes_db(a));
        canvas_draw_str(c, 0, 22, s);
        int db[LEITNER_DOBOZ] = {0};
        for(int i = 0; i < a->kartya_db; i++) db[a->doboz[i]]++;
        for(int i = 0; i < LEITNER_DOBOZ; i++) {
            int m = a->kartya_db ? db[i] * 15 / a->kartya_db : 0;
            int x = 4 + i * 25;
            canvas_draw_frame(c, x, 25, 18, 17);
            canvas_draw_box(c, x, 41 - m, 18, m + 1);
            snprintf(s, sizeof(s), "%d", db[i]);
            canvas_draw_str_aligned(c, x + 9, 43, AlignCenter, AlignTop, s);
        }
        elements_button_center(c, "Indul");
        elements_button_right(c, a->forditva ? "B>A" : "A>B");
    } else if(a->all == AllKerdes || a->all == AllValasz) {
        int i = a->sorrend[a->sor_hely];
        const char* kerdes = a->szoveg + (a->forditva ? a->valasz[i] : a->kerdes[i]);
        const char* valasz = a->szoveg + (a->forditva ? a->kerdes[i] : a->valasz[i]);
        canvas_set_font(c, FontSecondary);
        snprintf(s, sizeof(s), "%u/%u", a->sor_hely + 1, a->sor_db);
        canvas_draw_str(c, 0, 8, s);
        for(int d = 0; d < LEITNER_DOBOZ; d++) {
            if(d <= a->doboz[i])
                canvas_draw_box(c, 104 + d * 5, 2, 4, 6);
            else
                canvas_draw_frame(c, 104 + d * 5, 2, 4, 6);
        }
        canvas_draw_line(c, 0, 10, 127, 10);
        if(a->all == AllKerdes) {
            canvas_set_font(c, FontPrimary);
            tordel(c, s, sizeof(s), kerdes);
            kozepre(c, 11, 40, s);
            elements_button_center(c, "Mutasd");
        } else {
            tordel(c, s, sizeof(s), kerdes);
            kozepre(c, 11, 14, s);
            canvas_draw_line(c, 20, 26, 107, 26);
            canvas_set_font(c, FontPrimary);
            tordel(c, s, sizeof(s), valasz);
            kozepre(c, 27, 24, s);
            elements_button_left(c, "Nem");
            elements_button_right(c, "Tudtam");
        }
    } else {
        canvas_set_font(c, FontPrimary);
        canvas_draw_str_aligned(c, 64, 12, AlignCenter, AlignBottom, "Kor vege");
        canvas_set_font(c, FontBigNumbers);
        snprintf(s, sizeof(s), "%u/%u", a->tudta, a->sor_db);
        canvas_draw_str_aligned(c, 64, 36, AlignCenter, AlignBottom, s);
        canvas_set_font(c, FontSecondary);
        canvas_draw_str_aligned(c, 64, 48, AlignCenter, AlignBottom, "ennyit tudtal");
        canvas_draw_str_aligned(c, 64, 62, AlignCenter, AlignBottom, "OK: kovetkezo kor");
    }
    furi_mutex_release(a->zar);
}

static void bevitel(InputEvent* e, void* ctx) {
    App* a = ctx;
    furi_message_queue_put(a->sor, e, FuriWaitForever);
}

static void valaszolt(App* a, bool tudta) {
    int i = a->sorrend[a->sor_hely];
    a->doboz[i] = leitner_lep(a->doboz[i], tudta);
    a->tudta += tudta;
    a->sor_hely++;
    if(a->sor_hely >= a->sor_db) {
        a->kor++;
        allas_ment(a);
        a->all = AllVege;
    } else {
        a->all = AllKerdes;
    }
}

int32_t szokartya_app(void* p) {
    UNUSED(p);
    App* a = malloc(sizeof(App));
    memset(a, 0, sizeof(App));
    a->st = furi_record_open(RECORD_STORAGE);
    paklik_keres(a);
    a->sor = furi_message_queue_alloc(8, sizeof(InputEvent));
    a->zar = furi_mutex_alloc(FuriMutexTypeNormal);
    a->vp = view_port_alloc();
    view_port_draw_callback_set(a->vp, rajz, a);
    view_port_input_callback_set(a->vp, bevitel, a);
    Gui* gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(gui, a->vp, GuiLayerFullscreen);

    bool fut = true;
    while(fut) {
        InputEvent e;
        if(furi_message_queue_get(a->sor, &e, FuriWaitForever) != FuriStatusOk) continue;
        furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
        bool rovid = e.type == InputTypeShort;
        bool nyom = e.type == InputTypePress || e.type == InputTypeRepeat;
        bool ok = e.key == InputKeyOk && rovid;
        bool vissza = e.key == InputKeyBack && rovid;
        switch(a->all) {
        case AllPaklik:
            if(vissza) fut = false;
            if(nyom && a->pakli_db) {
                if(e.key == InputKeyUp)
                    a->valasztott = (a->valasztott + a->pakli_db - 1) % a->pakli_db;
                if(e.key == InputKeyDown) a->valasztott = (a->valasztott + 1) % a->pakli_db;
            }
            if(ok && a->pakli_db && pakli_tolt(a)) a->all = AllInfo;
            break;
        case AllInfo:
            if(vissza) a->all = AllPaklik;
            if(e.key == InputKeyRight && rovid) a->forditva = !a->forditva;
            if(ok) {
                while(!esedekes_db(a)) a->kor++;
                kor_indit(a);
            }
            break;
        case AllKerdes:
            if(vissza) a->all = AllInfo;
            if(ok) a->all = AllValasz;
            break;
        case AllValasz:
            if(vissza) a->all = AllInfo;
            if(e.key == InputKeyRight && rovid) valaszolt(a, true);
            if(e.key == InputKeyLeft && rovid) valaszolt(a, false);
            break;
        case AllVege:
            if(vissza) a->all = AllInfo;
            if(ok) {
                while(!esedekes_db(a)) a->kor++;
                kor_indit(a);
            }
            break;
        }
        furi_mutex_release(a->zar);
        view_port_update(a->vp);
    }

    gui_remove_view_port(gui, a->vp);
    furi_record_close(RECORD_GUI);
    view_port_free(a->vp);
    furi_message_queue_free(a->sor);
    furi_mutex_free(a->zar);
    if(a->szoveg) free(a->szoveg);
    furi_record_close(RECORD_STORAGE);
    free(a);
    return 0;
}
