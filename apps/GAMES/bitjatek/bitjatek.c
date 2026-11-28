#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <input/input.h>
#include <notification/notification_messages.h>
#include <storage/storage.h>
#include <stdio.h>
#include <string.h>

#define FAJL     APP_DATA_PATH("rekord.bin")
#define JATEKIDO 60000

typedef enum {
    AllMenu,
    AllJatek,
    AllVege,
} Allapot;

typedef enum {
    ModDecBin,
    ModHexBin,
    ModBinHex,
    ModDb,
} Mod;

typedef struct {
    FuriMessageQueue* sor;
    ViewPort* vp;
    FuriMutex* zar;
    NotificationApp* ert;
    Allapot all;
    uint8_t mod;
    uint8_t cel;
    uint8_t ertek;
    uint8_t kurzor;
    uint16_t pont;
    uint32_t veg;
    uint16_t rekord[ModDb];
    bool uj_rekord;
} App;

static const char* const mod_nev[ModDb] = {"Dec > Bin", "Hex > Bin", "Bin > Hex"};
static const uint8_t szegmens[16] = {0x3F, 0x06, 0x5B, 0x4F, 0x66, 0x6D, 0x7D, 0x07,
                                     0x7F, 0x6F, 0x77, 0x7C, 0x39, 0x5E, 0x79, 0x71};

static void hetszeg(Canvas* c, int x, int y, int w, int h, int t, uint8_t szam) {
    uint8_t s = szegmens[szam & 15];
    int ym = y + (h - t) / 2;
    if(s & 0x01) canvas_draw_box(c, x + t, y, w - 2 * t, t);
    if(s & 0x40) canvas_draw_box(c, x + t, ym, w - 2 * t, t);
    if(s & 0x08) canvas_draw_box(c, x + t, y + h - t, w - 2 * t, t);
    if(s & 0x20) canvas_draw_box(c, x, y + t, t, ym - y - t);
    if(s & 0x02) canvas_draw_box(c, x + w - t, y + t, t, ym - y - t);
    if(s & 0x10) canvas_draw_box(c, x, ym + t, t, y + h - t - ym - t);
    if(s & 0x04) canvas_draw_box(c, x + w - t, ym + t, t, y + h - t - ym - t);
}

static void bitsor(Canvas* c, int y, int h, uint8_t ertek, int kurzor) {
    canvas_set_font(c, FontSecondary);
    for(int i = 0; i < 8; i++) {
        int x = 6 + i * 14 + (i >= 4 ? 4 : 0);
        bool be = ertek & (0x80 >> i);
        if(be)
            canvas_draw_box(c, x, y, 12, h);
        else
            canvas_draw_frame(c, x, y, 12, h);
        canvas_set_color(c, be ? ColorWhite : ColorBlack);
        canvas_draw_str_aligned(c, x + 6, y + h / 2, AlignCenter, AlignCenter, be ? "1" : "0");
        canvas_set_color(c, ColorBlack);
        if(i == kurzor) canvas_draw_box(c, x + 1, y + h + 1, 10, 2);
    }
}

static void uj_feladat(App* a) {
    uint8_t regi = a->cel;
    do {
        a->cel = 1 + furi_hal_random_get() % 255;
    } while(a->cel == regi);
    a->ertek = 0;
}

static void rajz(Canvas* c, void* ctx) {
    App* a = ctx;
    furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
    canvas_clear(c);
    char s[32];
    if(a->all == AllMenu) {
        canvas_set_font(c, FontPrimary);
        canvas_draw_str(c, 0, 9, "Bitjatek");
        canvas_set_font(c, FontSecondary);
        canvas_draw_str_aligned(c, 127, 9, AlignRight, AlignBottom, "60 mp, rekord");
        canvas_draw_line(c, 0, 11, 127, 11);
        for(int i = 0; i < ModDb; i++) {
            int y = 25 + i * 12;
            if(i == a->mod) {
                canvas_draw_box(c, 0, y - 9, 128, 12);
                canvas_set_color(c, ColorWhite);
            }
            canvas_draw_str(c, 4, y, mod_nev[i]);
            snprintf(s, sizeof(s), "%u", a->rekord[i]);
            canvas_draw_str_aligned(c, 123, y, AlignRight, AlignBottom, s);
            canvas_set_color(c, ColorBlack);
        }
        canvas_draw_str(c, 0, 63, "Allitsd be ugyanazt a szamot!");
    } else if(a->all == AllJatek) {
        uint32_t most = furi_get_tick();
        uint32_t hatra = a->veg > most ? a->veg - most : 0;
        canvas_draw_frame(c, 0, 0, 102, 7);
        canvas_draw_box(c, 1, 1, hatra * 100 / JATEKIDO, 5);
        canvas_set_font(c, FontPrimary);
        snprintf(s, sizeof(s), "%u", a->pont);
        canvas_draw_str_aligned(c, 127, 8, AlignRight, AlignBottom, s);
        if(a->mod == ModBinHex) {
            bitsor(c, 11, 14, a->cel, -1);
            for(int i = 0; i < 2; i++) {
                int x = 44 + i * 24;
                hetszeg(c, x, 30, 16, 28, 3, i == 0 ? a->ertek >> 4 : a->ertek & 15);
                if(i == a->kurzor) canvas_draw_rframe(c, x - 4, 27, 24, 34, 3);
            }
        } else {
            if(a->mod == ModDecBin) {
                int jegy[3] = {a->cel / 100, (a->cel / 10) % 10, a->cel % 10};
                int db = a->cel >= 100 ? 3 : (a->cel >= 10 ? 2 : 1);
                int x = 64 - (db * 20 - 4) / 2;
                for(int i = 3 - db; i < 3; i++, x += 20) hetszeg(c, x, 11, 16, 28, 3, jegy[i]);
            } else {
                hetszeg(c, 44, 11, 16, 28, 3, a->cel >> 4);
                hetszeg(c, 68, 11, 16, 28, 3, a->cel & 15);
            }
            bitsor(c, 44, 15, a->ertek, a->kurzor);
        }
    } else {
        canvas_set_font(c, FontPrimary);
        canvas_draw_str_aligned(c, 64, 10, AlignCenter, AlignBottom, "Lejart az ido!");
        snprintf(s, sizeof(s), "%u", a->pont);
        canvas_set_font(c, FontBigNumbers);
        canvas_draw_str_aligned(c, 64, 34, AlignCenter, AlignBottom, s);
        canvas_set_font(c, FontSecondary);
        if(a->uj_rekord)
            strlcpy(s, "Uj rekord!", sizeof(s));
        else
            snprintf(s, sizeof(s), "Rekord: %u", a->rekord[a->mod]);
        canvas_draw_str_aligned(c, 64, 47, AlignCenter, AlignBottom, s);
        canvas_draw_str_aligned(c, 64, 62, AlignCenter, AlignBottom, "OK: ujra   Vissza: menu");
    }
    furi_mutex_release(a->zar);
}

static void bevitel(InputEvent* e, void* ctx) {
    App* a = ctx;
    furi_message_queue_put(a->sor, e, FuriWaitForever);
}

static void fajl(App* a, bool ir) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    File* f = storage_file_alloc(st);
    if(ir) {
        if(storage_file_open(f, FAJL, FSAM_WRITE, FSOM_CREATE_ALWAYS))
            storage_file_write(f, a->rekord, sizeof(a->rekord));
    } else if(storage_file_open(f, FAJL, FSAM_READ, FSOM_OPEN_EXISTING)) {
        uint16_t r[ModDb];
        if(storage_file_read(f, r, sizeof(r)) == sizeof(r)) memcpy(a->rekord, r, sizeof(r));
    }
    storage_file_close(f);
    storage_file_free(f);
    furi_record_close(RECORD_STORAGE);
}

static void indit(App* a) {
    a->pont = 0;
    a->kurzor = 0;
    a->uj_rekord = false;
    a->veg = furi_get_tick() + JATEKIDO;
    a->all = AllJatek;
    uj_feladat(a);
}

int32_t bitjatek_app(void* p) {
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
        FuriStatus st = furi_message_queue_get(a->sor, &e, 100);
        furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
        if(a->all == AllJatek && furi_get_tick() >= a->veg) {
            a->all = AllVege;
            if(a->pont > a->rekord[a->mod]) {
                a->rekord[a->mod] = a->pont;
                a->uj_rekord = true;
                fajl(a, true);
                notification_message(a->ert, &sequence_success);
            } else {
                notification_message(a->ert, &sequence_double_vibro);
            }
        } else if(st == FuriStatusOk) {
            bool nyom = e.type == InputTypePress || e.type == InputTypeRepeat;
            bool vissza = e.key == InputKeyBack && e.type == InputTypeShort;
            if(a->all == AllMenu) {
                if(vissza) fut = false;
                if(nyom && e.key == InputKeyUp) a->mod = (a->mod + ModDb - 1) % ModDb;
                if(nyom && e.key == InputKeyDown) a->mod = (a->mod + 1) % ModDb;
                if(e.key == InputKeyOk && e.type == InputTypeShort) indit(a);
            } else if(a->all == AllVege) {
                if(vissza) a->all = AllMenu;
                if(e.key == InputKeyOk && e.type == InputTypeShort) indit(a);
            } else if(vissza) {
                a->all = AllMenu;
            } else if(nyom) {
                if(a->mod == ModBinHex) {
                    if(e.key == InputKeyLeft || e.key == InputKeyRight) a->kurzor ^= 1;
                    int lepes = e.key == InputKeyUp ? 1 : (e.key == InputKeyDown ? 15 : 0);
                    if(lepes) {
                        uint8_t felso = a->ertek >> 4, also = a->ertek & 15;
                        if(a->kurzor == 0)
                            felso = (felso + lepes) & 15;
                        else
                            also = (also + lepes) & 15;
                        a->ertek = (felso << 4) | also;
                    }
                } else {
                    if(e.key == InputKeyLeft) a->kurzor = (a->kurzor + 7) % 8;
                    if(e.key == InputKeyRight) a->kurzor = (a->kurzor + 1) % 8;
                    if(e.key == InputKeyUp || e.key == InputKeyDown || e.key == InputKeyOk)
                        a->ertek ^= 0x80 >> a->kurzor;
                }
                if(a->ertek == a->cel) {
                    a->pont++;
                    notification_message(a->ert, &sequence_blink_green_100);
                    notification_message(a->ert, &sequence_single_vibro);
                    uj_feladat(a);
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
