#include <furi.h>
#include <gui/gui.h>
#include <input/input.h>
#include <storage/storage.h>
#include <stdio.h>
#include <string.h>

#include "alhalo_mag.h"

#define FAJL APP_DATA_PATH("utolso.bin")

typedef struct {
    FuriMessageQueue* sor;
    ViewPort* vp;
    FuriMutex* zar;
    uint8_t ip[4];
    uint8_t elotag;
    uint8_t mezo;
    uint8_t lap;
} App;

static uint32_t ip32(const App* a) {
    return ((uint32_t)a->ip[0] << 24) | ((uint32_t)a->ip[1] << 16) | ((uint32_t)a->ip[2] << 8) |
           a->ip[3];
}

static void cim(char* ki, size_t n, uint32_t ip) {
    snprintf(
        ki,
        n,
        "%u.%u.%u.%u",
        (unsigned)(ip >> 24),
        (unsigned)((ip >> 16) & 0xFF),
        (unsigned)((ip >> 8) & 0xFF),
        (unsigned)(ip & 0xFF));
}

static void sor_rajz(Canvas* c, int y, const char* nev, const char* ertek) {
    canvas_draw_str(c, 0, y, nev);
    canvas_draw_str_aligned(c, 127, y, AlignRight, AlignBottom, ertek);
}

static void rajz(Canvas* c, void* ctx) {
    App* a = ctx;
    furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
    canvas_clear(c);
    char s[40];
    Alhalo h;
    uint32_t ip = ip32(a);
    alhalo_szamol(ip, a->elotag, &h);

    canvas_set_font(c, FontPrimary);
    for(int i = 0; i < 5; i++) {
        int x = i < 4 ? 2 + i * 25 : 104;
        int w = i < 4 ? 21 : 22;
        if(i < 4)
            snprintf(s, sizeof(s), "%u", a->ip[i]);
        else
            snprintf(s, sizeof(s), "/%u", a->elotag);
        if(i == a->mezo) {
            canvas_draw_rbox(c, x - 1, 0, w + 2, 13, 2);
            canvas_set_color(c, ColorWhite);
        }
        canvas_draw_str_aligned(c, x + w / 2, 10, AlignCenter, AlignBottom, s);
        canvas_set_color(c, ColorBlack);
        if(i < 3) canvas_draw_box(c, x + w + 1, 8, 2, 2);
    }
    canvas_draw_line(c, 0, 14, 127, 14);
    canvas_set_font(c, FontSecondary);

    if(a->lap == 0) {
        cim(s, sizeof(s), h.halozat);
        sor_rajz(c, 24, "Halozat", s);
        cim(s, sizeof(s), h.szoro);
        sor_rajz(c, 34, "Szorasi cim", s);
        cim(s, sizeof(s), h.elso);
        sor_rajz(c, 44, "Elso gep", s);
        cim(s, sizeof(s), h.utolso);
        sor_rajz(c, 54, "Utolso gep", s);
        snprintf(s, sizeof(s), "%lu", (unsigned long)h.gepek);
        sor_rajz(c, 64, "Gepek szama", s);
    } else {
        cim(s, sizeof(s), h.maszk);
        sor_rajz(c, 24, "Maszk", s);
        cim(s, sizeof(s), ~h.maszk);
        sor_rajz(c, 34, "Wildcard", s);
        snprintf(s, sizeof(s), "%s, %c osztaly", alhalo_tipus(ip), alhalo_osztaly(ip));
        sor_rajz(c, 44, "Tipus", s);
        snprintf(s, sizeof(s), "%08lX", (unsigned long)ip);
        sor_rajz(c, 54, "Hexa", s);
        for(int i = 0; i < 32; i++) {
            int x = 8 + i * 3 + (i / 8) * 5;
            if(i < a->elotag)
                canvas_draw_box(c, x, 57, 2, 7);
            else
                canvas_draw_dot(c, x, 63);
        }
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
    uint8_t adat[5];
    if(ir) {
        memcpy(adat, a->ip, 4);
        adat[4] = a->elotag;
        if(storage_file_open(f, FAJL, FSAM_WRITE, FSOM_CREATE_ALWAYS))
            storage_file_write(f, adat, sizeof(adat));
    } else if(storage_file_open(f, FAJL, FSAM_READ, FSOM_OPEN_EXISTING)) {
        if(storage_file_read(f, adat, sizeof(adat)) == sizeof(adat) && adat[4] <= 32) {
            memcpy(a->ip, adat, 4);
            a->elotag = adat[4];
        }
    }
    storage_file_close(f);
    storage_file_free(f);
    furi_record_close(RECORD_STORAGE);
}

int32_t alhalo_app(void* p) {
    UNUSED(p);
    App* a = malloc(sizeof(App));
    memset(a, 0, sizeof(App));
    a->ip[0] = 192;
    a->ip[1] = 168;
    a->ip[2] = 1;
    a->ip[3] = 10;
    a->elotag = 24;
    a->mezo = 4;
    fajl(a, false);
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
        if(e.key == InputKeyBack && e.type == InputTypeShort) fut = false;
        if(e.key == InputKeyOk && e.type == InputTypeShort) a->lap ^= 1;
        if(e.type == InputTypePress || e.type == InputTypeRepeat) {
            int lepes = e.key == InputKeyUp ? 1 : (e.key == InputKeyDown ? -1 : 0);
            if(e.key == InputKeyLeft) a->mezo = (a->mezo + 4) % 5;
            if(e.key == InputKeyRight) a->mezo = (a->mezo + 1) % 5;
            if(lepes && a->mezo == 4) {
                a->elotag = (a->elotag + 33 + lepes) % 33;
            } else if(lepes) {
                if(e.type == InputTypeRepeat) lepes *= 10;
                a->ip[a->mezo] = (uint8_t)((a->ip[a->mezo] + 256 + lepes) % 256);
            }
        }
        furi_mutex_release(a->zar);
        view_port_update(a->vp);
    }

    fajl(a, true);
    gui_remove_view_port(gui, a->vp);
    furi_record_close(RECORD_GUI);
    view_port_free(a->vp);
    furi_message_queue_free(a->sor);
    furi_mutex_free(a->zar);
    free(a);
    return 0;
}
