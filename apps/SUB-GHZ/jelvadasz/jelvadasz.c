#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <input/input.h>
#include <notification/notification_messages.h>
#include <lib/subghz/devices/devices.h>
#include <lib/subghz/devices/cc1101_int/cc1101_int_interconnect.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define MINTA_DB 128
#define ALSO     (-100.0f)
#define FELSO    (-30.0f)

typedef struct {
    FuriMessageQueue* sor;
    ViewPort* vp;
    FuriMutex* zar;
    NotificationApp* ert;
    const SubGhzDevice* radio;
    uint32_t frek[12];
    uint8_t frek_db;
    uint8_t frek_i;
    float rssi;
    float csucs;
    int8_t kuszob;
    uint8_t minta[MINTA_DB];
    uint8_t minta_i;
    bool hang;
    bool hangszoro;
    uint8_t utem;
} App;

static const uint32_t jeloltek[] = {
    300000000, 315000000, 390000000, 418000000, 433075000, 433920000,
    434420000, 868350000, 868950000, 915000000,
};

static void hangol(App* a) {
    subghz_devices_idle(a->radio);
    subghz_devices_set_frequency(a->radio, a->frek[a->frek_i]);
    subghz_devices_flush_rx(a->radio);
    subghz_devices_set_rx(a->radio);
    memset(a->minta, 0, sizeof(a->minta));
    a->csucs = ALSO;
}

static uint8_t skala(float dbm, int max) {
    float t = (dbm - ALSO) / (FELSO - ALSO);
    return (uint8_t)lroundf(CLAMP(t, 1.0f, 0.0f) * max);
}

static void rajz(Canvas* c, void* ctx) {
    App* a = ctx;
    furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
    canvas_clear(c);
    char s[32];
    uint32_t f = a->frek[a->frek_i];
    canvas_set_font(c, FontSecondary);
    snprintf(s, sizeof(s), "< %lu.%02lu MHz >", (unsigned long)(f / 1000000), (unsigned long)((f / 10000) % 100));
    canvas_draw_str(c, 0, 8, s);
    canvas_draw_str_aligned(c, 127, 8, AlignRight, AlignBottom, a->hang ? "hang BE" : "nema");
    canvas_set_font(c, FontBigNumbers);
    snprintf(s, sizeof(s), "%d", (int)lroundf(a->rssi));
    canvas_draw_str(c, 0, 27, s);
    int w = canvas_string_width(c, s);
    canvas_set_font(c, FontSecondary);
    canvas_draw_str(c, w + 3, 27, "dBm");
    snprintf(s, sizeof(s), "csucs %d", (int)lroundf(a->csucs));
    canvas_draw_str_aligned(c, 127, 18, AlignRight, AlignBottom, s);
    snprintf(s, sizeof(s), "kuszob %d", a->kuszob);
    canvas_draw_str_aligned(c, 127, 27, AlignRight, AlignBottom, s);

    canvas_draw_line(c, 0, 30, 127, 30);
    for(int x = 0; x < MINTA_DB; x++) {
        uint8_t m = a->minta[(a->minta_i + x) % MINTA_DB];
        if(m) canvas_draw_line(c, x, 63, x, 63 - m);
    }
    int ky = 63 - skala(a->kuszob, 32);
    for(int x = 0; x < 128; x += 4) {
        canvas_set_color(c, ColorXOR);
        canvas_draw_dot(c, x, ky);
        canvas_draw_dot(c, x + 1, ky);
    }
    canvas_set_color(c, ColorBlack);
    furi_mutex_release(a->zar);
}

static void bevitel(InputEvent* e, void* ctx) {
    App* a = ctx;
    furi_message_queue_put(a->sor, e, FuriWaitForever);
}

static void hang_allit(App* a, bool be) {
    if(be && !a->hangszoro) a->hangszoro = furi_hal_speaker_acquire(100);
    if(!be && a->hangszoro) {
        furi_hal_speaker_stop();
        furi_hal_speaker_release();
        a->hangszoro = false;
    }
    a->hang = be && a->hangszoro;
}

static void mer(App* a) {
    a->rssi = subghz_devices_get_rssi(a->radio);
    if(a->rssi > a->csucs)
        a->csucs = a->rssi;
    else
        a->csucs -= 0.05f;
    a->minta[a->minta_i] = skala(a->rssi, 32);
    a->minta_i = (a->minta_i + 1) % MINTA_DB;
    bool felette = a->rssi > a->kuszob;
    if(a->hangszoro) {
        int ero = skala(a->rssi, 20);
        int periodus = 22 - ero;
        a->utem = (a->utem + 1) % MAX(periodus, 2);
        if(felette && a->utem == 0)
            furi_hal_speaker_start(500.0f + ero * 90.0f, 0.6f);
        else
            furi_hal_speaker_stop();
    }
    if(felette) notification_message(a->ert, &sequence_blink_green_10);
}

int32_t jelvadasz_app(void* p) {
    UNUSED(p);
    App* a = malloc(sizeof(App));
    memset(a, 0, sizeof(App));
    a->kuszob = -70;
    a->csucs = ALSO;
    a->sor = furi_message_queue_alloc(8, sizeof(InputEvent));
    a->zar = furi_mutex_alloc(FuriMutexTypeNormal);
    a->ert = furi_record_open(RECORD_NOTIFICATION);

    subghz_devices_init();
    a->radio = subghz_devices_get_by_name(SUBGHZ_DEVICE_CC1101_INT_NAME);
    subghz_devices_begin(a->radio);
    subghz_devices_reset(a->radio);
    subghz_devices_load_preset(a->radio, FuriHalSubGhzPresetOok650Async, NULL);
    for(size_t i = 0; i < COUNT_OF(jeloltek); i++) {
        if(subghz_devices_is_frequency_valid(a->radio, jeloltek[i])) {
            if(jeloltek[i] == 433920000) a->frek_i = a->frek_db;
            a->frek[a->frek_db++] = jeloltek[i];
        }
    }
    hangol(a);
    hang_allit(a, true);

    a->vp = view_port_alloc();
    view_port_draw_callback_set(a->vp, rajz, a);
    view_port_input_callback_set(a->vp, bevitel, a);
    Gui* gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(gui, a->vp, GuiLayerFullscreen);

    bool fut = true;
    while(fut) {
        InputEvent e;
        FuriStatus st = furi_message_queue_get(a->sor, &e, 40);
        furi_check(furi_mutex_acquire(a->zar, FuriWaitForever) == FuriStatusOk);
        if(st == FuriStatusOk) {
            bool nyom = e.type == InputTypePress || e.type == InputTypeRepeat;
            if(e.key == InputKeyBack && e.type == InputTypeShort) fut = false;
            if(e.key == InputKeyOk && e.type == InputTypeShort) hang_allit(a, !a->hang);
            if(nyom && (e.key == InputKeyLeft || e.key == InputKeyRight)) {
                a->frek_i = (a->frek_i + (e.key == InputKeyRight ? 1 : a->frek_db - 1)) % a->frek_db;
                hangol(a);
            }
            if(nyom && e.key == InputKeyUp && a->kuszob < -35) a->kuszob += 5;
            if(nyom && e.key == InputKeyDown && a->kuszob > -95) a->kuszob -= 5;
        } else {
            mer(a);
        }
        furi_mutex_release(a->zar);
        view_port_update(a->vp);
    }

    hang_allit(a, false);
    subghz_devices_idle(a->radio);
    subghz_devices_sleep(a->radio);
    subghz_devices_end(a->radio);
    subghz_devices_deinit();
    gui_remove_view_port(gui, a->vp);
    furi_record_close(RECORD_GUI);
    furi_record_close(RECORD_NOTIFICATION);
    view_port_free(a->vp);
    furi_message_queue_free(a->sor);
    furi_mutex_free(a->zar);
    free(a);
    return 0;
}
