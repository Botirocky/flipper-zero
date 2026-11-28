#include "blecode.h"
#include <furi.h>
#include <furi_hal.h>
#include <gui/canvas.h>
#include <dolphin/dolphin.h>

// ─── Draw ────────────────────────────────────────────────────────────────────

static void blecode_draw(Canvas* canvas, void* ctx) {
    BleCodeApp* app = ctx;
    furi_assert(app);

    canvas_clear(canvas);

    // Fejléc
    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str_aligned(canvas, 64, 2, AlignCenter, AlignTop, "BLE Code");

    // Elválasztó vonal
    canvas_draw_line(canvas, 0, 13, 128, 13);

    canvas_set_font(canvas, FontSecondary);

    if(!furi_hal_bt_is_active()) {
        canvas_draw_str_aligned(canvas, 64, 28, AlignCenter, AlignTop, "BT kikapcsolva!");
        canvas_draw_str_aligned(canvas, 64, 42, AlignCenter, AlignTop, "Kapcsold be a Settings-ben");
        canvas_draw_str_aligned(canvas, 64, 56, AlignCenter, AlignTop, "[Back] Kilepes");
        return;
    }

    if(app->state == BleCodeStateAdvertising) {
        // Animalt pont a 'Advertising' felirat melle
        uint8_t dots = (app->tick / 3) % 4;
        char anim[5] = {0};
        for(uint8_t i = 0; i < dots; i++) anim[i] = '.';

        char line[32];
        snprintf(line, sizeof(line), "Advertising%s", anim);

        canvas_draw_str_aligned(canvas, 64, 20, AlignCenter, AlignTop, line);
        canvas_draw_str_aligned(canvas, 64, 33, AlignCenter, AlignTop, "Nev: " BLECODE_DEVICE_NAME);

        // BLE ikon (egyszerű kör)
        canvas_draw_circle(canvas, 64, 47, 6);
        canvas_draw_str_aligned(canvas, 64, 44, AlignCenter, AlignTop, "B");

        canvas_draw_str_aligned(canvas, 64, 57, AlignCenter, AlignTop, "[OK] Stop  [Back] Kilepes");
    } else {
        canvas_draw_str_aligned(canvas, 64, 20, AlignCenter, AlignTop, "Keszenlet");
        canvas_draw_str_aligned(canvas, 64, 33, AlignCenter, AlignTop, "Nev: " BLECODE_DEVICE_NAME);
        canvas_draw_str_aligned(canvas, 64, 46, AlignCenter, AlignTop, "[OK] Indit  [Back] Kilepes");
    }
}

// ─── Input ───────────────────────────────────────────────────────────────────

static void blecode_input(InputEvent* event, void* ctx) {
    BleCodeApp* app = ctx;
    furi_message_queue_put(app->event_queue, event, FuriWaitForever);
}

// ─── BLE helpers ─────────────────────────────────────────────────────────────

static void blecode_start(BleCodeApp* app) {
    if(!furi_hal_bt_is_active()) {
        FURI_LOG_W(BLECODE_TAG, "BT not active");
        return;
    }
    furi_hal_bt_start_advertising();
    app->state = BleCodeStateAdvertising;
    notification_message(app->notifications, &sequence_blink_blue_10);
    FURI_LOG_I(BLECODE_TAG, "Advertising started: %s", BLECODE_DEVICE_NAME);
}

static void blecode_stop(BleCodeApp* app) {
    furi_hal_bt_stop_advertising();
    app->state = BleCodeStateIdle;
    notification_message(app->notifications, &sequence_blink_white_100);
    FURI_LOG_I(BLECODE_TAG, "Advertising stopped");
}

// ─── Lifecycle ───────────────────────────────────────────────────────────────

static BleCodeApp* blecode_alloc(void) {
    BleCodeApp* app = malloc(sizeof(BleCodeApp));

    app->state        = BleCodeStateIdle;
    app->running      = true;
    app->tick         = 0;
    app->event_queue  = furi_message_queue_alloc(BLECODE_QUEUE_SIZE, sizeof(InputEvent));
    app->view_port    = view_port_alloc();
    app->gui          = furi_record_open(RECORD_GUI);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);

    view_port_draw_callback_set(app->view_port, blecode_draw, app);
    view_port_input_callback_set(app->view_port, blecode_input, app);
    gui_add_view_port(app->gui, app->view_port, GuiLayerFullscreen);

    return app;
}

static void blecode_free(BleCodeApp* app) {
    gui_remove_view_port(app->gui, app->view_port);
    view_port_free(app->view_port);
    furi_record_close(RECORD_GUI);
    furi_record_close(RECORD_NOTIFICATION);
    furi_message_queue_free(app->event_queue);
    free(app);
}

// ─── Entry point ─────────────────────────────────────────────────────────────

int32_t blecode_app(void* p) {
    UNUSED(p);
    dolphin_deed(DolphinDeedPluginStart);

    BleCodeApp* app = blecode_alloc();
    InputEvent  event;

    while(app->running) {
        // Tick az animaciohoz
        app->tick++;
        view_port_update(app->view_port);

        if(furi_message_queue_get(app->event_queue, &event, BLECODE_TICK_MS) == FuriStatusOk) {
            if(event.type == InputTypeShort) {
                switch(event.key) {
                case InputKeyOk:
                    if(app->state == BleCodeStateIdle) {
                        blecode_start(app);
                    } else {
                        blecode_stop(app);
                    }
                    break;
                case InputKeyBack:
                    app->running = false;
                    break;
                default:
                    break;
                }
            }
        }
    }

    // Cleanup: ha meg megy az advertising, allitjuk le
    if(app->state == BleCodeStateAdvertising) {
        blecode_stop(app);
    }

    blecode_free(app);
    return 0;
}
