#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_bt.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <gui/modules/submenu.h>
#include <gui/modules/variable_item_list.h>
#include <gui/scene_manager.h>
#include <notification/notification_messages.h>
#include <bt/bt_service/bt.h>

#include <gap.h>
#include <ble_app.h>

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#define TAG "BLEScanner"
#define MAX_DEVICES 32
#define DEVICE_NAME_MAX_LEN 32
#define SCAN_DURATION_MS 5000
#define REFRESH_INTERVAL_MS 200

// ─── Data Structures ──────────────────────────────────────────────────────────

typedef struct {
    char name[DEVICE_NAME_MAX_LEN];
    uint8_t mac[6];
    int8_t rssi;
    bool has_name;
    uint32_t last_seen; // timestamp in ms
} BleDevice;

typedef enum {
    BLEScannerViewList,
    BLEScannerViewDetail,
} BLEScannerView;

typedef enum {
    BLEScannerEventScanDone,
    BLEScannerEventTick,
} BLEScannerEvent;

typedef struct {
    // GUI
    Gui* gui;
    ViewDispatcher* view_dispatcher;
    View* list_view;
    View* detail_view;
    NotificationApp* notifications;

    // BLE
    BleDevice devices[MAX_DEVICES];
    uint8_t device_count;
    FuriMutex* device_mutex;

    // State
    bool scanning;
    uint8_t selected_index;
    uint32_t scan_start_ms;

    // Timer
    FuriTimer* refresh_timer;
} BLEScannerApp;

// ─── Helpers ──────────────────────────────────────────────────────────────────

static void mac_to_str(const uint8_t mac[6], char* buf, size_t buf_len) {
    snprintf(
        buf,
        buf_len,
        "%02X:%02X:%02X:%02X:%02X:%02X",
        mac[5], mac[4], mac[3], mac[2], mac[1], mac[0]);
}

static int8_t rssi_clamp(int8_t rssi) {
    if(rssi > 0) return 0;
    if(rssi < -100) return -100;
    return rssi;
}

// Signal strength bar: 0-4 blocks based on RSSI
static uint8_t rssi_bars(int8_t rssi) {
    if(rssi >= -55) return 4;
    if(rssi >= -67) return 3;
    if(rssi >= -80) return 2;
    if(rssi >= -90) return 1;
    return 0;
}

// ─── BLE GAP Callback ─────────────────────────────────────────────────────────

static void ble_scanner_gap_event_cb(GapEvent event, void* context) {
    BLEScannerApp* app = (BLEScannerApp*)context;

    if(event.type == GapEventTypeAdvData) {
        GapAddress* addr = &event.data.address;
        int8_t rssi = rssi_clamp((int8_t)event.data.rssi);

        furi_mutex_acquire(app->device_mutex, FuriWaitForever);

        // Check if device already known
        bool found = false;
        for(uint8_t i = 0; i < app->device_count; i++) {
            if(memcmp(app->devices[i].mac, addr->mac, 6) == 0) {
                app->devices[i].rssi = rssi;
                app->devices[i].last_seen = furi_get_tick();
                found = true;
                break;
            }
        }

        if(!found && app->device_count < MAX_DEVICES) {
            BleDevice* dev = &app->devices[app->device_count];
            memcpy(dev->mac, addr->mac, 6);
            dev->rssi = rssi;
            dev->last_seen = furi_get_tick();
            dev->has_name = false;

            // Try to extract the local name from AD data
            uint8_t* ad = event.data.adv_data;
            uint8_t ad_len = event.data.adv_data_len;
            uint8_t offset = 0;
            while(offset < ad_len) {
                uint8_t length = ad[offset];
                if(length == 0) break;
                uint8_t type = ad[offset + 1];
                // 0x08 = Shortened Local Name, 0x09 = Complete Local Name
                if((type == 0x08 || type == 0x09) && length > 1) {
                    uint8_t name_len = length - 1;
                    if(name_len >= DEVICE_NAME_MAX_LEN)
                        name_len = DEVICE_NAME_MAX_LEN - 1;
                    memcpy(dev->name, &ad[offset + 2], name_len);
                    dev->name[name_len] = '\0';
                    dev->has_name = true;
                    break;
                }
                offset += length + 1;
            }

            if(!dev->has_name) {
                strncpy(dev->name, "Unknown", DEVICE_NAME_MAX_LEN - 1);
            }

            app->device_count++;
        }

        furi_mutex_release(app->device_mutex);
    }
}

// ─── Sorting (by RSSI descending) ─────────────────────────────────────────────

static int device_cmp(const void* a, const void* b) {
    const BleDevice* da = (const BleDevice*)a;
    const BleDevice* db = (const BleDevice*)b;
    return (int)db->rssi - (int)da->rssi; // descending
}

static void ble_scanner_sort_devices(BLEScannerApp* app) {
    furi_mutex_acquire(app->device_mutex, FuriWaitForever);
    qsort(app->devices, app->device_count, sizeof(BleDevice), device_cmp);
    furi_mutex_release(app->device_mutex);
}

// ─── List View Draw ───────────────────────────────────────────────────────────

static void list_view_draw_callback(Canvas* canvas, void* model) {
    BLEScannerApp* app = (BLEScannerApp*)model;

    canvas_clear(canvas);
    canvas_set_font(canvas, FontPrimary);

    // Header
    if(app->scanning) {
        uint32_t elapsed = (furi_get_tick() - app->scan_start_ms);
        uint32_t remaining = (SCAN_DURATION_MS > elapsed) ? (SCAN_DURATION_MS - elapsed) / 1000 : 0;
        char header[32];
        snprintf(header, sizeof(header), "BLE Scan... %lus", (unsigned long)remaining);
        canvas_draw_str(canvas, 0, 10, header);
    } else {
        char header[32];
        snprintf(header, sizeof(header), "BLE Scan - %u found", app->device_count);
        canvas_draw_str(canvas, 0, 10, header);
    }

    // Divider
    canvas_draw_line(canvas, 0, 13, 128, 13);

    // Device list (show up to 4 entries, scrollable via selected_index)
    canvas_set_font(canvas, FontSecondary);
    uint8_t visible = 4;
    uint8_t start = 0;
    if(app->selected_index >= visible) {
        start = app->selected_index - visible + 1;
    }

    furi_mutex_acquire(app->device_mutex, FuriWaitForever);

    for(uint8_t i = 0; i < visible && (start + i) < app->device_count; i++) {
        uint8_t idx = start + i;
        BleDevice* dev = &app->devices[idx];
        uint8_t y = 24 + i * 12;

        // Highlight selected row
        if(idx == app->selected_index) {
            canvas_draw_box(canvas, 0, y - 9, 128, 11);
            canvas_set_color(canvas, ColorWhite);
        } else {
            canvas_set_color(canvas, ColorBlack);
        }

        // Signal bars (right side)
        uint8_t bars = rssi_bars(dev->rssi);
        for(uint8_t b = 0; b < 4; b++) {
            uint8_t bx = 119 + b * 3;
            uint8_t bh = 2 + b * 2;
            uint8_t by = y - bh + 1;
            if(b < bars) {
                canvas_draw_box(canvas, bx, by, 2, bh);
            } else {
                canvas_draw_frame(canvas, bx, by, 2, bh);
            }
        }

        // Device name (truncated to fit)
        char display[22];
        snprintf(display, sizeof(display), "%s", dev->name);
        canvas_draw_str(canvas, 2, y, display);

        canvas_set_color(canvas, ColorBlack);
    }

    furi_mutex_release(app->device_mutex);

    if(app->device_count == 0 && !app->scanning) {
        canvas_set_font(canvas, FontSecondary);
        canvas_draw_str(canvas, 20, 35, "No devices found.");
        canvas_draw_str(canvas, 14, 47, "Press OK to rescan");
    }

    // Footer hint
    canvas_set_font(canvas, FontSecondary);
    if(app->device_count > 0) {
        canvas_draw_str(canvas, 0, 63, "OK:Details Back:Exit");
    }
}

// ─── Detail View Draw ─────────────────────────────────────────────────────────

static void detail_view_draw_callback(Canvas* canvas, void* model) {
    BLEScannerApp* app = (BLEScannerApp*)model;

    canvas_clear(canvas);
    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str(canvas, 0, 10, "Device Info");
    canvas_draw_line(canvas, 0, 13, 128, 13);

    furi_mutex_acquire(app->device_mutex, FuriWaitForever);

    if(app->selected_index < app->device_count) {
        BleDevice* dev = &app->devices[app->selected_index];
        char mac_str[20];
        mac_to_str(dev->mac, mac_str, sizeof(mac_str));

        canvas_set_font(canvas, FontSecondary);

        // Name
        char name_line[40];
        snprintf(name_line, sizeof(name_line), "Name: %s", dev->name);
        canvas_draw_str(canvas, 0, 26, name_line);

        // MAC
        char mac_line[40];
        snprintf(mac_line, sizeof(mac_line), "MAC: %s", mac_str);
        canvas_draw_str(canvas, 0, 38, mac_line);

        // RSSI
        char rssi_line[32];
        snprintf(rssi_line, sizeof(rssi_line), "RSSI: %d dBm", dev->rssi);
        canvas_draw_str(canvas, 0, 50, rssi_line);

        // Signal quality
        uint8_t bars = rssi_bars(dev->rssi);
        const char* quality[] = {"Very Weak", "Weak", "Fair", "Good", "Excellent"};
        char qual_line[32];
        snprintf(qual_line, sizeof(qual_line), "Signal: %s", quality[bars]);
        canvas_draw_str(canvas, 0, 62, qual_line);
    }

    furi_mutex_release(app->device_mutex);
}

// ─── Input Handlers ───────────────────────────────────────────────────────────

static bool list_view_input_callback(InputEvent* event, void* context) {
    BLEScannerApp* app = (BLEScannerApp*)context;

    if(event->type != InputTypePress && event->type != InputTypeRepeat) return false;

    switch(event->key) {
    case InputKeyUp:
        if(app->selected_index > 0) app->selected_index--;
        view_commit_model(app->list_view, false);
        return true;

    case InputKeyDown:
        if(app->selected_index + 1 < app->device_count) app->selected_index++;
        view_commit_model(app->list_view, false);
        return true;

    case InputKeyOk:
        if(app->device_count > 0) {
            view_dispatcher_switch_to_view(app->view_dispatcher, BLEScannerViewDetail);
        } else if(!app->scanning) {
            // Rescan
            app->device_count = 0;
            app->selected_index = 0;
            app->scanning = true;
            app->scan_start_ms = furi_get_tick();
            furi_hal_bt_start_advertising();
        }
        return true;

    case InputKeyBack:
        view_dispatcher_stop(app->view_dispatcher);
        return true;

    default:
        break;
    }
    return false;
}

static bool detail_view_input_callback(InputEvent* event, void* context) {
    BLEScannerApp* app = (BLEScannerApp*)context;

    if(event->type == InputTypePress && event->key == InputKeyBack) {
        view_dispatcher_switch_to_view(app->view_dispatcher, BLEScannerViewList);
        return true;
    }
    return false;
}

// ─── Refresh Timer ────────────────────────────────────────────────────────────

static void refresh_timer_callback(void* context) {
    BLEScannerApp* app = (BLEScannerApp*)context;

    if(app->scanning) {
        uint32_t elapsed = furi_get_tick() - app->scan_start_ms;
        if(elapsed >= SCAN_DURATION_MS) {
            app->scanning = false;
            ble_scanner_sort_devices(app);
            // Buzz to signal done
            notification_message(app->notifications, &sequence_single_vibro);
        }
    }

    // Redraw
    view_commit_model(app->list_view, false);
}

// ─── App Init / Free ──────────────────────────────────────────────────────────

static BLEScannerApp* ble_scanner_app_alloc(void) {
    BLEScannerApp* app = malloc(sizeof(BLEScannerApp));
    memset(app, 0, sizeof(BLEScannerApp));

    app->device_mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);

    // GUI
    app->gui = furi_record_open(RECORD_GUI);
    app->view_dispatcher = view_dispatcher_alloc();
    view_dispatcher_enable_queue(app->view_dispatcher);
    view_dispatcher_attach_to_gui(app->view_dispatcher, app->gui, ViewDispatcherTypeFullscreen);

    // List view
    app->list_view = view_alloc();
    view_set_draw_callback(app->list_view, list_view_draw_callback);
    view_set_input_callback(app->list_view, list_view_input_callback);
    view_set_context(app->list_view, app);
    view_allocate_model(app->list_view, ViewModelTypeLockFree, sizeof(BLEScannerApp*));
    // Store app pointer in model for draw callback
    *(BLEScannerApp**)view_get_model(app->list_view) = app;
    view_commit_model(app->list_view, false);
    view_dispatcher_add_view(app->view_dispatcher, BLEScannerViewList, app->list_view);

    // Detail view
    app->detail_view = view_alloc();
    view_set_draw_callback(app->detail_view, detail_view_draw_callback);
    view_set_input_callback(app->detail_view, detail_view_input_callback);
    view_set_context(app->detail_view, app);
    view_allocate_model(app->detail_view, ViewModelTypeLockFree, sizeof(BLEScannerApp*));
    *(BLEScannerApp**)view_get_model(app->detail_view) = app;
    view_commit_model(app->detail_view, false);
    view_dispatcher_add_view(app->view_dispatcher, BLEScannerViewDetail, app->detail_view);

    // Refresh timer
    app->refresh_timer =
        furi_timer_alloc(refresh_timer_callback, FuriTimerTypePeriodic, app);
    furi_timer_start(app->refresh_timer, REFRESH_INTERVAL_MS);

    return app;
}

static void ble_scanner_app_free(BLEScannerApp* app) {
    furi_timer_stop(app->refresh_timer);
    furi_timer_free(app->refresh_timer);

    view_dispatcher_remove_view(app->view_dispatcher, BLEScannerViewList);
    view_dispatcher_remove_view(app->view_dispatcher, BLEScannerViewDetail);
    view_free(app->list_view);
    view_free(app->detail_view);
    view_dispatcher_free(app->view_dispatcher);

    furi_record_close(RECORD_GUI);
    furi_record_close(RECORD_NOTIFICATION);
    furi_mutex_free(app->device_mutex);
    free(app);
}

// ─── Entry Point ──────────────────────────────────────────────────────────────

int32_t ble_scanner_app(void* p) {
    UNUSED(p);
    FURI_LOG_I(TAG, "Starting BLE Scanner");

    BLEScannerApp* app = ble_scanner_app_alloc();

    // Register GAP callback for advertisement events
    gap_set_event_callback(ble_scanner_gap_event_cb, app);

    // Start BLE scanning
    app->scanning = true;
    app->scan_start_ms = furi_get_tick();
    furi_hal_bt_start_advertising();

    FURI_LOG_I(TAG, "BLE scan started");

    // Show list view & run
    view_dispatcher_switch_to_view(app->view_dispatcher, BLEScannerViewList);
    view_dispatcher_run(app->view_dispatcher);

    // Cleanup
    furi_hal_bt_stop_advertising();
    gap_set_event_callback(NULL, NULL);

    ble_scanner_app_free(app);
    FURI_LOG_I(TAG, "BLE Scanner exited");
    return 0;
}
