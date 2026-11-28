#pragma once

#include <furi.h>
#include <gui/gui.h>
#include <gui/view_port.h>
#include <input/input.h>
#include <furi_hal_bt.h>
#include <notification/notification.h>
#include <notification/notification_messages.h>

#define BLECODE_TAG        "BleCode"
#define BLECODE_DEVICE_NAME "FlipperBLE"
#define BLECODE_QUEUE_SIZE  8
#define BLECODE_TICK_MS     100

typedef enum {
    BleCodeStateIdle,
    BleCodeStateAdvertising,
} BleCodeState;

typedef struct {
    Gui*              gui;
    ViewPort*         view_port;
    FuriMessageQueue* event_queue;
    NotificationApp*  notifications;
    BleCodeState      state;
    uint32_t          tick;
    bool              running;
} BleCodeApp;
