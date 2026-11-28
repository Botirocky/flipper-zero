#include "ble_chat.hpp"

extern "C" {
#include <furi.h>
#include <gui/gui.h>
#include <input/input.h>
}

void BleChatApp::start() {
    FURI_LOG_I("BLE_CHAT", "App started");
}

void BleChatApp::stop() {
    FURI_LOG_I("BLE_CHAT", "App stopped");
}

void BleChatApp::scanDevices() {
    devices.clear();

    devices.push_back(BleDevice("Phone", -42));
    devices.push_back(BleDevice("Laptop", -61));
    devices.push_back(BleDevice("Headphones", -75));
}

void BleChatApp::render() {
    for(const auto& dev : devices) {
        FURI_LOG_I(
            "BLE_CHAT",
            "%s RSSI:%d",
            dev.name.c_str(),
            dev.rssi);
    }
}

extern "C" int32_t ble_chat_app(void*) {
    BleChatApp app;

    app.start();
    app.scanDevices();
    app.render();

    furi_delay_ms(5000);

    app.stop();

    return 0;
}