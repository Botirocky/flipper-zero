#pragma once

#include <string>
#include <vector>

class BleDevice {
public:
    std::string name;
    int rssi;

    BleDevice(const std::string& n, int r)
        : name(n), rssi(r) {}
};

class BleChatApp {
public:
    void start();
    void stop();
    void scanDevices();
    void render();

private:
    std::vector<BleDevice> devices;
};