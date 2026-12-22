#pragma once
#include <string>
#include <thread>
#include <chrono>
#include "../settings/settings.h"

namespace clientwarden {
    class Clipboard {
    public:
        Clipboard(std::shared_ptr<clientwarden::vault::Settings> settings) : m_settings(settings) {}

        void copy(const Botan::secure_vector<uint8_t>& str);
        void paste(Botan::secure_vector<uint8_t>& str);

        void setDelay(int delay);
        int getDelay();
    private:
        std::shared_ptr<clientwarden::vault::Settings> m_settings;
    };
}