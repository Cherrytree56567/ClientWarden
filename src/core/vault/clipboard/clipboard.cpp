#include "clipboard.h"

namespace clientwarden {
    void Clipboard::setDelay(int delay) {
        m_settings->setClipboardDelay(delay);
    }
    
    int Clipboard::getDelay() {
        return m_settings->getClipboardDelay();
    }
}