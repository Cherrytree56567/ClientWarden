#include "vault/clipboard/clipboard.h"
#import <Cocoa/Cocoa.h>

namespace clientwarden {
    void Clipboard::copy(const Botan::secure_vector<uint8_t>& str) {
        NSPasteboard* pasteboard = [NSPasteboard generalPasteboard];
        [pasteboard clearContents];
 
        NSString* ns_str = [[NSString alloc]
                                initWithBytes:str.data()
                                length:str.size()
                                encoding:NSUTF8StringEncoding];

        NSArray* types = @[NSPasteboardTypeString, @"org.nspasteboard.ConcealedType"];
        [pasteboard declareTypes:types owner:nil];
        [pasteboard setString:ns_str forType:NSPasteboardTypeString];
        [pasteboard setString:@"" forType:@"org.nspasteboard.ConcealedType"];

        NSInteger targeted_change_count = [pasteboard changeCount];
        int delay = getDelay();

        std::thread([delay, targeted_change_count]() {
            std::this_thread::sleep_for(std::chrono::seconds(delay));

            NSPasteboard* pb = [NSPasteboard generalPasteboard];
            if ([pb changeCount] == targeted_change_count) {
                [pb clearContents];
            }
        }).detach();

        if (!str.empty()) {
            Botan::secure_scrub_memory(str.data(), str.size());
        }
    }

    void Clipboard::paste(Botan::secure_vector<uint8_t>& str) {
        NSPasteboard* pasteboard = [NSPasteboard generalPasteboard];
        NSString* ns_str = [pasteboard stringForType:NSPasteboardTypeString];
    
        if (ns_str != nil) {
            str = clientwarden::utils::getSecureVector([ns_str UTF8String]);
        } else {
            str.clear();
        }
    }
}