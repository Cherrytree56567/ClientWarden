#include "clipboard_bridge.h"
#import <Cocoa/Cocoa.h>
#import "clientwarden-Swift.h"
#include "vault/clipboard/clipboard.h"
#include "vault_manager/vault_manager.h"

@implementation CWClipboard

using namespace clientwarden;

- (void)copy:(NSString*)str {
    try {
        clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

        size_t vault_count = v_inst.getVaultCount();

        if (vault_count < 1) {
            return;
        } else {
            std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                v_inst.getVault(v_inst.getMainVault());
                
            if (!main_vault.has_value()) {
                return;
            }

            Botan::secure_vector<uint8_t> b_str = 
                clientwarden::utils::getSecureVector(str.UTF8String);

            main_vault.value()->getClipboard()->copy(b_str);

            Botan::secure_scrub_memory(b_str.data(), b_str.size());
        }
    } catch (...) {
        dispatch_async(dispatch_get_main_queue(), ^{
            Toast* toast = [[Toast alloc] initWithMessage:@"Failed to copy to clipboard"];
            [[ToastStore instance] addToast:toast];
        });
    }
}

- (NSString *)paste {
    try {
        clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

        size_t vault_count = v_inst.getVaultCount();

        if (vault_count < 1) {
            return @"";
        } else {
            std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                v_inst.getVault(v_inst.getMainVault());
                
            if (!main_vault.has_value()) {
                return @"";
            }

            Botan::secure_vector<uint8_t> b_str;

            main_vault.value()->getClipboard()->paste(b_str);

            NSString* str = [[NSString alloc]
                                    initWithBytes:b_str.data()
                                    length:b_str.size()
                                    encoding:NSUTF8StringEncoding];

            Botan::secure_scrub_memory(b_str.data(), b_str.size());

            return str;
        }

        return @"";
    } catch (...) {
        dispatch_async(dispatch_get_main_queue(), ^{
            Toast* toast = [[Toast alloc] initWithMessage:@"Failed to paste from clipboard"];
            [[ToastStore instance] addToast:toast];
        });

        return @"";
    }
}

- (void)setDelay:(NSInteger)delay {
    try {
        clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

        size_t vault_count = v_inst.getVaultCount();

        if (vault_count < 1) {
            return;
        } else {
            std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                v_inst.getVault(v_inst.getMainVault());
                
            if (!main_vault.has_value()) {
                return;
            }

            main_vault.value()->getClipboard()->setDelay((int)delay);
        }
    } catch (...) {
        dispatch_async(dispatch_get_main_queue(), ^{
            Toast* toast = [[Toast alloc] initWithMessage:@"Failed to set clipboard delay"];
            [[ToastStore instance] addToast:toast];
        });
    }
}

- (NSInteger)getDelay {
    try {
        clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

        size_t vault_count = v_inst.getVaultCount();

        if (vault_count < 1) {
            return (NSInteger)30;
        } else {
            std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                v_inst.getVault(v_inst.getMainVault());
                
            if (!main_vault.has_value()) {
                return (NSInteger)30;
            }

            int delay = main_vault.value()->getClipboard()->getDelay();

            return (NSInteger)delay;
        }
        
        return (NSInteger)30;
    } catch (...) {
        dispatch_async(dispatch_get_main_queue(), ^{
            Toast* toast = [[Toast alloc] initWithMessage:@"Failed to get clipboard delay"];
            [[ToastStore instance] addToast:toast];
        });
        
        return (NSInteger)30;
    }
}

@end