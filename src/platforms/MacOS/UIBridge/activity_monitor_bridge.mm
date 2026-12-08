#import "activity_monitor_bridge.h"
#import <Cocoa/Cocoa.h>
#include <thread>
#import "clientwarden-Swift.h"
#include "vault/vault.h"
#include "CBridge.h"

@implementation ActivityMonitorBridge

+ (void)setupCallbacks {
    [self cb_getAutoLockDelay];
    [self cb_getAutoLockType];
    [self cb_setAutoLock];
}

+ (void)cb_getAutoLockDelay {
    ActivityMonitor.instance.cb_getAutoLockDelay = ^NSInteger() {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                return static_cast<NSInteger>(30);
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                
                if (!main_vault.has_value()) {
                    return static_cast<NSInteger>(30);
                }

                return static_cast<NSInteger>(main_vault.value()->getSettings().getAutoLockDelay());
            }

            return static_cast<NSInteger>(30);
        } catch (...) {
            return static_cast<NSInteger>(30);
        }
    };
}

+ (void)cb_getAutoLockType {
    ActivityMonitor.instance.cb_getAutoLockType = ^ActivityMonitorType() {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                return ActivityMonitorTypeTimer;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                
                if (!main_vault.has_value()) {
                    return ActivityMonitorTypeTimer;
                }

                return static_cast<ActivityMonitorType>(static_cast<int>(
                    main_vault.value()->getSettings().getAutoLockType()));
            }

            return ActivityMonitorTypeTimer;
        } catch (...) {
            return ActivityMonitorTypeTimer;
        }
    };
}

+ (void)cb_setAutoLock {
    ActivityMonitor.instance.cb_setAutoLock = ^BOOL(NSInteger delay, ActivityMonitorType type) {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                return NO;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                
                if (!main_vault.has_value()) {
                    return NO;
                }
                
                main_vault.value()->getSettings().setAutoLock(
                    static_cast<clientwarden::vault::AutoLockType>(static_cast<int>(type)), 
                    static_cast<int>(delay));
                
                return YES;
            }

            return NO;
        } catch (...) {
            return NO;
        }
    };
}

@end