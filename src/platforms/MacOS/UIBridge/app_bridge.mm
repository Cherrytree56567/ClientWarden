#import "app_bridge.h"
#import <Cocoa/Cocoa.h>
#include <thread>
#import "clientwarden-Swift.h"
#include "vault/vault.h"
#include "c_bridge.h"

/**
 * @brief Allows the vault to change to the login or lock page.
*/
extern "C" void setLoginPage() {
    ClientwardenWindow.instance.state = WindowStateLogin;
}

extern "C" void setLockPage() {
    ClientwardenWindow.instance.state = WindowStateUnlock;
}

@implementation CWAppBridge

/**
 * @brief SetupCallbacks runs all the callback funcs which setup callbacks for an individual 
 *  callback.
*/
+ (void)setupCallbacks {
    [self cb_getState];
    [self cb_lock];
    [self cb_shutdown];
}

/**
 * @brief GetState finds the current state the vault is in, to identify which display the UI should 
 *  show.
*/
+ (void)cb_getState {
    ClientwardenWindow.instance.cb_getState = ^WindowState {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                return WindowStateLogin;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                
                if (!main_vault.has_value()) {
                    return WindowStateLogin;
                }

                AuthState current_state = main_vault.value()->getState();

                if (current_state == clientwarden::AuthState::Unlockable) {
                    return WindowStateUnlock;
                } else if (current_state == clientwarden::AuthState::Unlocked) {
                    return WindowStateVault;
                } else {
                    return WindowStateLogin;
                }
            }
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get State"];
                [[ToastStore instance] addToast:toast];
            });
            return WindowStateBSOD;
        }
    };
}

/**
 * @brief Locks all Vaults.
*/
+ (void)cb_lock {
    ClientwardenWindow.instance.cb_lock = ^BOOL {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            return (BOOL)v_inst.lockAll();
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Lock Vault"];
                [[ToastStore instance] addToast:toast];
            });
            return NO;
        }
    };
}

+ (void)cb_shutdown {
    ClientwardenWindow.instance.cb_shutdown = ^BOOL {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            return (BOOL)v_inst.lockAll();
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Shutdown Vault"];
                [[ToastStore instance] addToast:toast];
            });
            return NO;
        }
    };
}

@end