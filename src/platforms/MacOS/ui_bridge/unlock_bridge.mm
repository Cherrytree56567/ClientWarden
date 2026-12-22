#import "unlock_bridge.h"
#import <Cocoa/Cocoa.h>
#import "clientwarden-Swift.h"
#include "vault_manager/vault_manager.h"

@implementation UnlockBridge

using namespace clientwarden;

/**
 * @brief SetupCallbacks runs all the callback funcs which setup callbacks for an individual 
 *  callback.
*/
+ (void)setupCallbacks {
    [self cb_getInfo];
    [self cb_unlock];
    [self cb_unlockBio];
}

/**
 * @brief Populates the Unlock View with the profile Info (username, etc).
 */
+ (void)cb_getInfo {
    Unlock.instance.cb_getInfo = ^BOOL {
        try {
            VaultManager& v_inst = VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                return NO;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    return NO;
                }

                std::expected<Profile, clientwarden::vault::RuntimeError> profile_err = 
                    main_vault.value()->getOrchestrator()->getRuntime()->getProfile();
                
                if (!profile_err.has_value()) {
                    return NO;
                }

                NSString* name = [[NSString alloc]
                                    initWithBytes:profile_err.value().name.data()
                                    length:profile_err.value().name.size()
                                    encoding:NSUTF8StringEncoding];

                dispatch_async(dispatch_get_main_queue(), ^{
                    Unlock.instance.username = name;
                });

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get Info"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Creates an unlock password cred and passes it to the vault to unlock.
 */
+ (void)cb_unlock {
    Unlock.instance.cb_unlock = ^BOOL(NSString* password) {
        try {
            VaultManager& v_inst = VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                return NO;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    return NO;
                }

                UnlockPasswordCredential cred;
                cred.m_password = utils::getSecureVector(password.UTF8String);

                AuthResult unlock_res = main_vault.value()->unlock(cred);

                Botan::secure_scrub_memory(cred.m_password.data(), cred.m_password.size());

                if (unlock_res != AuthResult::Success) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Invalid Password"];
                        [[ToastStore instance] addToast:toast];
                    });

                    return NO;
                }

                dispatch_async(dispatch_get_main_queue(), ^{
                    ClientwardenWindow.instance.state = WindowStateVault;
                });

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Unlock Vault"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Passes an empty Biometric cred to the vault, which asks the user for bio creds.
 */
+ (void)cb_unlockBio {
    Unlock.instance.cb_unlockBio = ^BOOL() {
        try {
            VaultManager& v_inst = VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                return NO;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    return NO;
                }

                BiometricCredential cred;

                AuthResult unlock_res = main_vault.value()->unlock(cred);

                if (unlock_res != AuthResult::Success) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Unlock Vault"];
                        [[ToastStore instance] addToast:toast];
                    });

                    return NO;
                }

                dispatch_async(dispatch_get_main_queue(), ^{
                    ClientwardenWindow.instance.state = WindowStateVault;
                });

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Unlock Vault"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

@end