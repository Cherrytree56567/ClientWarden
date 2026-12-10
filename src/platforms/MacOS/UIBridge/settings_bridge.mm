#import "settings_bridge.h"
#import <Cocoa/Cocoa.h>
#import "clientwarden-Swift.h"
#include "Vault.h"

@implementation SettingsBridge

/*
 * Setup Callbacks will be called inside of the swift class
 * onAppear. Setup Callbacks will setup all the necessary
 * callbacks for that class.
 */
+ (void)setupCallbacks {
    [self cb_logout];
    [self cb_getScrshot];
    [self cb_setScrshot];
    [self cb_getLockDelay];
    [self cb_setLockDelay];
    [self cb_getAutoLockType];
    [self cb_setAutoLockType];
    [self cb_getBioUnlock];
    [self cb_setBioUnlock];
    [self cb_getTheme];
    [self cb_setTheme];
    [self cb_getSyncMethod];
    [self cb_setSyncMethod];
}

/*
 * Logout removes the vault.json, data.json, settings.json and the cw.log files,
 * and sets the state to LogOut
 */
+ (void)cb_logout {
    SettingsPanel.instance.cb_logout = ^BOOL() {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();
            
            return (BOOL)v_inst.logoutAll();
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to log out"];
                [[ToastStore instance] addToast:toast];
            });
            
            return NO;
        }
    };
}

+ (void)cb_getScrshot {
    SettingsPanel.instance.cb_getScrshot = ^BOOL() {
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

                return (BOOL)main_vault.value()->getSettings()->canScreenshot();
            }
            
            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to get screenshot option"];
                [[ToastStore instance] addToast:toast];
            });
            
            return NO;
        }
    };
}
+ (void)cb_setScrshot {
    SettingsPanel.instance.cb_setScrshot = ^BOOL(BOOL value) {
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

                main_vault.value()->getSettings()->allowScreenshot((bool)value);

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to set screenshot option"];
                [[ToastStore instance] addToast:toast];
            });
            
            return NO;
        }
    };
}

+ (void)cb_getBioUnlock {
    SettingsPanel.instance.cb_getBioUnlock = ^BOOL() {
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

                return (BOOL)(main_vault.value()->getSettings()->getUnlockType() 
                    == clientwarden::vault::UnlockType::Biometric);
            }
            
            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to get biometric unlock value"];
                [[ToastStore instance] addToast:toast];
            });
            
            return NO;
        }
    };
}
+ (void)cb_setBioUnlock {
    SettingsPanel.instance.cb_setBioUnlock = ^BOOL(BOOL value) {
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

                if (value) {
                    return (BOOL)main_vault.value()->setupBiometricUnlock(clientwarden::vault::UnlockType::Biometric);
                } else {
                    std::expected<void, SettingsError> bio_res = 
                        main_vault.value()->getSettings()->removeBiometricUnlock();
                    
                    return (BOOL)bio_res.has_value();
                }
            }
            
            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to set biometric unlock"];
                [[ToastStore instance] addToast:toast];
            });
            
            return NO;
        }
    };
}

+ (void)cb_getLockDelay {
    SettingsPanel.instance.cb_getLockDelay = ^NSInteger() {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                return 300;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    return 300;
                }

                return (NSInteger)main_vault.value()->getSettings()->getAutoLockDelay();
            }
            
            return 300;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to get Auto Lock Delay"];
                [[ToastStore instance] addToast:toast];
            });
            
            return 300;
        }
    };
}

+ (void)cb_setLockDelay {
    SettingsPanel.instance.cb_setLockDelay = ^BOOL(NSInteger value) {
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

                main_vault.value()->getSettings()->setAutoLock(
                    main_vault.value()->getSettings()->getAutoLockType(),
                    (int)value
                );

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to set Auto Lock Delay"];
                [[ToastStore instance] addToast:toast];
            });
            
            return NO;
        }
    };
}

+ (void)cb_getAutoLockType {
    SettingsPanel.instance.cb_getAutoLockType = ^AutoLockType() {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                return AutoLockTypeTimer;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    return AutoLockTypeTimer;
                }

                int type = static_cast<int>(
                    main_vault.value()->getSettings()->getAutoLockType()
                );

                return (AutoLockType)type;
            }
            
            return AutoLockTypeTimer;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to get Auto Lock Type"];
                [[ToastStore instance] addToast:toast];
            });
            
            return AutoLockTypeTimer;
        }
    };
}

+ (void)cb_setAutoLockType {
    SettingsPanel.instance.cb_setAutoLockType = ^BOOL(AutoLockType value) {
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

                main_vault.value()->getSettings()->setAutoLock(
                    static_cast<clientwarden::vault::AutoLockType>(value),
                    main_vault.value()->getSettings()->getAutoLockDelay()
                );

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to set Auto Lock Type"];
                [[ToastStore instance] addToast:toast];
            });
            
            return NO;
        }
    };
}

+ (void)cb_getBioUnlock {
    SettingsPanel.instance.cb_getBioUnlock = ^BOOL() {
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

                return (BOOL)main_vault.value()->getSettings()->getUnlockType() 
                    == clientwarden::vault::UnlockType::Biometric;
            }
            
            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to get Auto Lock Type"];
                [[ToastStore instance] addToast:toast];
            });
            
            return NO;
        }
    };
}

+ (void)cb_setBioUnlock {
    SettingsPanel.instance.cb_setBioUnlock = ^BOOL(BOOL value) {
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

                if (value) {
                    return (BOOL)main_vault.value()->setupBiometricUnlock(
                        clientwarden::vault::UnlockType::Biometric);
                } else {
                    return (BOOL)main_vault.value()->getSettings()
                        ->removeBiometricUnlock().has_value();
                }

                return NO;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to set Auto Lock Type"];
                [[ToastStore instance] addToast:toast];
            });
            
            return NO;
        }
    };
}

+ (void)cb_getTheme {
    SettingsPanel.instance.cb_getTheme = ^Theme() {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                return ThemeAuto;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    return ThemeAuto;
                }
                
                int type = static_cast<int>(
                    main_vault.value()->getSettings()->getTheme()
                );

                return (Theme)type;
            }
            
            return ThemeAuto;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to get Auto Lock Type"];
                [[ToastStore instance] addToast:toast];
            });
            
            return ThemeAuto;
        }
    };
}

+ (void)cb_setTheme {
    SettingsPanel.instance.cb_setTheme = ^BOOL(Theme value) {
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

                main_vault.value()->getSettings()->setTheme(
                    static_cast<clientwarden::vault::Theme>(value));

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to set Auto Lock Type"];
                [[ToastStore instance] addToast:toast];
            });
            
            return NO;
        }
    };
}

+ (void)cb_getSyncMethod {
    SettingsPanel.instance.cb_getSyncMethod = ^SyncMethod() {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                return SyncMethodWebSocket;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    return SyncMethodWebSocket;
                }
                
                int type = static_cast<int>(
                    main_vault.value()->getSettings()->getSyncMethod()
                );

                return (SyncMethod)type;
            }
            
            return SyncMethodWebSocket;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to get Auto Lock Type"];
                [[ToastStore instance] addToast:toast];
            });
            
            return SyncMethodWebSocket;
        }
    };
}

+ (void)cb_setSyncMethod {
    SettingsPanel.instance.cb_setSyncMethod = ^BOOL(SyncMethod value) {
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

                main_vault.value()->getSettings()->setSyncMethod(
                    static_cast<clientwarden::vault::SyncMethod>(value));

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to set Auto Lock Type"];
                [[ToastStore instance] addToast:toast];
            });
            
            return NO;
        }
    };
}

@end