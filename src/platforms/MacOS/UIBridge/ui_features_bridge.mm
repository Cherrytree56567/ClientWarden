#import "ui_features_bridge.h"
#import <Cocoa/Cocoa.h>
#import "clientwarden-Swift.h"
#include "Vault.h"

@implementation UIFeaturesBridge

/**
 * @brief SetupCallbacks runs all the callback funcs which setup callbacks for an individual 
 *  callback.
*/
+ (void)setupCallbacks {
    [self cb_checkBankAccount];
    [self cb_checkPassport];
    [self cb_checkDriversLicense];
}

/**
 * @brief Checks if the BankAccount is available
 */
+ (void)cb_checkBankAccount {
    UIFeatures.instance.cb_checkBankAccount = ^BOOL() {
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

                std::expected<bool, VersioningError> versioning_err = 
                    main_vault.value()->getVersioning()->hasFeature(std::underlying(
                        clientwarden::vendor::bitwarden::vault::::BitwardenFeature::BankAccount));
                
                if (!versioning_err.has_value()) {
                    return NO;
                }

                return (BOOL)versioning_err.value();
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to check BankAccount"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Checks if the Passport is available
 */
+ (void)cb_checkPassport {
    UIFeatures.instance.cb_checkPassport = ^BOOL() {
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

                std::expected<bool, VersioningError> versioning_err = 
                    main_vault.value()->getVersioning()->hasFeature(std::underlying(
                        clientwarden::vendor::bitwarden::vault::::BitwardenFeature::Passport));
                
                if (!versioning_err.has_value()) {
                    return NO;
                }

                return (BOOL)versioning_err.value();
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to check Passport"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Checks if the DriversLicense is available
 */
+ (void)cb_checkDriversLicense {
    UIFeatures.instance.cb_checkDriversLicense = ^BOOL() {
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

                std::expected<bool, VersioningError> versioning_err = 
                    main_vault.value()->getVersioning()->hasFeature(std::underlying(
                        clientwarden::vendor::bitwarden::vault::::BitwardenFeature::DriversLicense));
                
                if (!versioning_err.has_value()) {
                    return NO;
                }

                return (BOOL)versioning_err.value();
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to check DriversLicense"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

@end