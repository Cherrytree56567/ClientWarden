#import "nav_panel_bridge.h"
#import <Cocoa/Cocoa.h>
#import "clientwarden-Swift.h"
#include "vault/vault.h"
#include "vendor/bitwarden/bitwarden_items/bitwarden_login_item/bitwarden_login_item.h"

#include <chrono>

@implementation NavPanelBridge

/**
 * @brief SetupCallbacks runs all the callback funcs which setup callbacks for an individual 
 *  callback.
*/
+ (void)setupCallbacks {
    [self cb_AllItems];
    [self cb_Favorites];
    [self cb_Trash];
    [self cb_archived];
    [self cb_Login];
    [self cb_Card];
    [self cb_Identity];
    [self cb_Note];
    [self cb_SSHKey];
    [self cb_BankAccount];
    [self cb_DriversLicense];
    [self cb_Passport];
    [self cb_Folder];
    [self getFolders];
    [self cb_CreateFolder];
    [self cb_DeleteFolder];
    [self cb_RenameFolder];
}

/**
 * @brief getItems turns a list of items into UI ItemElement's.
 */
+ (NSArray<ItemElement*>*)getItems:(
    std::vector<std::pair<clientwarden::ItemType, clientwarden::ItemId>>)ciphers {
    try {
        clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

        size_t vault_count = v_inst.getVaultCount();

        if (vault_count < 1) {
            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        } else {
            std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                v_inst.getVault(v_inst.getMainVault());
                
            if (!main_vault.has_value()) {
                NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                return items;
            }

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];

            for (auto& cipher : ciphers) {
                NSUUID* uuid = [[NSUUID alloc] initWithUUIDString:[NSString stringWithUTF8String: cipher.second.c_str()]];

                std::string c_name;

                main_vault.getItem(cipher.second)
                    ->getName(c_name);

                NSString* name = [NSString stringWithUTF8String: c_name.c_str()];

                ClientwardenImage* img = nil;

                if (cipher.first == clientwarden::ItemType::Login) {
                    std::vector<Botan::secure_vector<uint8_t>> login_uri;

                    main_vault.value()
                        ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenLoginItem>(
                            cipher.second)
                        ->getWebsites(login_uri);

                    if (login_uri.size() > 0) {
                        std::expected<std::string, OrchestratorError> icon_res = 
                            main_vault.getOrchestrator().downloadIcon(login_uri[0]);
                        if (icon_res.has_value()) {
                            NSString* path = [NSString stringWithUTF8String: icon_res.value().c_str()];

                            img = [[ClientwardenImage alloc] initWithType:ImageTypeAppSupport path:path];
                        } else {
                            img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"globe"];
                        }
                    } else {
                        img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"globe"];
                    }

                    for (Botan::secure_vector<uint8_t>& uri : login_uri) {
                        Botan::secure_scrub_memory(uri.data(), uri.size());
                    }
                } else if (cipher.first == clientwarden::ItemType::Card) {
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"creditcard"];
                } else if (cipher.first == clientwarden::ItemType::Identity) {
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"person.text.rectangle"];
                } else if (cipher.first == clientwarden::ItemType::Note) {
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"pad.header"];
                } else if (cipher.first == clientwarden::ItemType::SSHKey) {
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"key.viewfinder"];
                } else if (cipher.first == clientwarden::ItemType::BankAccount) {
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"dollarsign.circle"];
                } else if (cipher.first == clientwarden::ItemType::DriversLicense) {
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"licenseplate"];
                } else if (cipher.first == clientwarden::ItemType::Passport) {
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"list.bullet.rectangle.portrait"];
                } else {
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"questionmark.app.dashed"];
                }

                ItemType i_type;
                switch (cipher.first) {
                    case clientwarden::ItemType::Login:
                        i_type = ItemTypeLogin;
                        break;
                    case clientwarden::ItemType::Card:
                        i_type = ItemTypeCard;
                        break;
                    case clientwarden::ItemType::Identity:
                        i_type = ItemTypeIdentity;
                        break;
                    case clientwarden::ItemType::Note:
                        i_type = ItemTypeNote;
                        break;
                    case clientwarden::ItemType::SSHKey:
                        i_type = ItemTypeSSHKey;
                        break;
                    case clientwarden::ItemType::BankAccount:
                        i_type = ItemTypeBankAccount;
                        break;
                    case clientwarden::ItemType::DriversLicense:
                        i_type = ItemTypeDriversLicense;
                        break;
                    case clientwarden::ItemType::Passport:
                        i_type = ItemTypePassport;
                        break;
                    default:
                        i_type = ItemTypeNote;
                        break;
                }

                ItemElement* element = [[ItemElement alloc] initWithName:name uuid:uuid type:i_type image:img];

                [items addObject:element];
            }

            return items;
        }

        NSMutableArray<ItemElement*>* items = [NSMutableArray array];
        return items;
    } catch (...) {
        dispatch_async(dispatch_get_main_queue(), ^{
            Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get Items"];
            [[ToastStore instance] addToast:toast];
        });

        NSMutableArray<ItemElement*>* items = [NSMutableArray array];
        return items;
    }
}

/**
 * @brief All of the callbacks below use CipherQuery and pass it to
 *  get Items and return an array of ItemElement's
 */
+ (void)cb_AllItems {
    NavigationPanel.instance.cb_allItems = ^NSArray* _Nonnull {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                return items;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                std::string c_name = name.UTF8String;

                std::expected<std::vector<std::pair<clientwarden::ItemType, 
                    clientwarden::ItemId>>, QueryError> ciphers;

                ciphers = main_vault.value()
                    ->getQuery()
                    ->filterByUnbinned()
                     .filterByUnarchived()
                     .getItems();
                
                if (!ciphers.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                return [ItemsPanelBridge getItems:ciphers.value()];
            }

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get All Items"];
                [[ToastStore instance] addToast:toast];
            });

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        }
    };
}

+ (void)cb_Favorites {
    NavigationPanel.instance.cb_favorites = ^NSArray* _Nonnull {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                return items;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                std::string c_name = name.UTF8String;

                std::expected<std::vector<std::pair<clientwarden::ItemType, 
                    clientwarden::ItemId>>, QueryError> ciphers;

                ciphers = main_vault.value()
                    ->getQuery()
                    ->filterByUnbinned()
                     .filterByUnarchived()
                     .filterByFavorites()
                     .getItems();
                
                if (!ciphers.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                return [ItemsPanelBridge getItems:ciphers.value()];
            }

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get Favorites"];
                [[ToastStore instance] addToast:toast];
            });

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        }
    };
}

+ (void)cb_Trash {
    NavigationPanel.instance.cb_trash = ^NSArray* _Nonnull {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                return items;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                std::string c_name = name.UTF8String;

                std::expected<std::vector<std::pair<clientwarden::ItemType, 
                    clientwarden::ItemId>>, QueryError> ciphers;

                ciphers = main_vault.value()
                    ->getQuery()
                    ->filterByBinned()
                     .getItems();
                
                if (!ciphers.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                return [ItemsPanelBridge getItems:ciphers.value()];
            }

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get Trash Items"];
                [[ToastStore instance] addToast:toast];
            });

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        }
    };
}

+ (void)cb_archived {
    NavigationPanel.instance.cb_archived = ^NSArray* _Nonnull {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                return items;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                std::string c_name = name.UTF8String;

                std::expected<std::vector<std::pair<clientwarden::ItemType, 
                    clientwarden::ItemId>>, QueryError> ciphers;

                ciphers = main_vault.value()
                    ->getQuery()
                    ->filterByUnbinned()
                     .filterByArchived()
                     .getItems();
                
                if (!ciphers.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                return [ItemsPanelBridge getItems:ciphers.value()];
            }

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get Trash Items"];
                [[ToastStore instance] addToast:toast];
            });

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        }
    };
}

+ (void)cb_Login {
    NavigationPanel.instance.cb_login = ^NSArray* _Nonnull {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                return items;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                std::string c_name = name.UTF8String;

                std::expected<std::vector<std::pair<clientwarden::ItemType, 
                    clientwarden::ItemId>>, QueryError> ciphers;

                ciphers = main_vault.value()
                    ->getQuery()
                    ->filterByUnbinned()
                     .filterByUnarchived()
                     .filterByType(clientwarden::ItemType::Login)
                     .getItems();
                
                if (!ciphers.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                return [ItemsPanelBridge getItems:ciphers.value()];
            }

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get Login Items"];
                [[ToastStore instance] addToast:toast];
            });

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        }
    };
}

+ (void)cb_Card {
    NavigationPanel.instance.cb_card = ^NSArray* _Nonnull {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                return items;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                std::string c_name = name.UTF8String;

                std::expected<std::vector<std::pair<clientwarden::ItemType, 
                    clientwarden::ItemId>>, QueryError> ciphers;

                ciphers = main_vault.value()
                    ->getQuery()
                    ->filterByUnbinned()
                     .filterByUnarchived()
                     .filterByType(clientwarden::ItemType::Card)
                     .getItems();
                
                if (!ciphers.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                return [ItemsPanelBridge getItems:ciphers.value()];
            }

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get Card Items"];
                [[ToastStore instance] addToast:toast];
            });

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        }
    };
}

+ (void)cb_Identity {
    NavigationPanel.instance.cb_identity = ^NSArray* _Nonnull {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                return items;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                std::string c_name = name.UTF8String;

                std::expected<std::vector<std::pair<clientwarden::ItemType, 
                    clientwarden::ItemId>>, QueryError> ciphers;

                ciphers = main_vault.value()
                    ->getQuery()
                    ->filterByUnbinned()
                     .filterByUnarchived()
                     .filterByType(clientwarden::ItemType::Identity)
                     .getItems();
                
                if (!ciphers.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                return [ItemsPanelBridge getItems:ciphers.value()];
            }

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get Identity Items"];
                [[ToastStore instance] addToast:toast];
            });

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        }
    };
}

+ (void)cb_Note {
    NavigationPanel.instance.cb_note = ^NSArray* _Nonnull {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                return items;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                std::string c_name = name.UTF8String;

                std::expected<std::vector<std::pair<clientwarden::ItemType, 
                    clientwarden::ItemId>>, QueryError> ciphers;

                ciphers = main_vault.value()
                    ->getQuery()
                    ->filterByUnbinned()
                     .filterByUnarchived()
                     .filterByType(clientwarden::ItemType::Note)
                     .getItems();
                
                if (!ciphers.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                return [ItemsPanelBridge getItems:ciphers.value()];
            }

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get Note Items"];
                [[ToastStore instance] addToast:toast];
            });

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        }
    };
}

+ (void)cb_SSHKey {
    NavigationPanel.instance.cb_SSHKey = ^NSArray* _Nonnull {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                return items;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                std::string c_name = name.UTF8String;

                std::expected<std::vector<std::pair<clientwarden::ItemType, 
                    clientwarden::ItemId>>, QueryError> ciphers;

                ciphers = main_vault.value()
                    ->getQuery()
                    ->filterByUnbinned()
                     .filterByUnarchived()
                     .filterByType(clientwarden::ItemType::SSHKey)
                     .getItems();
                
                if (!ciphers.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                return [ItemsPanelBridge getItems:ciphers.value()];
            }

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get SSH Key Items"];
                [[ToastStore instance] addToast:toast];
            });

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        }
    };
}

+ (void)cb_BankAccount {
    NavigationPanel.instance.cb_BankAccount = ^NSArray* _Nonnull {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                return items;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                std::string c_name = name.UTF8String;

                std::expected<std::vector<std::pair<clientwarden::ItemType, 
                    clientwarden::ItemId>>, QueryError> ciphers;

                ciphers = main_vault.value()
                    ->getQuery()
                    ->filterByUnbinned()
                     .filterByUnarchived()
                     .filterByType(clientwarden::ItemType::BankAccount)
                     .getItems();
                
                if (!ciphers.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                return [ItemsPanelBridge getItems:ciphers.value()];
            }

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get Bank Account Items"];
                [[ToastStore instance] addToast:toast];
            });

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        }
    };
}

+ (void)cb_DriversLicense {
    NavigationPanel.instance.cb_DriversLicense = ^NSArray* _Nonnull {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                return items;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                std::string c_name = name.UTF8String;

                std::expected<std::vector<std::pair<clientwarden::ItemType, 
                    clientwarden::ItemId>>, QueryError> ciphers;

                ciphers = main_vault.value()
                    ->getQuery()
                    ->filterByUnbinned()
                     .filterByUnarchived()
                     .filterByType(clientwarden::ItemType::DriversLicense)
                     .getItems();
                
                if (!ciphers.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                return [ItemsPanelBridge getItems:ciphers.value()];
            }

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get Driver's License Items"];
                [[ToastStore instance] addToast:toast];
            });

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        }
    };
}

+ (void)cb_Passport {
    NavigationPanel.instance.cb_Passport = ^NSArray* _Nonnull {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                return items;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                std::string c_name = name.UTF8String;

                std::expected<std::vector<std::pair<clientwarden::ItemType, 
                    clientwarden::ItemId>>, QueryError> ciphers;

                ciphers = main_vault.value()
                    ->getQuery()
                    ->filterByUnbinned()
                     .filterByUnarchived()
                     .filterByType(clientwarden::ItemType::Passport)
                     .getItems();
                
                if (!ciphers.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                return [ItemsPanelBridge getItems:ciphers.value()];
            }

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get Passport Items"];
                [[ToastStore instance] addToast:toast];
            });

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        }
    };
}

+ (void)cb_Folder {
    NavigationPanel.instance.cb_folder = ^NSArray* _Nonnull(NSUUID* uuid) {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                return items;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                std::string c_name = name.UTF8String;

                std::expected<std::vector<std::pair<clientwarden::ItemType, 
                    clientwarden::ItemId>>, QueryError> ciphers;

                std::string c_uuid = uuid.UUIDString.UTF8String;
                std::transform(c_uuid.begin(), c_uuid.end(), c_uuid.begin(), ::tolower);

                if (c_uuid.empty()) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Empty UUID"];
                        [[ToastStore instance] addToast:toast];
                    });

                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                ciphers = main_vault.value()
                    ->getQuery()
                    ->filterByUnbinned()
                     .filterByUnarchived()
                     .filterByFolder(c_uuid)
                     .getItems();
                
                if (!ciphers.has_value()) {
                    NSMutableArray<ItemElement*>* items = [NSMutableArray array];
                    return items;
                }

                return [ItemsPanelBridge getItems:ciphers.value()];
            }

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get Folder Items"];
                [[ToastStore instance] addToast:toast];
            });

            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        }
    };
}

+ (void)getFolders {
    NavigationPanel.instance.cb_getFolders = ^NSArray* _Nonnull {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                NSMutableArray<Folder*>* items = [NSMutableArray array];
                return items;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    NSMutableArray<Folder*>* items = [NSMutableArray array];
                    return items;
                }

                std::expected<std::vector<ItemId>, RuntimeError> folders_res = 
                    main_vault.value()->getOrchestrator()->getRuntime()->getFolders();
                
                if (!folders_res.has_value()) {
                    NSMutableArray<Folder*>* items = [NSMutableArray array];
                    return items;
                }

                NSMutableArray<Folder*>* folders = [NSMutableArray array];

                NSUUID* empty_uuid = [[NSUUID alloc] initWithUUIDString:@"00000000-0000-0000-0000-000000000000"];
                Folder* empty_folder = [[Folder alloc] initWithUuid:empty_uuid name:@""];
                [folders addObject:empty_folder];

                for (const ItemId& c_uuid : folders_res.value()) {
                    NSString* s_uuid = [NSString stringWithUTF8String: c_uuid.c_str()];

                    NSUUID* uuid = [[NSUUID alloc] initWithUUIDString: s_uuid];

                    Botan::secure_vector<uint8_t> b_name;

                    main_vault.value()->getFolder(c_uuid)
                                      ->getName(b_name);
                    
                    NSString* name = [[NSString alloc]
                                        initWithBytes:b_name.data()
                                        length:b_name.size()
                                        encoding:NSUTF8StringEncoding];

                    Botan::secure_scrub_memory(b_name.data(), b_name.size());
                    
                    Folder* current_folder = [[Folder alloc] initWithUuid:uuid name:name];
                    [folders addObject:current_folder];
                }

                return folders;
            }

            NSMutableArray<Folder*>* items = [NSMutableArray array];
            return items;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get Folders"];
                [[ToastStore instance] addToast:toast];
            });

            NSMutableArray<Folder*>* items = [NSMutableArray array];
            return items;
        }
    };
}

/**
 * @brief Creates a folder using the given name
 */
+ (void)cb_CreateFolder {
    NavigationPanel.instance.cb_createFolder = ^NSUUID* _Nullable(NSString* name) {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            size_t vault_count = v_inst.getVaultCount();

            if (vault_count < 1) {
                return nil;
            } else {
                std::expected<std::shared_ptr<Vault>, VaultManagerError> main_vault = 
                    v_inst.getVault(v_inst.getMainVault());
                    
                if (!main_vault.has_value()) {
                    return nil;
                }

                std::expected<ItemId, FolderError> folder_res = main_vault.value()
                    ->createFolder()
                    ->setName(clientwarden::utils::getSecureVector(name.UTF8String))
                     .commitItem();
                
                if (!folder_res.has_value()) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Unable to create folder offline"];
                        [[ToastStore instance] addToast:toast];
                    });
                    return nil;
                }

                return [[NSUUID alloc] initWithUUIDString:[NSString stringWithUTF8String:folder_res.value().c_str()]];
            }

            return nil;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Create Folder"];
                [[ToastStore instance] addToast:toast];
            });

            return nil;
        }
    };
}

/**
 * @brief Removes the folder with the provided uuid
 */
+ (void)cb_DeleteFolder {
    NavigationPanel.instance.cb_deleteFolder = ^BOOL(NSUUID* uuid) {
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

                std::string c_uuid = uuid.UUIDString.UTF8String;
                std::transform(c_uuid.begin(), c_uuid.end(), c_uuid.begin(), ::tolower);

                std::expected<void, FolderError> folder_res = main_vault.value()
                    ->getFolder(c_uuid)
                    ->deleteItem();
                
                if (!folder_res.has_value()) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Unable to delete folder"];
                        [[ToastStore instance] addToast:toast];
                    });
                    return NO;
                }

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Delete Folder"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Renames the folder with the given uuid to the given name.
 */
+ (void)cb_RenameFolder {
    NavigationPanel.instance.cb_renameFolder = ^BOOL(NSUUID* uuid, NSString* name) {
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

                std::string c_uuid = uuid.UUIDString.UTF8String;
                std::transform(c_uuid.begin(), c_uuid.end(), c_uuid.begin(), ::tolower);

                Botan::secure_vector<uint8_t> b_name = 
                    clientwarden::utils::getSecureVector(name.UTF8String);

                std::expected<void, FolderError> folder_res = main_vault.value()
                    ->getFolder(c_uuid)
                    ->setName(b_name)
                     .commitItem();
                
                if (!folder_res.has_value()) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Unable to rename folder"];
                        [[ToastStore instance] addToast:toast];
                    });
                    return NO;
                }

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Rename Folder"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

@end