#import "SidePanelBridge.h"
#import <Cocoa/Cocoa.h>
#import "clientwarden-Swift.h"
#include <boost/algorithm/string.hpp>
#include "CipherQuery/CipherQuery.h"
#include "GenericItem/GenericItem.h"
#include "LoginItem/LoginItem.h"
#include "CardItem/CardItem.h"
#include "IdentityItem/IdentityItem.h"
#include "NoteItem/NoteItem.h"
#include "SSHKeyItem/SSHKeyItem.h"
#include "BankAccountItem/BankAccountItem.h"
#include "DriversLicenseItem/DriversLicenseItem.h"
#include "PassportItem/PassportItem.h"
#include "Folder/Folder.h"
#include "PasswordGenerator/PasswordGenerator.h"
#include "Vault.h"

@implementation SidePanelBridge

/*
 * Setup Callbacks will be called inside of the swift class
 * onAppear. Setup Callbacks will setup all the necessary
 * callbacks for that class.
 */
+ (void)setupCallbacks {
    [self cb_favorite];
    [self cb_duplicate];
    [self cb_delete];
    [self cb_restore];
    [self cb_permDel];
    [self cb_archive];
    [self cb_unarchive];
    [self cb_moveToFolder];
    [self cb_deleteMultiple];
    [self cb_restoreMultiple];
    [self cb_permDelMultiple];
    [self cb_archiveMultiple];
    [self cb_unarchiveMultiple];
    [self cb_sidebar];
    [self cb_downloadAttachment];
    [self cb_uploadAttachment];
    [self cb_removeAttachment];
    [self cb_save];
    [self cb_genRandPasswd];
    [self cb_genSimplPasswd];
    [self cb_genPinPasswd];
}

/**
 * @brief Sets an item as a favorite
 */
+ (void)cb_favorite {
    SidePanel.instance.cb_favorite = ^BOOL(BOOL fav, NSUUID* uuid) {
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

                std::expected<ItemId, ItemError> item_res = main_vault.value()
                    ->getItem(c_uuid)
                    ->setFavorite((bool)fav)
                    ->commitItem();
                
                if (!item_res.has_value()) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Favorite Item"];
                        [[ToastStore instance] addToast:toast];
                    });
                    
                    return NO;
                }

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Favorite Item"];
                [[ToastStore instance] addToast:toast];
            });
            
            return NO;
        }
    };
}

/**
 * @brief Duplicates the Item
 */
+ (void)cb_duplicate {
    SidePanel.instance.cb_duplicate = ^ItemElement* _Nonnull(NSUUID* uuid, ItemType i_type) {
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

                std::string c_duplicated_id = "";
                Botan::secure_vector<uint8_t> b_name = "";
                ClientwardenImage* img = nil;

                if (i_type == ItemTypeLogin) {
                    std::vector<std::string> login_uris;

                    main_vault.value()
                        ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenLoginItem>(
                            c_uuid)
                        ->getWebsites(login_uris)
                        ->getName(b_name)
                        ->duplicate(c_duplicated_id);
                    
                    if (login_uris.size() != 0) {
                        std::expected<std::string, OrchestratorError> result = 
                            main_vault.value()->getOrchestrator()->downloadIcon(login_uris[0]);
                        
                        if (result.has_value()) {
                            NSString* path = [NSString stringWithUTF8String: result.value().c_str()];

                            img = [[ClientwardenImage alloc] initWithType:ImageTypeAppSupport path:path];
                        } else {
                            img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"globe"];
                        }
                    } else {
                        img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"globe"];
                    }

                    for (std::string& uri : login_uris) {
                        Botan::secure_scrub_memory(uri.data(), uri.size());
                        uri.clear();
                    }
                } else if (i_type == ItemTypeCard) {
                    main_vault.value()
                        ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenCardItem>(
                            c_uuid)
                        ->getName(b_name)
                        ->duplicate(c_duplicated_id);
                    
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"creditcard"];
                } else if (i_type == ItemTypeIdentity) {
                    main_vault.value()
                        ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenIdentityItem>(
                            c_uuid)
                        ->getName(b_name)
                        ->duplicate(c_duplicated_id);
                    
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"person.text.rectangle"];
                } else if (i_type == ItemTypeNote) {
                    main_vault.value()
                        ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenNoteItem>(
                            c_uuid)
                        ->getName(b_name)
                        ->duplicate(c_duplicated_id);
                    
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"pad.header"];
                } else if (i_type == ItemTypeSSHKey) {
                    main_vault.value()
                        ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenSSHKeyItem>(
                            c_uuid)
                        ->getName(b_name)
                        ->duplicate(c_duplicated_id);
                    
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"key.viewfinder"];
                }/** else if (i_type == ItemTypeBankAccount) {
                    v_inst.GetItem<ClientWarden::BankAccountItem>(c_uuid)
                        ->GetName(c_name)
                        ->Duplicate(c_dupUUID)
                        ->Close();
                    
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"dollarsign.circle"];
                } else if (i_type == ItemTypeDriversLicense) {
                    v_inst.GetItem<ClientWarden::DriversLicenseItem>(c_uuid)
                        ->GetName(c_name)
                        ->Duplicate(c_dupUUID)
                        ->Close();
                    
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"licenseplate"];
                } else if (i_type == ItemTypePassport) {
                    v_inst.GetItem<ClientWarden::PassportItem>(c_uuid)
                        ->GetName(c_name)
                        ->Duplicate(c_dupUUID)
                        ->Close();
                    
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"list.bullet.rectangle.portrait"];
                }*/ 
                /**
                 * @todo Add New Item Types
                */

                NSString* name = [[NSString alloc]
                                    initWithBytes:b_name.data()
                                    length:b_name.size()
                                    encoding:NSUTF8StringEncoding];;

                Botan::secure_scrub_memory(b_name.data(), b_name.size());

                NSUUID* duplicated_id = [[NSUUID alloc] initWithUUIDString: 
                    [NSString stringWithUTF8String: c_duplicated_id.c_str()]];

                return [[ItemElement alloc] initWithName:name uuid:duplicated_id type:i_type image:img];
            }

            return nil;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Duplicate Item"];
                [[ToastStore instance] addToast:toast];
            });

            return nil;
        }
    };
}

/**
 * @brief Deletes the item with the provided id.
 */
+ (void)cb_delete {
    SidePanel.instance.cb_delete = ^BOOL(NSUUID* uuid) {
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

                std::expected<void, ItemError> item_res = main_vault.value()
                    ->getItem(c_uuid)
                    ->binItem();
                
                if (!item_res.has_value()) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Bin Item"];
                        [[ToastStore instance] addToast:toast];
                    });
                    
                    return NO;
                }

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Bin Item"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Restores the item with the provided id from the bin.
 */
+ (void)cb_restore {
    SidePanel.instance.cb_restore = ^BOOL(NSUUID* uuid) {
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

                std::expected<void, ItemError> item_res = main_vault.value()
                    ->getItem(c_uuid)
                    ->unBinItem();
                
                if (!item_res.has_value()) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Restore Item"];
                        [[ToastStore instance] addToast:toast];
                    });
                    
                    return NO;
                }

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Restore Item"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Archives the item with the provided id.
 */
+ (void)cb_archive {
    SidePanel.instance.cb_archive = ^BOOL(NSUUID* uuid) {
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

                std::expected<void, ItemError> item_res = main_vault.value()
                    ->getItem(c_uuid)
                    ->archiveItem();
                
                if (!item_res.has_value()) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Archive Item"];
                        [[ToastStore instance] addToast:toast];
                    });
                    
                    return NO;
                }

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Archive Item"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Unarchives the item with the provided uuid.
 */
+ (void)cb_unarchive {
    SidePanel.instance.cb_unarchive = ^BOOL(NSUUID* uuid) {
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

                std::expected<void, ItemError> item_res = main_vault.value()
                    ->getItem(c_uuid)
                    ->unArchiveItem();
                
                if (!item_res.has_value()) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Failed to UnArchive Item"];
                        [[ToastStore instance] addToast:toast];
                    });
                    
                    return NO;
                }

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to UnArchive Item"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Permanently deletes the item with the provided uuid.
 */
+ (void)cb_permDel {
    SidePanel.instance.cb_permDel = ^BOOL(NSUUID* uuid) {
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

                std::expected<void, ItemError> item_res = main_vault.value()
                    ->getItem(c_uuid)
                    ->deleteItem();
                
                if (!item_res.has_value()) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Permanently Delete Item"];
                        [[ToastStore instance] addToast:toast];
                    });
                    
                    return NO;
                }

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Permanently Delete Item"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Moves the Item with the provided id to the folder with the provided folder id.
 */
+ (void)cb_moveToFolder {
    SidePanel.instance.cb_moveToFolder = ^BOOL(NSUUID* folderUUID, NSUUID* uuid) {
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

                std::string c_folder_uuid = folderUUID.UUIDString.UTF8String;
                std::transform(c_folder_uuid.begin(), c_folder_uuid.end(), c_folder_uuid.begin(), 
                    ::tolower);

                std::shared_ptr<clientwarden::GenericItem> g_item = main_vault.value()
                    ->getItem(c_uuid);
                
                std::vector<ItemId> group_ids;

                if (c_folder_uuid != "00000000-0000-0000-0000-000000000000") {
                    group_ids.push_back(c_folder_uuid);
                }

                g_item->setGroups(group_ids)
                    ->commitItem();

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to move Item to Folder"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Loops through a list of Item Ids and bins them.
 * @todo Use multi-deletion network API for this instead of using multiple separate network 
 *  requests.
 */
+ (void)cb_deleteMultiple {
    SidePanel.instance.cb_deleteMultiple = ^BOOL(NSArray<NSUUID*>* _Nonnull uuids) {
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

                for (NSUUID* uuid in uuids) {
                    std::string c_uuid = uuid.UUIDString.UTF8String;
                    std::transform(c_uuid.begin(), c_uuid.end(), c_uuid.begin(), ::tolower);

                    std::expected<void, ItemError> item_res = main_vault.value()
                        ->getItem(c_uuid)
                        ->binItem();
                    
                    if (!item_res.has_value()) {
                        dispatch_async(dispatch_get_main_queue(), ^{
                            Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Bin Items"];
                            [[ToastStore instance] addToast:toast];
                        });
                        
                        return NO;
                    }
                }

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Bin Items"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Loops through a list of Item Ids and restores them.
 * @todo Use multi-deletion network API for this instead of using multiple separate network 
 *  requests.
 */
+ (void)cb_restoreMultiple {
    SidePanel.instance.cb_restoreMultiple = ^BOOL(NSArray<NSUUID*>* _Nonnull uuids) {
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

                for (NSUUID* uuid in uuids) {
                    std::string c_uuid = uuid.UUIDString.UTF8String;
                    std::transform(c_uuid.begin(), c_uuid.end(), c_uuid.begin(), ::tolower);

                    std::expected<void, ItemError> item_res = main_vault.value()
                        ->getItem(c_uuid)
                        ->unBinItem();
                    
                    if (!item_res.has_value()) {
                        dispatch_async(dispatch_get_main_queue(), ^{
                            Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Restore Items"];
                            [[ToastStore instance] addToast:toast];
                        });
                        
                        return NO;
                    }
                }

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Restore Items"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Loops through a list of Item Ids and permanently deletes them.
 * @todo Use multi-deletion network API for this instead of using multiple separate network 
 *  requests.
 */
+ (void)cb_permDelMultiple {
    SidePanel.instance.cb_permDelMultiple = ^BOOL(NSArray<NSUUID*>* _Nonnull uuids) {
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

                for (NSUUID* uuid in uuids) {
                    std::string c_uuid = uuid.UUIDString.UTF8String;
                    std::transform(c_uuid.begin(), c_uuid.end(), c_uuid.begin(), ::tolower);

                    std::expected<void, ItemError> item_res = main_vault.value()
                        ->getItem(c_uuid)
                        ->deleteItem();
                    
                    if (!item_res.has_value()) {
                        dispatch_async(dispatch_get_main_queue(), ^{
                            Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Permanantly Delete Items"];
                            [[ToastStore instance] addToast:toast];
                        });
                        
                        return NO;
                    }
                }

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Permanantly Delete Items"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Loops through a list of Item Ids and archives them.
 * @todo Use multi-deletion network API for this instead of using multiple separate network 
 *  requests.
 */
+ (void)cb_archiveMultiple {
    SidePanel.instance.cb_archiveMultiple = ^BOOL(NSArray<NSUUID*>* _Nonnull uuids) {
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

                for (NSUUID* uuid in uuids) {
                    std::string c_uuid = uuid.UUIDString.UTF8String;
                    std::transform(c_uuid.begin(), c_uuid.end(), c_uuid.begin(), ::tolower);

                    std::expected<void, ItemError> item_res = main_vault.value()
                        ->getItem(c_uuid)
                        ->archiveItem();
                    
                    if (!item_res.has_value()) {
                        dispatch_async(dispatch_get_main_queue(), ^{
                            Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Archive Items"];
                            [[ToastStore instance] addToast:toast];
                        });
                        
                        return NO;
                    }
                }

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Archive Items"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Loops through a list of Item Ids and unarchives them.
 * @todo Use multi-deletion network API for this instead of using multiple separate network 
 *  requests.
 */
+ (void)cb_unarchiveMultiple {
    SidePanel.instance.cb_unarchiveMultiple = ^BOOL(NSArray<NSUUID*>* _Nonnull uuids) {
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

                for (NSUUID* uuid in uuids) {
                    std::string c_uuid = uuid.UUIDString.UTF8String;
                    std::transform(c_uuid.begin(), c_uuid.end(), c_uuid.begin(), ::tolower);

                    std::expected<void, ItemError> item_res = main_vault.value()
                        ->getItem(c_uuid)
                        ->unArchiveItem();
                    
                    if (!item_res.has_value()) {
                        dispatch_async(dispatch_get_main_queue(), ^{
                            Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Unarchive Items"];
                            [[ToastStore instance] addToast:toast];
                        });
                        
                        return NO;
                    }
                }

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Unarchive Items"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Super long func that finds and populates the sidebar with an item's info.
 * @todo Organise.
 */
static bool sidebar(NSUUID* uuid) {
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

            NSString* name = nil;
            ItemType type = ItemTypeLogin;
            ClientwardenImage* img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"questionmark.app.dashed"];
            NSUUID* folder_uuid = nil;
            bool favorite = false;
            bool reprompt = false;
            NSArray<GenericItemData*>* item_fields = [NSMutableArray array];
            NSArray<FieldItemData*>* custom_fields = [NSMutableArray array];
            NSArray<NSString*>* item_history = [NSMutableArray array];
            NSArray<PasswordHistoryItem*>* password_history = [NSMutableArray array];
            NSArray<AttachmentItemData*>* attachments = [NSMutableArray array];
            NSString* notes = nil;

            std::string c_uuid = uuid.UUIDString.UTF8String;
            std::transform(c_uuid.begin(), c_uuid.end(), c_uuid.begin(), ::tolower);

            std::shared_ptr<clientwarden::GenericItem> g_item = main_vault.value()
                ->getItem(c_uuid);

            Botan::secure_vector<uint8_t> b_name;
            std::vector<clientwarden::ItemId> c_groups;
            clientwarden::ItemType c_type;
            std::vector<clientwarden::CustomField> c_custom_fields;
            std::string c_creation = "";
            std::string c_modification = "";
            std::string c_deletion = "none";
            std::vector<clientwarden::ItemId> c_attach_ids;
            Botan::secure_vector<uint8_t> b_notes;

            g_item->getName(b_name)
                ->getReprompt(reprompt)
                ->getGroups(c_groups)
                ->getFavorite(favorite)
                ->getFields(c_custom_fields)
                ->getCreation(c_creation)
                ->getModification(c_modification)
                ->getDeletion(c_deletion)
                ->getNotes(b_notes)
                ->getType(c_type)
                ->getAttachmentIds(c_attach_ids);
                
            NSString* s_folder_uuid = [NSString stringWithUTF8String: c_folderID.c_str()];
            folder_uuid = [[NSUUID alloc] initWithUUIDString: s_folder_uuid];
                
            for (const clientwarden::ItemId& c_id : c_attach_ids) {
                NSString* uuid = [NSString stringWithUTF8String: c_id.c_str()];

                Botan::secure_vector<uint8_t> b_attach_name;

                g_item->getAttachmentName(c_id, b_attach_name);

                NSString* attach_name = [[NSString alloc] initWithBytes:b_attach_name.data()
                    length:b_attach_name.size()
                    encoding:NSUTF8StringEncoding];

                AttachmentItemData* attachment = [[AttachmentItemData alloc] initWithAttachID:uuid name:attach_name];

                Botan::secure_scrub_memory(b_attach_name.data(), b_attach_name.size());
                Botan::secure_scrub_memory(c_id.data(), c_id.size());

                [attachments addObject: attachment];
            }
            
            name = [[NSString alloc] initWithBytes:b_name.data()
                length:b_name.size()
                encoding:NSUTF8StringEncoding];
            
            notes = [[NSString alloc] initWithBytes:b_notes.data()
                length:b_notes.size()
                encoding:NSUTF8StringEncoding];

            Botan::secure_scrub_memory(b_name.data(), b_name.size());
            Botan::secure_scrub_memory(b_notes.data(), b_notes.size());

            switch (c_type) {
                case clientwarden::ItemType::Login:
                    type = ItemTypeLogin;
                    break;
                case clientwarden::ItemType::Card:
                    type = ItemTypeCard;
                    break;
                case clientwarden::ItemType::Identity:
                    type = ItemTypeIdentity;
                    break;
                case clientwarden::ItemType::Note:
                    type = ItemTypeNote;
                    break;
                case clientwarden::ItemType::SSHKey:
                    type = ItemTypeSSHKey;
                    break;
                case clientwarden::ItemType::BankAccount:
                    type = ItemTypeBankAccount;
                    break;
                case clientwarden::ItemType::DriversLicense:
                    type = ItemTypeDriversLicense;
                    break;
                case clientwarden::ItemType::Passport:
                    type = ItemTypePassport;
                    break;
                default:
                    type = ItemTypeNotes;
                    break;
            }

            for (clientwarden::CustomField& field : c_custom_fields) {
                NSString* title = [[NSString alloc] initWithBytes:field.name.data()
                    length:field.name.size()
                    encoding:NSUTF8StringEncoding];
                
                NSString* value = [[NSString alloc] initWithBytes:field.value.data()
                    length:field.value.size()
                    encoding:NSUTF8StringEncoding];
                
                FieldItemType type = (FieldItemType)((int)field.type);

                FieldItemData* field_item = [[FieldItemData alloc] initWithTitle:title value:value type:type];
                [customFields addObject:field_item];

                Botan::secure_scrub_memory(field.name.data(), field.name.size());
                Botan::secure_scrub_memory(field.value.data(), field.value.size());
            }

            NSString* creation = [NSString stringWithFormat:@"Creation: %s", c_creation.c_str()];
            [itemHistory addObject: creation];

            NSString* modification = [NSString stringWithFormat:@"Modification: %s", c_modification.c_str()];
            [itemHistory addObject: modification];

            if (c_deletion != "none") {
                NSString* deletion = [NSString stringWithFormat:@"Deletion: %s", c_deletion.c_str()];
                [itemHistory addObject: deletion];
            }

            if (c_type == clientwarden::ItemType::Login) {
                Botan::secure_vector<uint8_t> b_username;
                Botan::secure_vector<uint8_t> b_password;
                Botan::secure_vector<uint8_t> b_totp;
                std::vector<Botan::secure_vector<uint8_t>> b_websites;
                std::vector<clientwarden::PasswordHistory> c_password_history;

                main_vault.value()
                    ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenLoginItem>(c_uuid)
                    ->getUsername(b_username)
                    ->getPassword(b_password)
                    ->getTotpSecret(b_totp)
                    ->getWebsites(b_websites)
                    ->getPasswordHistory(c_password_history)

                NSString* username = [[[NSString alloc] initWithBytes:b_username.data()
                    length:b_username.size()
                    encoding:NSUTF8StringEncoding];
                NSString* password = [[NSString alloc] initWithBytes:b_password.data()
                    length:b_password.size()
                    encoding:NSUTF8StringEncoding];
                NSString* totp = [[NSString alloc] initWithBytes:b_totp.data()
                    length:b_totp.size()
                    encoding:NSUTF8StringEncoding];

                GenericItemData* username_item = [[GenericItemData alloc] initWithTitle: @"Username"
                                                                        value: username
                                                                        type:GenericItemTypeGeneric];

                GenericItemData* password_item = [[GenericItemData alloc] initWithTitle: @"Password"
                                                                        value: password
                                                                        type:GenericItemTypePassword];

                GenericItemData* totp_item = [[GenericItemData alloc] initWithTitle: @"Two Factor Authentication"
                                                                    value: totp
                                                                    type:GenericItemTypeTotp
                cb_getTOTP:^TOTPResult * _Nonnull {
                    clientwarden::vendor::bitwarden::TOTPCode code;

                    main_vault.value()
                        ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenLoginItem>(c_uuid)
                        ->getTotp(code);
                        
                    int64_t refresh_date = static_cast<int64_t>(
                        std::chrono::system_clock::to_time_t(code.remaining));
                    NSInteger max_timer = (NSInteger)code.period;
                    NSString* code_value = [NSString stringWithUTF8String: code.code.c_str()];

                    return [[TOTPResult alloc] initWithRefreshDate:refresh_date maxTimer:max_timer value:code_value];
                }];

                NSMutableArray<NSString*>* websites_array = [NSMutableArray arrayWithCapacity: b_websites.size()];

                if (b_websites.size() != 0) {
                    std::expected<std::string, OrchestratorError> result = 
                        main_vault.value()->getOrchestrator()->downloadIcon(b_websites[0]);
                    
                    if (result.has_value()) {
                        NSString* path = [NSString stringWithUTF8String: result.value().c_str()];

                        img = [[ClientwardenImage alloc] initWithType:ImageTypeAppSupport path:path];
                    } else {
                        img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"globe"];
                    }
                } else {
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"globe"];
                }

                for (Botan::secure_vector<uint8_t>& b_website : b_websites) {
                    NSString* website = [[NSString alloc] initWithBytes:b_website.data()
                        length:b_website.size()
                        encoding:NSUTF8StringEncoding];

                    [websites_array addObject: website];

                    Botan::secure_scrub_memory(b_website.data(), b_website.size());
                }

                NSString* websites = [websites_array componentsJoinedByString:@"\n"];

                GenericItemData* website_item = [[GenericItemData alloc] initWithTitle: @"Websites"
                                                                        value: websites
                                                                        type:GenericItemTypeWebsite];
                    
                [itemFields addObject: username_item];
                [itemFields addObject: password_item];
                [itemFields addObject: totp_item];
                [itemFields addObject: website_item];

                password_history = [NSMutableArray arrayWithCapacity: c_password_history.size()];

                for (clientwarden::PasswordHistory& c_password : c_password_history) {
                    NSString* pass = [[NSString alloc] initWithBytes:c_password.password.data()
                        length:c_password.password.size()
                        encoding:NSUTF8StringEncoding];
                    NSDate* date = [NSDate dateWithTimeIntervalSince1970: 
                        static_cast<NSTimeInterval>(std::chrono::system_clock::to_time_t(c_password.revision_date))];
                    NSString* s_date = [NSDateFormatter localizedStringFromDate:date
                                                        dateStyle:NSDateFormatterMediumStyle
                                                        timeStyle:NSDateFormatterShortStyle];
                    
                    PasswordHistoryItem* item = [[PasswordHistoryItem alloc] initWithDate:s_date password:pass];
                    [passwordHistory addObject: item];

                    Botan::secure_scrub_memory(c_password.password.data(), c_password.password.size());
                }
                    
                Botan::secure_scrub_memory(b_username.data(), b_username.size());
                Botan::secure_scrub_memory(b_password.data(), b_password.size());
                Botan::secure_scrub_memory(b_totp.data(), b_totp.size());
            } else if (c_type == ClientWarden::CipherType::Card) {
                Botan::secure_vector<uint8_t> b_brand;
                Botan::secure_vector<uint8_t> b_cardholder_name;
                Botan::secure_vector<uint8_t> b_code;
                Botan::secure_vector<uint8_t> b_exp_month;
                Botan::secure_vector<uint8_t> b_exp_year;
                Botan::secure_vector<uint8_t> b_number;

                main_vault.value()
                    ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenCardItem>(c_uuid)
                    ->getBrand(b_brand)
                    ->getCardholderName(b_cardholder_name)
                    ->getCode(b_code)
                    ->getExpMonth(b_exp_month)
                    ->getExpYear(b_exp_year)
                    ->getNumber(b_number);
                
                Botan::secure_vector<uint8_t> expiry;
                expiry.reserve(b_exp_month.size() + 1 + b_exp_year.size());
                expiry.insert(expiry.end(), b_exp_month.begin(), b_exp_month.end());
                expiry.push_back(static_cast<uint8_t>('/'));
                expiry.insert(expiry.end(), b_exp_year.begin(), b_exp_year.end());

                NSString* brand = [[NSString alloc] initWithBytes:b_brand.data()
                    length:b_brand.size()
                    encoding:NSUTF8StringEncoding];
                NSString* cardholderName = [[NSString alloc] initWithBytes:b_cardholder_name.data()
                    length:b_cardholder_name.size()
                    encoding:NSUTF8StringEncoding];
                NSString* code = [[NSString alloc] initWithBytes:b_code.data()
                    length:b_code.size()
                    encoding:NSUTF8StringEncoding];
                NSString* expiration = [[NSString alloc] initWithBytes:expiry.data()
                    length:expiry.size()
                    encoding:NSUTF8StringEncoding];
                NSString* number = [[NSString alloc] initWithBytes:b_number.data()
                    length:b_number.size()
                    encoding:NSUTF8StringEncoding];

                GenericItemData* brand_item = [[GenericItemData alloc] initWithTitle: @"Brand"
                                                                    value: brand
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* cardholder_name_item = [[GenericItemData alloc] initWithTitle: @"Cardholder Name"
                                                                            value: cardholderName
                                                                            type:GenericItemTypeGeneric];

                GenericItemData* number_item = [[GenericItemData alloc] initWithTitle: @"Number"
                                                                    value: number
                                                                    type:GenericItemTypePassword];

                GenericItemData* code_item = [[GenericItemData alloc] initWithTitle: @"Code"
                                                                    value: code
                                                                    type:GenericItemTypePassword];

                GenericItemData* expiration_item = [[GenericItemData alloc] initWithTitle: @"Expiration Date"
                                                                        value: expiration
                                                                        type:GenericItemTypeDate];
                    
                [itemFields addObject: brand_item];
                [itemFields addObject: cardholder_name_item];
                [itemFields addObject: number_item];
                [itemFields addObject: code_item];
                [itemFields addObject: expiration_item];

                img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"creditcard"];
                
                Botan::secure_scrub_memory(b_brand.data(), b_brand.size());
                Botan::secure_scrub_memory(b_cardholder_name.data(), b_cardholder_name.size());
                Botan::secure_scrub_memory(b_code.data(), b_code.size());
                Botan::secure_scrub_memory(b_exp_month.data(), b_exp_month.size());
                Botan::secure_scrub_memory(b_exp_year.data(), b_exp_year.size());
                Botan::secure_scrub_memory(expiry.data(), expiry.size());
                Botan::secure_scrub_memory(b_number.data(), b_number.size());
            } else if (c_type == ClientWarden::CipherType::Identity) {
                Botan::secure_vector<uint8_t> b_addr1;
                Botan::secure_vector<uint8_t> b_addr2;
                Botan::secure_vector<uint8_t> b_addr3;
                Botan::secure_vector<uint8_t> b_city;
                Botan::secure_vector<uint8_t> b_company;
                Botan::secure_vector<uint8_t> b_country;
                Botan::secure_vector<uint8_t> b_email;
                Botan::secure_vector<uint8_t> b_first_name;
                Botan::secure_vector<uint8_t> b_middle_name;
                Botan::secure_vector<uint8_t> b_last_name;
                Botan::secure_vector<uint8_t> b_license_num;
                Botan::secure_vector<uint8_t> b_passport_num;
                Botan::secure_vector<uint8_t> b_phone;
                Botan::secure_vector<uint8_t> b_postal_code;
                Botan::secure_vector<uint8_t> b_ssn;
                Botan::secure_vector<uint8_t> b_state;
                Botan::secure_vector<uint8_t> b_title;
                Botan::secure_vector<uint8_t> b_username;

                main_vault.value()
                    ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenIdentityItem>(c_uuid)
                    ->getAddress1(b_addr1)
                    ->getAddress2(b_addr2)
                    ->getAddress3(b_addr3)
                    ->getCity(b_city)
                    ->getCompany(b_company)
                    ->getCountry(b_country)
                    ->getEmail(b_email)
                    ->getFirstName(b_first_name)
                    ->getLastName(b_last_name)
                    ->getLicenceNumber(b_license_num)
                    ->getMiddleName(b_middle_name)
                    ->getPassportNumber(b_passport_num)
                    ->getPhone(b_phone)
                    ->getPostalCode(b_postal_code)
                    ->getSSN(b_ssn)
                    ->getState(b_state)
                    ->getTitle(b_title)
                    ->getUsername(b_username);
                
                Botan::secure_vector<uint8_t> b_locality;
                expiry.reserve(b_postal_code.size() + 2 + b_city.size() + 2 + b_state.size() + 2 + b_country.size());
                expiry.insert(expiry.end(), b_postal_code.begin(), b_postal_code.end());
                expiry.push_back(static_cast<uint8_t>(','));
                expiry.push_back(static_cast<uint8_t>(' '));
                expiry.insert(expiry.end(), b_city.begin(), b_city.end());
                expiry.push_back(static_cast<uint8_t>(','));
                expiry.push_back(static_cast<uint8_t>(' '));
                expiry.insert(expiry.end(), b_state.begin(), b_state.end());
                expiry.push_back(static_cast<uint8_t>(','));
                expiry.push_back(static_cast<uint8_t>(' '));
                expiry.insert(expiry.end(), b_country.begin(), b_country.end());

                NSString* addr1 = [[NSString alloc] initWithBytes:b_addr1.data()
                    length:b_addr1.size()
                    encoding:NSUTF8StringEncoding];
                NSString* addr2 = [[NSString alloc] initWithBytes:b_addr2.data()
                    length:b_addr2.size()
                    encoding:NSUTF8StringEncoding];
                NSString* addr3 = [[NSString alloc] initWithBytes:b_addr3.data()
                    length:b_addr3.size()
                    encoding:NSUTF8StringEncoding];
                NSString* locality = [[NSString alloc] initWithBytes:b_locality.data()
                    length:b_locality.size()
                    encoding:NSUTF8StringEncoding];
                NSString* company = [[NSString alloc] initWithBytes:b_company.data()
                    length:b_company.size()
                    encoding:NSUTF8StringEncoding];
                NSString* email = [[NSString alloc] initWithBytes:b_email.data()
                    length:b_email.size()
                    encoding:NSUTF8StringEncoding];
                NSString* title = [[NSString alloc] initWithBytes:b_title.data()
                    length:b_title.size()
                    encoding:NSUTF8StringEncoding];
                NSString* first_name = [[NSString alloc] initWithBytes:b_first_name.data()
                    length:b_first_name.size()
                    encoding:NSUTF8StringEncoding];
                NSString* middle_name = [[NSString alloc] initWithBytes:b_middle_name.data()
                    length:b_middle_name.size()
                    encoding:NSUTF8StringEncoding];
                NSString* last_name = [[NSString alloc] initWithBytes:b_last_name.data()
                    length:b_last_name.size()
                    encoding:NSUTF8StringEncoding];
                NSString* license_num = [[NSString alloc] initWithBytes:b_license_num.data()
                    length:b_license_num.size()
                    encoding:NSUTF8StringEncoding];
                NSString* passport_num = [[NSString alloc] initWithBytes:b_passport_num.data()
                    length:b_passport_num.size()
                    encoding:NSUTF8StringEncoding];
                NSString* phone = [[NSString alloc] initWithBytes:b_phone.data()
                    length:b_phone.size()
                    encoding:NSUTF8StringEncoding];
                NSString* ssn = [[NSString alloc] initWithBytes:b_ssn.data()
                    length:b_ssn.size()
                    encoding:NSUTF8StringEncoding];
                NSString* username = [[NSString alloc] initWithBytes:b_username.data()
                    length:b_username.size()
                    encoding:NSUTF8StringEncoding];

                GenericItemData* email_item = [[GenericItemData alloc] initWithTitle: @"Email"
                                                                    value: email
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* name_item = [[GenericItemData alloc] initWithTitle: @"Name"
                                                                    value: title
                                                                    value_1: first_name
                                                                    value_2: middle_name
                                                                    value_3: last_name];

                GenericItemData* username_item = [[GenericItemData alloc] initWithTitle: @"Username"
                                                                        value: username
                                                                        type:GenericItemTypeGeneric];

                GenericItemData* company_item = [[GenericItemData alloc] initWithTitle: @"Company"
                                                                        value: company
                                                                        type:GenericItemTypeGeneric];

                GenericItemData* phone_item = [[GenericItemData alloc] initWithTitle: @"Phone"
                                                                    value: phone
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* ssn_item = [[GenericItemData alloc] initWithTitle: @"SSN"
                                                                    value: ssn
                                                                    type:GenericItemTypePassword];

                GenericItemData* passport_num_item = [[GenericItemData alloc] initWithTitle: @"Passport Number"
                                                                            value: passport_num
                                                                            type:GenericItemTypePassword];

                GenericItemData* license_num_item = [[GenericItemData alloc] initWithTitle: @"Licence Number"
                                                                        value: license_num
                                                                        type:GenericItemTypeGeneric];

                GenericItemData* addr1_item = [[GenericItemData alloc] initWithTitle: @"Address 1"
                                                                    value: addr1
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* addr2_item = [[GenericItemData alloc] initWithTitle: @"Address 2"
                                                                    value: addr2
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* addr3_item = [[GenericItemData alloc] initWithTitle: @"Address 3"
                                                                    value: addr3
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* locality_item = [[GenericItemData alloc] initWithTitle: @"Locality"
                                                                        value: locality
                                                                        type:GenericItemTypeGeneric];
                    
                [itemFields addObject: name_item];
                [itemFields addObject: username_item];
                [itemFields addObject: company_item];
                [itemFields addObject: ssn_item];
                [itemFields addObject: passport_num_item];
                [itemFields addObject: license_num_item];
                [itemFields addObject: email_item];
                [itemFields addObject: phone_item];
                [itemFields addObject: addr1_item];
                [itemFields addObject: addr2_item];
                [itemFields addObject: addr3_item];
                [itemFields addObject: locality_item];

                img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"person.text.rectangle"];

                Botan::secure_scrub_memory(b_addr1.data(), b_addr1.size());
                Botan::secure_scrub_memory(b_addr2.data(), b_addr2.size());
                Botan::secure_scrub_memory(b_addr3.data(), b_addr3.size());
                Botan::secure_scrub_memory(b_city.data(), b_city.size());
                Botan::secure_scrub_memory(b_company.data(), b_company.size());
                Botan::secure_scrub_memory(b_country.data(), b_country.size());
                Botan::secure_scrub_memory(b_email.data(), b_email.size());
                Botan::secure_scrub_memory(b_first_name.data(), b_first_name.size());
                Botan::secure_scrub_memory(b_middle_name.data(), b_middle_name.size());
                Botan::secure_scrub_memory(b_last_name.data(), b_last_name.size());
                Botan::secure_scrub_memory(b_license_num.data(), b_license_num.size());
                Botan::secure_scrub_memory(b_passport_num.data(), b_passport_num.size());
                Botan::secure_scrub_memory(b_phone.data(), b_phone.size());
                Botan::secure_scrub_memory(b_postal_code.data(), b_postal_code.size());
                Botan::secure_scrub_memory(b_ssn.data(), b_ssn.size());
                Botan::secure_scrub_memory(b_state.data(), b_state.size());
                Botan::secure_scrub_memory(b_title.data(), b_title.size());
                Botan::secure_scrub_memory(b_username.data(), b_username.size());
                Botan::secure_scrub_memory(b_locality.data(), b_locality.size());
            } else if (c_type == ClientWarden::CipherType::Note) {
                img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"pad.header"];
            } else if (c_type == ClientWarden::CipherType::SSHKey) {
                Botan::secure_vector<uint8_t> b_fingerprint;
                Botan::secure_vector<uint8_t> b_priv_key;
                Botan::secure_vector<uint8_t> b_pub_key;

                main_vault.value()
                    ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenSSHKeyItem>(c_uuid)
                    ->getFingerprint(b_fingerprint)
                    ->getPrivateKey(b_priv_key)
                    ->getPublicKey(b_pub_key);

                NSString* fingerprint = [[NSString alloc] initWithBytes:b_fingerprint.data()
                    length:b_fingerprint.size()
                    encoding:NSUTF8StringEncoding];
                NSString* priv_key = [[NSString alloc] initWithBytes:b_priv_key.data()
                    length:b_priv_key.size()
                    encoding:NSUTF8StringEncoding];
                NSString* pub_key = [[NSString alloc] initWithBytes:b_pub_key.data()
                    length:b_pub_key.size()
                    encoding:NSUTF8StringEncoding];

                GenericItemData* fingerprint_item = [[GenericItemData alloc] initWithTitle: @"Fingerprint"
                                                                            value: fingerprint
                                                                            type:GenericItemTypeGeneric];

                GenericItemData* priv_key_item = [[GenericItemData alloc] initWithTitle: @"Private Key"
                                                                        value: priv_key
                                                                        type:GenericItemTypeMl_password];

                GenericItemData* pub_key_item = [[GenericItemData alloc] initWithTitle: @"Public Key"
                                                                    value: pub_key
                                                                    type:GenericItemTypePassword];
                    
                [itemFields addObject: fingerprint_item];
                [itemFields addObject: priv_key_item];
                [itemFields addObject: pub_key_item];

                img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"key.viewfinder"];
                    
                Botan::secure_scrub_memory(b_fingerprint.data(), b_fingerprint.size());
                Botan::secure_scrub_memory(b_priv_key.data(), b_priv_key.size());
                Botan::secure_scrub_memory(b_pub_key.data(), b_pub_key.size());
            }/* else if (c_type == ClientWarden::CipherType::BankAccount) {
                std::string c_bankName = "";
                std::string c_nameOnAccount = "";
                std::string c_accountType = "";
                std::string c_accountNumber = "";
                std::string c_routingNumber = "";
                std::string c_branchNumber = "";
                std::string c_pin = "";
                std::string c_swiftCode = "";
                std::string c_iban = "";
                std::string c_bankContactPhone = "";

                v_inst.GetItem<ClientWarden::BankAccountItem>(c_uuid)
                    ->GetBankName(c_bankName)
                    ->GetNameOnAccount(c_nameOnAccount)
                    ->GetAccountType(c_accountType)
                    ->GetAccountNumber(c_accountNumber)
                    ->GetRoutingNumber(c_routingNumber)
                    ->GetBranchNumber(c_branchNumber)
                    ->GetPin(c_pin)
                    ->GetSwiftCode(c_swiftCode)
                    ->GetIBAN(c_iban)
                    ->GetBankContactPhone(c_bankContactPhone)
                    ->Close();

                NSString* bankName = [NSString stringWithUTF8String: c_bankName.c_str()];
                NSString* nameOnAccount = [NSString stringWithUTF8String: c_nameOnAccount.c_str()];
                NSString* accountType = [NSString stringWithUTF8String: c_accountType.c_str()];
                NSString* accountNumber = [NSString stringWithUTF8String: c_accountNumber.c_str()];
                NSString* routingNumber = [NSString stringWithUTF8String: c_routingNumber.c_str()];
                NSString* branchNumber = [NSString stringWithUTF8String: c_branchNumber.c_str()];
                NSString* pin = [NSString stringWithUTF8String: c_pin.c_str()];
                NSString* swiftCode = [NSString stringWithUTF8String: c_swiftCode.c_str()];
                NSString* iban = [NSString stringWithUTF8String: c_iban.c_str()];
                NSString* bankContactPhone = [NSString stringWithUTF8String: c_bankContactPhone.c_str()];

                GenericItemData* bankNameItem = [[GenericItemData alloc] initWithTitle: @"Bank Name"
                                                                    value: bankName
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* nameOnAccountItem = [[GenericItemData alloc] initWithTitle: @"Name On Account"
                                                                    value: nameOnAccount
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* accountTypeItem = [[GenericItemData alloc] initWithTitle: @"Account Type"
                                                                    value: accountType
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* accountNumberItem = [[GenericItemData alloc] initWithTitle: @"Account Number"
                                                                    value: accountNumber
                                                                    type:GenericItemTypePassword];

                GenericItemData* routingNumberItem = [[GenericItemData alloc] initWithTitle: @"Routing Number"
                                                                    value: routingNumber
                                                                    type:GenericItemTypePassword];

                GenericItemData* branchNumberItem = [[GenericItemData alloc] initWithTitle: @"Branch Number"
                                                                    value: branchNumber
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* pinItem = [[GenericItemData alloc] initWithTitle: @"Pin"
                                                                    value: pin
                                                                    type:GenericItemTypePassword];

                GenericItemData* swiftCodeItem = [[GenericItemData alloc] initWithTitle: @"Swift Code"
                                                                    value: swiftCode
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* ibanItem = [[GenericItemData alloc] initWithTitle: @"IBAN"
                                                                    value: iban
                                                                    type:GenericItemTypePassword];

                GenericItemData* bankContactPhoneItem = [[GenericItemData alloc] initWithTitle: @"Bank Contact Phone"
                                                                    value: bankContactPhone
                                                                    type:GenericItemTypeGeneric];
                    
                [itemFields addObject: bankNameItem];
                [itemFields addObject: nameOnAccountItem];
                [itemFields addObject: accountTypeItem];
                [itemFields addObject: accountNumberItem];
                [itemFields addObject: routingNumberItem];
                [itemFields addObject: branchNumberItem];
                [itemFields addObject: pinItem];
                [itemFields addObject: swiftCodeItem];
                [itemFields addObject: ibanItem];
                [itemFields addObject: bankContactPhoneItem];

                img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"dollarsign.circle"];
                
                OPENSSL_cleanse(c_bankName.data(), c_bankName.size());
                c_bankName.clear();
                OPENSSL_cleanse(c_nameOnAccount.data(), c_nameOnAccount.size());
                c_nameOnAccount.clear();
                OPENSSL_cleanse(c_accountType.data(), c_accountType.size());
                c_accountType.clear();
                OPENSSL_cleanse(c_accountNumber.data(), c_accountNumber.size());
                c_accountNumber.clear();
                OPENSSL_cleanse(c_routingNumber.data(), c_routingNumber.size());
                c_routingNumber.clear();
                OPENSSL_cleanse(c_branchNumber.data(), c_branchNumber.size());
                c_branchNumber.clear();
                OPENSSL_cleanse(c_pin.data(), c_pin.size());
                c_pin.clear();
                OPENSSL_cleanse(c_swiftCode.data(), c_swiftCode.size());
                c_swiftCode.clear();
                OPENSSL_cleanse(c_iban.data(), c_iban.size());
                c_iban.clear();
                OPENSSL_cleanse(c_bankContactPhone.data(), c_bankContactPhone.size());
                c_bankContactPhone.clear();
            } else if (c_type == ClientWarden::CipherType::DriversLicense) {
                std::string c_firstName = "";
                std::string c_middleName = "";
                std::string c_lastName = "";
                std::string c_dateOfBirth = "";
                std::string c_licenseNumber = "";
                std::string c_issuingCountry = "";
                std::string c_issuingState = "";
                std::string c_issueDate = "";
                std::string c_expirationDate = "";
                std::string c_issuingAuthority = "";
                std::string c_licenseClass = "";

                v_inst.GetItem<ClientWarden::DriversLicenseItem>(c_uuid)
                    ->GetFirstName(c_firstName)
                    ->GetMiddleName(c_middleName)
                    ->GetLastName(c_lastName)
                    ->GetDateOfBirth(c_dateOfBirth)
                    ->GetLicenseNumber(c_licenseNumber)
                    ->GetIssuingCountry(c_issuingCountry)
                    ->GetIssuingState(c_issuingState)
                    ->GetIssueDate(c_issueDate)
                    ->GetExpirationDate(c_expirationDate)
                    ->GetIssuingAuthority(c_issuingAuthority)
                    ->GetLicenseClass(c_licenseClass)
                    ->Close();

                NSString* firstName = [NSString stringWithUTF8String: c_firstName.c_str()];
                NSString* middleName = [NSString stringWithUTF8String: c_middleName.c_str()];
                NSString* lastName = [NSString stringWithUTF8String: c_lastName.c_str()];
                NSString* dateOfBirth = [NSString stringWithUTF8String: c_dateOfBirth.c_str()];
                NSString* licenseNumber = [NSString stringWithUTF8String: c_licenseNumber.c_str()];
                NSString* issuingCountry = [NSString stringWithUTF8String: c_issuingCountry.c_str()];
                NSString* issuingState = [NSString stringWithUTF8String: c_issuingState.c_str()];
                NSString* issueDate = [NSString stringWithUTF8String: c_issueDate.c_str()];
                NSString* expirationDate = [NSString stringWithUTF8String: c_expirationDate.c_str()];
                NSString* issuingAuthority = [NSString stringWithUTF8String: c_issuingAuthority.c_str()];
                NSString* licenseClass = [NSString stringWithUTF8String: c_licenseClass.c_str()];

                GenericItemData* nameItem = [[GenericItemData alloc] initWithTitle: @"Name"
                                                                    value: firstName
                                                                    value_1: middleName
                                                                    value_2: lastName];

                GenericItemData* dateOfBirthItem = [[GenericItemData alloc] initWithTitle: @"Date of Birth"
                                                                    value: dateOfBirth
                                                                    type:GenericItemTypeDate_3];

                GenericItemData* licenseNumberItem = [[GenericItemData alloc] initWithTitle: @"License Number"
                                                                    value: licenseNumber
                                                                    type:GenericItemTypePassword];

                GenericItemData* issuingCountryItem = [[GenericItemData alloc] initWithTitle: @"Issuing Country"
                                                                    value: issuingCountry
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* issuingStateItem = [[GenericItemData alloc] initWithTitle: @"Issuing State"
                                                                    value: issuingState
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* issueDateItem = [[GenericItemData alloc] initWithTitle: @"Issuing Date"
                                                                    value: issueDate
                                                                    type:GenericItemTypeDate_3];

                GenericItemData* expirationDateItem = [[GenericItemData alloc] initWithTitle: @"Expiration Date"
                                                                    value: expirationDate
                                                                    type:GenericItemTypeDate_3];

                GenericItemData* issuingAuthorityItem = [[GenericItemData alloc] initWithTitle: @"Issuing Authority"
                                                                    value: issuingAuthority
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* licenseClassItem = [[GenericItemData alloc] initWithTitle: @"License Class"
                                                                    value: licenseClass
                                                                    type:GenericItemTypeGeneric];
                    
                [itemFields addObject: nameItem];
                [itemFields addObject: dateOfBirthItem];
                [itemFields addObject: licenseNumberItem];
                [itemFields addObject: issuingCountryItem];
                [itemFields addObject: issuingStateItem];
                [itemFields addObject: issueDateItem];
                [itemFields addObject: expirationDateItem];
                [itemFields addObject: issuingAuthorityItem];
                [itemFields addObject: licenseClassItem];

                img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"licenseplate"];
                
                OPENSSL_cleanse(c_firstName.data(), c_firstName.size());
                c_firstName.clear();
                OPENSSL_cleanse(c_middleName.data(), c_middleName.size());
                c_middleName.clear();
                OPENSSL_cleanse(c_lastName.data(), c_lastName.size());
                c_lastName.clear();
                OPENSSL_cleanse(c_dateOfBirth.data(), c_dateOfBirth.size());
                c_dateOfBirth.clear();
                OPENSSL_cleanse(c_licenseNumber.data(), c_licenseNumber.size());
                c_licenseNumber.clear();
                OPENSSL_cleanse(c_issuingCountry.data(), c_issuingCountry.size());
                c_issuingCountry.clear();
                OPENSSL_cleanse(c_issuingState.data(), c_issuingState.size());
                c_issuingState.clear();
                OPENSSL_cleanse(c_issueDate.data(), c_issueDate.size());
                c_issueDate.clear();
                OPENSSL_cleanse(c_expirationDate.data(), c_expirationDate.size());
                c_expirationDate.clear();
                OPENSSL_cleanse(c_issuingAuthority.data(), c_issuingAuthority.size());
                c_issuingAuthority.clear();
                OPENSSL_cleanse(c_licenseClass.data(), c_licenseClass.size());
                c_licenseClass.clear();
            } else if (c_type == ClientWarden::CipherType::Passport) {
                /*
                * TODO: Implement Passport
                /
                std::string c_surname = "";
                std::string c_givenName = "";
                std::string c_dateOfBirth = "";
                std::string c_sex = "";
                std::string c_birthPlace = "";
                std::string c_nationality = "";
                std::string c_issuingCountry = "";
                std::string c_passportNumber = "";
                std::string c_passportType = "";
                std::string c_nationalIdentificationNumber = "";
                std::string c_issuingAuthority = "";
                std::string c_issueDate = "";
                std::string c_expirationDate = "";

                v_inst.GetItem<ClientWarden::PassportItem>(c_uuid)
                    ->GetSurname(c_surname)
                    ->GetGivenName(c_givenName)
                    ->GetDateOfBirth(c_dateOfBirth)
                    ->GetSex(c_sex)
                    ->GetBirthPlace(c_birthPlace)
                    ->GetNationality(c_nationality)
                    ->GetIssuingCountry(c_issuingCountry)
                    ->GetPassportNumber(c_passportNumber)
                    ->GetPassportType(c_passportType)
                    ->GetNationalIdentificationNumber(c_nationalIdentificationNumber)
                    ->GetIssuingAuthority(c_issuingAuthority)
                    ->GetIssueDate(c_issueDate)
                    ->GetExpirationDate(c_expirationDate)
                    ->Close();

                NSString* surname = [NSString stringWithUTF8String: c_surname.c_str()];
                NSString* givenName = [NSString stringWithUTF8String: c_givenName.c_str()];
                NSString* dateOfBirth = [NSString stringWithUTF8String: c_dateOfBirth.c_str()];
                NSString* sex = [NSString stringWithUTF8String: c_sex.c_str()];
                NSString* birthPlace = [NSString stringWithUTF8String: c_birthPlace.c_str()];
                NSString* nationality = [NSString stringWithUTF8String: c_nationality.c_str()];
                NSString* issuingCountry = [NSString stringWithUTF8String: c_issuingCountry.c_str()];
                NSString* passportNumber = [NSString stringWithUTF8String: c_passportNumber.c_str()];
                NSString* passportType = [NSString stringWithUTF8String: c_passportType.c_str()];
                NSString* nationalIdentificationNumber = [NSString stringWithUTF8String: c_nationalIdentificationNumber.c_str()];
                NSString* issuingAuthority = [NSString stringWithUTF8String: c_issuingAuthority.c_str()];
                NSString* issueDate = [NSString stringWithUTF8String: c_issueDate.c_str()];
                NSString* expirationDate = [NSString stringWithUTF8String: c_expirationDate.c_str()];

                GenericItemData* nameItem = [[GenericItemData alloc] initWithTitle: @"Name"
                                                                    value: givenName
                                                                    value_1: surname];

                GenericItemData* dateOfBirthItem = [[GenericItemData alloc] initWithTitle: @"Date Of Birth"
                                                                    value: dateOfBirth
                                                                    type:GenericItemTypeDate_3];

                GenericItemData* sexItem = [[GenericItemData alloc] initWithTitle: @"Sex"
                                                                    value: sex
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* birthPlaceItem = [[GenericItemData alloc] initWithTitle: @"Birth Place"
                                                                    value: birthPlace
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* nationalityItem = [[GenericItemData alloc] initWithTitle: @"Nationality"
                                                                    value: nationality
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* issuingCountryItem = [[GenericItemData alloc] initWithTitle: @"Issuing Country"
                                                                    value: issuingCountry
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* passportNumberItem = [[GenericItemData alloc] initWithTitle: @"Passport Number"
                                                                    value: passportNumber
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* passportTypeItem = [[GenericItemData alloc] initWithTitle: @"Passport Type"
                                                                    value: passportType
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* nationalIdentificationNumberItem = [[GenericItemData alloc] initWithTitle: @"National Identification Number"
                                                                    value: nationalIdentificationNumber
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* issuingAuthorityItem = [[GenericItemData alloc] initWithTitle: @"Issuing Authority"
                                                                    value: issuingAuthority
                                                                    type:GenericItemTypeGeneric];

                GenericItemData* issueDateItem = [[GenericItemData alloc] initWithTitle: @"Issue Date"
                                                                    value: issueDate
                                                                    type:GenericItemTypeDate_3];

                GenericItemData* expirationDateItem = [[GenericItemData alloc] initWithTitle: @"Expiration Date"
                                                                    value: expirationDate
                                                                    type:GenericItemTypeDate_3];
                    
                [itemFields addObject: nameItem];
                [itemFields addObject: dateOfBirthItem];
                [itemFields addObject: sexItem];
                [itemFields addObject: birthPlaceItem];
                [itemFields addObject: nationalityItem];
                [itemFields addObject: issuingCountryItem];
                [itemFields addObject: passportNumberItem];
                [itemFields addObject: passportTypeItem];
                [itemFields addObject: nationalIdentificationNumberItem];
                [itemFields addObject: issuingAuthorityItem];
                [itemFields addObject: issueDateItem];
                [itemFields addObject: expirationDateItem];

                img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"list.bullet.rectangle.portrait"];
                
                OPENSSL_cleanse(c_surname.data(), c_surname.size());
                c_surname.clear();
                OPENSSL_cleanse(c_givenName.data(), c_givenName.size());
                c_givenName.clear();
                OPENSSL_cleanse(c_dateOfBirth.data(), c_dateOfBirth.size());
                c_dateOfBirth.clear();
                OPENSSL_cleanse(c_sex.data(), c_sex.size());
                c_sex.clear();
                OPENSSL_cleanse(c_birthPlace.data(), c_birthPlace.size());
                c_birthPlace.clear();
                OPENSSL_cleanse(c_nationality.data(), c_nationality.size());
                c_nationality.clear();
                OPENSSL_cleanse(c_issuingCountry.data(), c_issuingCountry.size());
                c_issuingCountry.clear();
                OPENSSL_cleanse(c_passportNumber.data(), c_passportNumber.size());
                c_passportNumber.clear();
                OPENSSL_cleanse(c_passportType.data(), c_passportType.size());
                c_passportType.clear();
                OPENSSL_cleanse(c_nationalIdentificationNumber.data(), c_nationalIdentificationNumber.size());
                c_nationalIdentificationNumber.clear();
                OPENSSL_cleanse(c_issuingAuthority.data(), c_issuingAuthority.size());
                c_issuingAuthority.clear();
                OPENSSL_cleanse(c_issueDate.data(), c_issueDate.size());
                c_issueDate.clear();
                OPENSSL_cleanse(c_expirationDate.data(), c_expirationDate.size());
                c_expirationDate.clear();
            }@todo add more item types */

            [SidePanel.instance viewItemWithName:name uuid:uuid type:type icon:img repromptItem:reprompt folderUUID:folder_uuid favorite:favorite 
                                itemFields:item_fields customFields:custom_fields itemHistory:item_history passwordHistory:password_history 
                                attachmentItems:attachments notes:notes];

            return true;
        }

        return false;
    } catch (...) {
        dispatch_async(dispatch_get_main_queue(), ^{
            Toast* toast = [[Toast alloc] initWithMessage:@"Failed to View Item"];
            [[ToastStore instance] addToast:toast];
        });

        return false;
    }
}

+ (void)cb_sidebar {
    SidePanel.instance.cb_sidebar = ^BOOL(NSUUID* uuid) {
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

            bool is_reprompt = false;

            main_vault.value()
                ->getItem(c_uuid)
                ->getReprompt(is_reprompt);
            
            if (is_reprompt) {
                [SidePanel.instance closeItem];
                SidePanel.instance.isReprompt = true;
                SidePanel.instance.repromptFailed = false;
                SidePanel.instance.uuid = uuid;
                SidePanel.instance.repromptPassword = @"";
                return YES;
            }

            return (BOOL)sidebar(uuid);
        }

        return NO;
    };

    SidePanel.instance.cb_sidebarReprompt = ^BOOL(NSUUID* uuid, NSString* password) {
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

            std::string c_password = password.UTF8String;
            Botan::secure_vector<uint8_t> b_password = 
                clientwarden::utils::getSecureVector(c_password);
            
            std::expected<bool, clientwarden::AuthResult> checkReprompt = 
                main_vault.value()->checkReprompt(b_password);
        
            Botan::secure_scrub_memory(c_password.data(), c_password.size());
            Botan::secure_scrub_memory(b_password.data(), b_password.size());

            if (!checkReprompt.has_value() || 
                (checkReprompt.has_value() && checkReprompt.value() 
                    != clientwarden::AuthResult::Success)) {
                SidePanel.instance.isReprompt = false;
                SidePanel.instance.repromptFailed = false;

                return (BOOL)sidebar(uuid);
            } else {
                SidePanel.instance.repromptFailed = true;

                return YES;
            }
        }

        return NO;
    };
}

/**
 * @brief Download Attachment uses a UUID and attachID to get the attachment from the selected item 
 * and use an item picker to determine where to save the item and save the item while updating the 
 * progress bar of the download
 */
+ (void)cb_downloadAttachment {
    SidePanel.instance.cb_downloadAttachment = ^BOOL(NSUUID* uuid, NSString* attachID) {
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

                std::string c_attach_id = attachID.UTF8String;

                Botan::secure_vector<uint8_t> b_attach_name;

                main_vault.value()
                    ->getItem(c_uuid)
                    ->getAttachmentName(c_attach_id, b_attach_name);

                NSSavePanel* panel = [NSSavePanel savePanel];
                panel.nameFieldStringValue = [[NSString alloc] initWithBytes:b_attach_name.data()
                    length:b_attach_name.size()
                    encoding:NSUTF8StringEncoding];
                panel.canCreateDirectories = YES;

                [panel beginWithCompletionHandler:^(NSModalResponse result) {
                    if (result == NSModalResponseOK && panel.URL) {
                        std::string path = panel.URL.path.UTF8String;

                        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                            main_vault.value()
                                ->getItem(c_uuid)
                                ->downloadAttachment(c_attach_id, path, [attachID](float progress) {
                                    dispatch_async(dispatch_get_main_queue(), ^{
                                        [SidePanel.instance updateProgressWithId:attachID progress:(double)progress];
                                    });
                                });

                            dispatch_async(dispatch_get_main_queue(), ^{
                                [SidePanel.instance updateProgressWithId:attachID progress:0.0];
                            });
                        });
                    } else {
                        dispatch_async(dispatch_get_main_queue(), ^{
                            Toast* toast = [[Toast alloc] initWithMessage:@"Failed to get Download Location"];
                            [[ToastStore instance] addToast:toast];
                        });
                    }
                }];

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Download Attachment"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Upload Attachment uses a UUID to upload the selected file with NSOpenPanel to the 
 *  selected item while updating the upload progress bar.
 * @note If the item is over 500MB, it will not be uploaded.
 */
+ (void)cb_uploadAttachment {
    SidePanel.instance.cb_uploadAttachment = ^BOOL(NSUUID* uuid) {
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

                NSOpenPanel* panel = [NSOpenPanel openPanel];
                panel.canChooseFiles = YES;
                panel.canChooseDirectories = NO;
                panel.allowsMultipleSelection = NO;

                [panel beginWithCompletionHandler:^(NSModalResponse result) {
                    if (result == NSModalResponseOK && panel.URL) {
                        NSString* path = panel.URL.path;
                        NSString* file_name = panel.URL.lastPathComponent;

                        NSError* attr_res = nil;
                        NSDictionary* attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:&attrRes];

                        if (attrs) {
                            uint64_t file_size = [attrs fileSize];
                            uint64_t max_size = 500ULL * 1024 * 1024;

                            if (file_size > max_size) {
                                dispatch_async(dispatch_get_main_queue(), ^{
                                    Toast* toast = [[Toast alloc] initWithMessage:@"Attachment too big"];
                                    [[ToastStore instance] addToast:toast];
                                });
                                return;
                            }
                        } else {
                            dispatch_async(dispatch_get_main_queue(), ^{
                                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get File Attributes"];
                                [[ToastStore instance] addToast:toast];
                            });
                            return;
                        }

                        NSString* temp_attach_id = [[NSUUID UUID] UUIDString];

                        AttachmentItemData* attachment_item = [[AttachmentItemData alloc] initWithAttachID:temp_attach_id name:file_name];

                        dispatch_async(dispatch_get_main_queue(), ^{
                            [SidePanel.instance addAttachmentItem:attachment_item];
                        });

                        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                            NSError* res = nil;
                            NSData* file_data = [NSData dataWithContentsOfFile:path options:0 error:&res];

                            if (!file_data) {
                                dispatch_async(dispatch_get_main_queue(), ^{
                                    Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Read File"];
                                    [[ToastStore instance] addToast:toast];
                                    [SidePanel.instance deleteAttachmentViewWithId:temp_attach_id];
                                });
                                return;
                            }

                            Botan::secure_vector<uint8_t> b_content = 
                                clientwarden::utils::getSecureVector(
                                    std::string((const char*)file_data.bytes, file_data.length));
                            Botan::secure_vector<uint8_t> b_file_name = 
                                clientwarden::utils::getSecureVector(file_name.UTF8String);

                            std::string c_new_attach_id = "";

                            std::expected<ItemId, ItemError> att_res = main_vault.value()
                                ->getItem(c_uuid)
                                ->addAttachment(b_file_name, t, c_new_attach_id, [temp_attach_id](float progress) {
                                    dispatch_async(dispatch_get_main_queue(), ^{
                                        [SidePanel.instance updateProgressWithId:temp_attach_id progress:(double)progress];
                                    });
                                })
                                ->commitItem();
                            
                            if (!att_res.has_value()) {
                                dispatch_async(dispatch_get_main_queue(), ^{
                                    Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Upload Attachment"];
                                    [[ToastStore instance] addToast:toast];
                                    [SidePanel.instance deleteAttachmentViewWithId:temp_attach_id];
                                });
                                return;
                            }

                            NSString* attach_id = [NSString stringWithUTF8String: c_new_attach_id.c_str()];

                            dispatch_async(dispatch_get_main_queue(), ^{
                                [SidePanel.instance updateAttachIDWithId:temp_attach_id attachID:attach_id];
                                [SidePanel.instance updateProgressWithId:attach_id progress:0.0];
                            });
                        });
                    } else {
                        dispatch_async(dispatch_get_main_queue(), ^{
                            Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Get Upload Item"];
                            [[ToastStore instance] addToast:toast];
                        });
                    }
                }];

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Upload Attachment"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Remove the Attachment from the item with the provided id.
 */
+ (void)cb_removeAttachment {
    SidePanel.instance.cb_removeAttachment = ^BOOL(NSUUID* uuid, NSString* attachID) {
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

                std::string c_attach_id = attachID.UTF8String;

                std::expected<ItemId, ItemError> item_err = main_vault.value()
                    ->getItem(c_uuid)
                    ->removeAttachment(c_attach_id)
                    ->commitItem();
                
                if (!item_err.has_value()) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Remove Attachment"];
                        [[ToastStore instance] addToast:toast];
                    });

                    return NO;
                }

                [SidePanel.instance deleteAttachmentViewWithId:attachID];

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Remove Attachment"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Locates and saves the fields in the sidebar to the item.
 */
+ (void)cb_save {
    SidePanel.instance.cb_save = ^BOOL(NSUUID* uuid, NSString* name, ItemType type, BOOL reprompt, NSUUID* folderUUID, 
                                       NSArray<GenericItemData*>* itemFields, NSArray<FieldItemData*>* customFields, NSString* notes) {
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
                
                std::shared_ptr<clientwarden::GenericItem> item = main_vault.value()
                    ->getItem(c_uuid);

                item->clearFields();

                for (FieldItemData* field in customFields) {
                    CustomField c_field;

                    c_field.name = clientwarden::utils::getSecureVector(field.title.UTF8String);
                    c_field.value = clientwarden::utils::getSecureVector(field.value.UTF8String);
                    c_field.type = (clientwarden::CustomFieldType)((int)field.type);

                    item->addField(c_field);

                    Botan::secure_scrub_memory(c_field.name.data(), c_field.name.size());
                    Botan::secure_scrub_memory(c_field.value.data(), c_field.value.size());
                }

                Botan::secure_vector<uint8_t> b_notes = 
                    clientwarden::utils::getSecureVector(notes.UTF8String);
                Botan::secure_vector<uint8_t> b_name = 
                    clientwarden::utils::getSecureVector(name.UTF8String);

                std::string c_folder_id = folderUUID.UUIDString.UTF8String;
                std::transform(c_folder_id.begin(), c_folder_id.end(), c_folder_id.begin(), ::tolower);

                std::vector<clientwarden::ItemId> groups;

                if (c_folder_id != "00000000-0000-0000-0000-000000000000") {
                    groups.push_back(c_folder_id);
                }

                /**
                 * @note We don't check for errors here since if the device is offline, then failing
                 *  here would cause an incomplete update. If updating online fails, then we should
                 *  wait for sync anyway.
                 */
                item->setGroups(groups)
                    ->setNotes(b_notes)
                    ->setName(b_name)
                    ->setReprompt((bool)reprompt)
                    ->commitItem();

                Botan::secure_scrub_memory(b_name.data(), b_name.size());
                Botan::secure_scrub_memory(b_notes.data(), b_notes.size());

                if (type == ItemTypeLogin) {
                    std::shared_ptr<clientwarden::vendor::bitwarden::BitwardenLoginItem> login_item = 
                        main_vault.value()
                            ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenLoginItem>(c_uuid);

                    Botan::secure_vector<uint8_t> b_username;
                    Botan::secure_vector<uint8_t> b_password;
                    Botan::secure_vector<uint8_t> b_totp;
                    std::vector<Botan::secure_vector<uint8_t>> b_websites;

                    for (GenericItemData* item_field in itemFields) {
                        if (item_field.title == @"Username") {
                            b_username = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Password") {
                            b_password = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Two Factor Authentication") {
                            b_totp = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Websites") {
                            std::istringstream stream(item_field.value.UTF8String);
                            std::string line;

                            while (std::getline(stream, line)) {
                                b_websites.push_back(clientwarden::utils::getSecureVector(line));

                                Botan::secure_scrub_memory(line.data(), line.size());
                            }
                        }
                    }

                    login_item->setUsername(b_username)
                        ->setPassword(b_password)
                        ->setTotp(b_totp);
                    
                    std::vector<Botan::secure_vector<uint8_t>> b_old_websites;

                    login_item->getWebsites(b_old_websites);

                    for (Botan::secure_vector<uint8_t>& website : b_old_websites) {
                        login_item->removeWebsite(website);

                        Botan::secure_scrub_memory(website.data(), website.size());
                    }

                    for (Botan::secure_vector<uint8_t>& website : b_websites) {
                        login_item->addWebsite(website);

                        Botan::secure_scrub_memory(website.data(), website.size());
                    }

                    login_item->commitItem();

                    Botan::secure_scrub_memory(b_username.data(), b_username.size());
                    Botan::secure_scrub_memory(b_password.data(), b_password.size());
                    Botan::secure_scrub_memory(b_totp.data(), b_totp.size());
                } else if (type == ItemTypeCard) {
                    Botan::secure_vector<uint8_t> b_brand;
                    Botan::secure_vector<uint8_t> b_cardholder_name;
                    Botan::secure_vector<uint8_t> b_number;
                    Botan::secure_vector<uint8_t> b_code;
                    Botan::secure_vector<uint8_t> b_exp_year;
                    Botan::secure_vector<uint8_t> b_exp_month;

                    for (GenericItemData* item_field in itemFields) {
                        if (item_field.title == @"Brand") {
                            b_brand = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Cardholder Name") {
                            b_cardholder_name = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Number") {
                            b_number = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Code") {
                            b_code = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Expiration Date") {
                            std::string c_field = item_field.value.UTF8String;

                            size_t pos = c_field.find('/');
                            if (pos != std::string::npos) {
                                b_exp_month = clientwarden::utils::getSecureVector(c_field.substr(0, pos));
                                b_exp_year = clientwarden::utils::getSecureVector(c_field.substr(pos + 1));
                            }

                            Botan::secure_scrub_memory(c_field.data(), c_field.value());
                        }
                    }

                    main_vault.value()
                        ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenCardItem>(c_uuid)
                        ->setBrand(b_brand)
                        ->setCardholderName(b_cardholder_name)
                        ->setCode(b_code)
                        ->setExpMonth(b_exp_month)
                        ->setExpYear(b_exp_year)
                        ->setNumber(b_number)
                        ->commitItem();

                    Botan::secure_scrub_memory(b_brand.data(), b_brand.size());
                    Botan::secure_scrub_memory(b_cardholder_name.data(), b_cardholder_name.size());
                    Botan::secure_scrub_memory(b_code.data(), b_code.size());
                    Botan::secure_scrub_memory(b_exp_month.data(), b_exp_month.size());
                    Botan::secure_scrub_memory(b_exp_year.data(), b_exp_year.size());
                    Botan::secure_scrub_memory(b_number.data(), b_number.size());
                } else if (type == ItemTypeIdentity) {
                    Botan::secure_vector<uint8_t> b_addr1;
                    Botan::secure_vector<uint8_t> b_addr2;
                    Botan::secure_vector<uint8_t> b_addr3;
                    Botan::secure_vector<uint8_t> b_city;
                    Botan::secure_vector<uint8_t> b_company;
                    Botan::secure_vector<uint8_t> b_country;
                    Botan::secure_vector<uint8_t> b_email;
                    Botan::secure_vector<uint8_t> b_first_name;
                    Botan::secure_vector<uint8_t> b_middle_name;
                    Botan::secure_vector<uint8_t> b_last_name;
                    Botan::secure_vector<uint8_t> b_license_num;
                    Botan::secure_vector<uint8_t> b_passport_num;
                    Botan::secure_vector<uint8_t> b_phone;
                    Botan::secure_vector<uint8_t> b_postal_code;
                    Botan::secure_vector<uint8_t> b_ssn;
                    Botan::secure_vector<uint8_t> b_state;
                    Botan::secure_vector<uint8_t> b_title;
                    Botan::secure_vector<uint8_t> b_username;

                    for (GenericItemData* item_field in itemFields) {
                        if (item_field.title == @"Email") {
                            b_email = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Name") {
                            b_title = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                            b_first_name = clientwarden::utils::getSecureVector(item_field.value_1.UTF8String);
                            b_middle_name = clientwarden::utils::getSecureVector(item_field.value_2.UTF8String);
                            b_last_name = clientwarden::utils::getSecureVector(item_field.value_3.UTF8String);
                        } else if (item_field.title == @"Username") {
                            b_username = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Company") {
                            b_company = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Phone") {
                            b_phone = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"SSN") {
                            b_ssn = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Passport Number") {
                            b_passport_num = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Licence Number") {
                            b_license_num = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Address 1") {
                            b_addr1 = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Address 2") {
                            b_addr2 = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Address 3") {
                            b_addr3 = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Locality") {
                            std::vector<std::string> parts;
                            boost::split(parts, item_field.value.UTF8String, boost::is_any_of(", "), boost::token_compress_on);
                            b_postal_code = clientwarden::utils::getSecureVector((parts.size() > 0) ? parts[0] : "");
                            b_city = clientwarden::utils::getSecureVector((parts.size() > 1) ? parts[1] : "");
                            b_state = clientwarden::utils::getSecureVector((parts.size() > 2) ? parts[2] : "");
                            b_country = clientwarden::utils::getSecureVector((parts.size() > 3) ? parts[3] : "");

                            for (std::string& part : parts) {
                                Botan::secure_scrub_memory(part.data(), part.size());
                            }
                        }
                    }

                    main_vault.value()
                        ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenIdentityItem>(c_uuid)
                        ->setAddress1(b_addr1)
                        ->setAddress2(b_addr2)
                        ->setAddress3(b_addr3)
                        ->setCity(b_city)
                        ->setCompany(b_company)
                        ->setCountry(b_country)
                        ->setEmail(b_email)
                        ->setFirstName(b_firstName)
                        ->setLastName(b_lastName)
                        ->setLicenceNumber(b_licenseNum)
                        ->setMiddleName(b_middleName)
                        ->setPassportNumber(b_passportNum)
                        ->setPhone(b_phone)
                        ->setPostalCode(b_postalCode)
                        ->setSSN(b_ssn)
                        ->setState(b_state)
                        ->setTitle(b_title)
                        ->setUsername(b_username)
                        ->commitItem();

                    Botan::secure_scrub_memory(b_addr1.data(), b_addr1.size());
                    Botan::secure_scrub_memory(b_addr2.data(), b_addr2.size());
                    Botan::secure_scrub_memory(b_addr3.data(), b_addr3.size());
                    Botan::secure_scrub_memory(b_city.data(), b_city.size());
                    Botan::secure_scrub_memory(b_company.data(), b_company.size());
                    Botan::secure_scrub_memory(b_country.data(), b_country.size());
                    Botan::secure_scrub_memory(b_email.data(), b_email.size());
                    Botan::secure_scrub_memory(b_first_name.data(), b_first_name.size());
                    Botan::secure_scrub_memory(b_last_name.data(), b_last_name.size());
                    Botan::secure_scrub_memory(b_license_num.data(), b_license_num.size());
                    Botan::secure_scrub_memory(b_middle_name.data(), b_middle_name.size());
                    Botan::secure_scrub_memory(b_passport_num.data(), b_passport_num.size());
                    Botan::secure_scrub_memory(b_phone.data(), b_phone.size());
                    Botan::secure_scrub_memory(b_postal_code.data(), b_postal_code.size());
                    Botan::secure_scrub_memory(b_ssn.data(), b_ssn.size());
                    Botan::secure_scrub_memory(b_state.data(), b_state.size());
                    Botan::secure_scrub_memory(b_title.data(), b_title.size());
                    Botan::secure_scrub_memory(b_username.data(), b_username.size());
                } else if (type == ItemTypeSSHKey) {
                    Botan::secure_vector<uint8_t> b_fingerprint;
                    Botan::secure_vector<uint8_t> b_priv_key;
                    Botan::secure_vector<uint8_t> b_pub_key;

                    for (GenericItemData* item_field in itemFields) {
                        if (item_field.title == @"Fingerprint") {
                            b_fingerprint = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Private Key") {
                            b_priv_key = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        } else if (item_field.title == @"Public Key") {
                            b_pub_key = clientwarden::utils::getSecureVector(item_field.value.UTF8String);
                        }
                    }

                    main_vault.value()
                        ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenSSHKeyItem>(c_uuid)
                        ->setFingerprint(b_fingerprint)
                        ->setPrivateKey(b_priv_key)
                        ->setPublicKey(b_pub_key)
                        ->commitItem();

                    Botan::secure_scrub_memory(b_fingerprint.data(), b_fingerprint.size());
                    Botan::secure_scrub_memory(b_priv_key.data(), b_priv_key.size());
                    Botan::secure_scrub_memory(b_pub_key.data(), b_pub_key.size());
                }/** else if (type == ItemTypeBankAccount) {
                    std::string c_bankName = "";
                    std::string c_nameOnAccount = "";
                    std::string c_accountType = "";
                    std::string c_accountNumber = "";
                    std::string c_routingNumber = "";
                    std::string c_branchNumber = "";
                    std::string c_pin = "";
                    std::string c_swiftCode = "";
                    std::string c_iban = "";
                    std::string c_bankContactPhone = "";

                    for (GenericItemData* itemField in itemFields) {
                        if (itemField.title == @"Bank Name") {
                            c_bankName = itemField.value.UTF8String;
                        } else if (itemField.title == @"Name On Account") {
                            c_nameOnAccount = itemField.value.UTF8String;
                        } else if (itemField.title == @"Account Type") {
                            c_accountType = itemField.value.UTF8String;
                        } else if (itemField.title == @"Account Number") {
                            c_accountNumber = itemField.value.UTF8String;
                        } else if (itemField.title == @"Routing Number") {
                            c_routingNumber = itemField.value.UTF8String;
                        } else if (itemField.title == @"Branch Number") {
                            c_branchNumber = itemField.value.UTF8String;
                        } else if (itemField.title == @"Pin") {
                            c_pin = itemField.value.UTF8String;
                        } else if (itemField.title == @"Swift Code") {
                            c_swiftCode = itemField.value.UTF8String;
                        } else if (itemField.title == @"IBAN") {
                            c_iban = itemField.value.UTF8String;
                        } else if (itemField.title == @"Bank Contact Phone") {
                            c_bankContactPhone = itemField.value.UTF8String;
                        }
                    }

                    v_inst.GetItem<ClientWarden::BankAccountItem>(c_uuid)
                        ->SetBankName(c_bankName)
                        ->SetNameOnAccount(c_nameOnAccount)
                        ->SetAccountType(c_accountType)
                        ->SetAccountNumber(c_accountNumber)
                        ->SetRoutingNumber(c_routingNumber)
                        ->SetBranchNumber(c_branchNumber)
                        ->SetPin(c_pin)
                        ->SetSwiftCode(c_swiftCode)
                        ->SetIBAN(c_iban)
                        ->SetBankContactPhone(c_bankContactPhone)
                        ->Commit();

                    OPENSSL_cleanse(c_bankName.data(), c_bankName.size());
                    c_bankName.clear();
                    OPENSSL_cleanse(c_nameOnAccount.data(), c_nameOnAccount.size());
                    c_nameOnAccount.clear();
                    OPENSSL_cleanse(c_accountType.data(), c_accountType.size());
                    c_accountType.clear();
                    OPENSSL_cleanse(c_accountNumber.data(), c_accountNumber.size());
                    c_accountNumber.clear();
                    OPENSSL_cleanse(c_routingNumber.data(), c_routingNumber.size());
                    c_routingNumber.clear();
                    OPENSSL_cleanse(c_branchNumber.data(), c_branchNumber.size());
                    c_branchNumber.clear();
                    OPENSSL_cleanse(c_pin.data(), c_pin.size());
                    c_pin.clear();
                    OPENSSL_cleanse(c_swiftCode.data(), c_swiftCode.size());
                    c_swiftCode.clear();
                    OPENSSL_cleanse(c_iban.data(), c_iban.size());
                    c_iban.clear();
                    OPENSSL_cleanse(c_bankContactPhone.data(), c_bankContactPhone.size());
                    c_bankContactPhone.clear();
                } else if (type == ItemTypeDriversLicense) {
                    std::string c_firstName = "";
                    std::string c_middleName = "";
                    std::string c_lastName = "";
                    std::string c_dateOfBirth = "";
                    std::string c_licenseNumber = "";
                    std::string c_issuingCountry = "";
                    std::string c_issuingState = "";
                    std::string c_issueDate = "";
                    std::string c_expirationDate = "";
                    std::string c_issuingAuthority = "";
                    std::string c_licenseClass = "";

                    for (GenericItemData* itemField in itemFields) {
                        if (itemField.title == @"Name") {
                            c_firstName = itemField.value.UTF8String;
                            c_middleName = itemField.value_1.UTF8String;
                            c_lastName = itemField.value_2.UTF8String;
                        } else if (itemField.title == @"Date of Birth") {
                            c_dateOfBirth = itemField.value.UTF8String;
                        } else if (itemField.title == @"License Number") {
                            c_licenseNumber = itemField.value.UTF8String;
                        } else if (itemField.title == @"Issuing Country") {
                            c_issuingCountry = itemField.value.UTF8String;
                        } else if (itemField.title == @"Issuing State") {
                            c_issuingState = itemField.value.UTF8String;
                        } else if (itemField.title == @"Issuing Date") {
                            c_issueDate = itemField.value.UTF8String;
                        } else if (itemField.title == @"Expiration Date") {
                            c_expirationDate = itemField.value.UTF8String;
                        } else if (itemField.title == @"Issuing Authority") {
                            c_issuingAuthority = itemField.value.UTF8String;
                        } else if (itemField.title == @"License Class") {
                            c_licenseClass = itemField.value.UTF8String;
                        }
                    }

                    v_inst.GetItem<ClientWarden::DriversLicenseItem>(c_uuid)
                        ->SetFirstName(c_firstName)
                        ->SetMiddleName(c_middleName)
                        ->SetLastName(c_lastName)
                        ->SetDateOfBirth(c_dateOfBirth)
                        ->SetLicenseNumber(c_licenseNumber)
                        ->SetIssuingCountry(c_issuingCountry)
                        ->SetIssuingState(c_issuingState)
                        ->SetIssueDate(c_issueDate)
                        ->SetExpirationDate(c_expirationDate)
                        ->SetIssuingAuthority(c_issuingAuthority)
                        ->SetLicenseClass(c_licenseClass)
                        ->Commit();

                    OPENSSL_cleanse(c_firstName.data(), c_firstName.size());
                    c_firstName.clear();
                    OPENSSL_cleanse(c_middleName.data(), c_middleName.size());
                    c_middleName.clear();
                    OPENSSL_cleanse(c_lastName.data(), c_lastName.size());
                    c_lastName.clear();
                    OPENSSL_cleanse(c_dateOfBirth.data(), c_dateOfBirth.size());
                    c_dateOfBirth.clear();
                    OPENSSL_cleanse(c_licenseNumber.data(), c_licenseNumber.size());
                    c_licenseNumber.clear();
                    OPENSSL_cleanse(c_issuingCountry.data(), c_issuingCountry.size());
                    c_issuingCountry.clear();
                    OPENSSL_cleanse(c_issuingState.data(), c_issuingState.size());
                    c_issuingState.clear();
                    OPENSSL_cleanse(c_issueDate.data(), c_issueDate.size());
                    c_issueDate.clear();
                    OPENSSL_cleanse(c_expirationDate.data(), c_expirationDate.size());
                    c_expirationDate.clear();
                    OPENSSL_cleanse(c_issuingAuthority.data(), c_issuingAuthority.size());
                    c_issuingAuthority.clear();
                    OPENSSL_cleanse(c_licenseClass.data(), c_licenseClass.size());
                    c_licenseClass.clear();
                } else if (type == ItemTypePassport) {
                    /*
                    * TODO: Implement Passport
                    /
                    std::string c_surname = "";
                    std::string c_givenName = "";
                    std::string c_dateOfBirth = "";
                    std::string c_sex = "";
                    std::string c_birthPlace = "";
                    std::string c_nationality = "";
                    std::string c_issuingCountry = "";
                    std::string c_passportNumber = "";
                    std::string c_passportType = "";
                    std::string c_nationalIdentificationNumber = "";
                    std::string c_issuingAuthority = "";
                    std::string c_issueDate = "";
                    std::string c_expirationDate = "";

                    for (GenericItemData* itemField in itemFields) {
                        if (itemField.title == @"Name") {
                            c_givenName = itemField.value.UTF8String;
                            c_surname = itemField.value_1.UTF8String;
                        } else if (itemField.title == @"Date of Birth") {
                            c_dateOfBirth = itemField.value.UTF8String;
                        } else if (itemField.title == @"Sex") {
                            c_sex = itemField.value.UTF8String;
                        } else if (itemField.title == @"Birth Place") {
                            c_birthPlace = itemField.value.UTF8String;
                        } else if (itemField.title == @"Nationality") {
                            c_nationality = itemField.value.UTF8String;
                        } else if (itemField.title == @"Issuing Country") {
                            c_issuingCountry = itemField.value.UTF8String;
                        } else if (itemField.title == @"Passport Number") {
                            c_passportNumber = itemField.value.UTF8String;
                        } else if (itemField.title == @"Passport Type") {
                            c_passportType = itemField.value.UTF8String;
                        } else if (itemField.title == @"National Identification Number") {
                            c_nationalIdentificationNumber = itemField.value.UTF8String;
                        } else if (itemField.title == @"Issuing Authority") {
                            c_issuingAuthority = itemField.value.UTF8String;
                        } else if (itemField.title == @"Issue Date") {
                            c_issueDate = itemField.value.UTF8String;
                        } else if (itemField.title == @"Expiration Date") {
                            c_expirationDate = itemField.value.UTF8String;
                        }
                    }

                    v_inst.GetItem<ClientWarden::PassportItem>(c_uuid)
                        ->SetSurname(c_surname)
                        ->SetGivenName(c_givenName)
                        ->SetDateOfBirth(c_dateOfBirth)
                        ->SetSex(c_sex)
                        ->SetBirthPlace(c_birthPlace)
                        ->SetNationality(c_nationality)
                        ->SetIssuingCountry(c_issuingCountry)
                        ->SetPassportNumber(c_passportNumber)
                        ->SetPassportType(c_passportType)
                        ->SetNationalIdentificationNumber(c_nationalIdentificationNumber)
                        ->SetIssuingAuthority(c_issuingAuthority)
                        ->SetIssueDate(c_issueDate)
                        ->SetExpirationDate(c_expirationDate)
                        ->Commit();

                    OPENSSL_cleanse(c_surname.data(), c_surname.size());
                    c_surname.clear();
                    OPENSSL_cleanse(c_givenName.data(), c_givenName.size());
                    c_givenName.clear();
                    OPENSSL_cleanse(c_dateOfBirth.data(), c_dateOfBirth.size());
                    c_dateOfBirth.clear();
                    OPENSSL_cleanse(c_sex.data(), c_sex.size());
                    c_sex.clear();
                    OPENSSL_cleanse(c_birthPlace.data(), c_birthPlace.size());
                    c_birthPlace.clear();
                    OPENSSL_cleanse(c_nationality.data(), c_nationality.size());
                    c_nationality.clear();
                    OPENSSL_cleanse(c_issuingCountry.data(), c_issuingCountry.size());
                    c_issuingCountry.clear();
                    OPENSSL_cleanse(c_passportNumber.data(), c_passportNumber.size());
                    c_passportNumber.clear();
                    OPENSSL_cleanse(c_passportType.data(), c_passportType.size());
                    c_passportType.clear();
                    OPENSSL_cleanse(c_nationalIdentificationNumber.data(), c_nationalIdentificationNumber.size());
                    c_nationalIdentificationNumber.clear();
                    OPENSSL_cleanse(c_issuingAuthority.data(), c_issuingAuthority.size());
                    c_issuingAuthority.clear();
                    OPENSSL_cleanse(c_issueDate.data(), c_issueDate.size());
                    c_issueDate.clear();
                    OPENSSL_cleanse(c_expirationDate.data(), c_expirationDate.size());
                    c_expirationDate.clear();
                }@todo support more item types
                */

                return YES;
            }

            return NO;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Save Item"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief Generate a random password using letters, symbols (optional), capital Letters (optional) 
 *  and numbers (optional) using a size.
 * @example iG4h!uC#
 */
+ (void)cb_genRandPasswd {
    SidePanel.instance.cb_genRandPasswd = ^NSString* (BOOL numbers, BOOL symbols, BOOL caps, NSInteger size) {
        try {
            clientwarden::PasswordGenerator password_gen;

            Botan::secure_vector<uint8_t> b_password;
            
            password_gen.random(size, (bool)numbers, (bool)symbols, (bool)caps, b_password);

            NSString* password = [[NSString alloc] initWithBytes:b_password.data()
                length:b_password.size()
                encoding:NSUTF8StringEncoding];
            
            Botan::secure_scrub_memory(b_password.data(), b_password.size());

            return password;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Generate Random Password"];
                [[ToastStore instance] addToast:toast];
            });
            
            return @"";
        }
    };
}

/**
 * @brief Generate a memorable Password using Words using a size.
 * @example Cats-password-heart-elephant
 */
+ (void)cb_genSimplPasswd {
    SidePanel.instance.cb_genSimplPasswd = ^NSString* (BOOL caps, NSInteger size) {
        try {
            clientwarden::PasswordGenerator password_gen;

            Botan::secure_vector<uint8_t> b_password;
            
            password_gen.memorable(size, (bool)caps, b_password); 
            return password;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Generate Simple Password"];
                [[ToastStore instance] addToast:toast];
            });
            
            return @"";
        }
    };
}

/**
 * @brief Generate a memorable Password using Words using a size.
 * @example 2567899
 */
+ (void)cb_genPinPasswd {
    SidePanel.instance.cb_genPinPasswd = ^NSString* (NSInteger size) {
        try {
            clientwarden::PasswordGenerator password_gen;

            Botan::secure_vector<uint8_t> b_password;
            
            passwordGen.pin(size, b_password);

            NSString* password = [[NSString alloc] initWithBytes:b_password.data()
                length:b_password.size()
                encoding:NSUTF8StringEncoding];
            
            Botan::secure_scrub_memory(b_password.data(), b_password.size());

            return password;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Generate Pin"];
                [[ToastStore instance] addToast:toast];
            });
            
            return @"";
        }
    };
}

@end