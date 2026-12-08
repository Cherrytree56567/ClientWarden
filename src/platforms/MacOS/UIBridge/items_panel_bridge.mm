#import "items_panel_bridge.h"
#import <Cocoa/Cocoa.h>
#import "clientwarden-Swift.h"
#include "vendor/bitwarden/bitwarden_items/bitwarden_login_item/bitwarden_login_item.h"
#include "vendor/bitwarden/bitwarden_items/bitwarden_card_item/bitwarden_card_item.h"
#include "vendor/bitwarden/bitwarden_items/bitwarden_identity_item/bitwarden_identity_item.h"
#include "vendor/bitwarden/bitwarden_items/bitwarden_note_item/bitwarden_note_item.h"
#include "vendor/bitwarden/bitwarden_items/bitwarden_ssh_key_item/bitwarden_ssh_key_item.h"
#include "vault/vault.h"

@implementation ItemsPanelBridge

/**
 * @brief SetupCallbacks runs all the callback funcs which setup callbacks for an individual 
 *  callback.
*/
+ (void)setupCallbacks {
    [self cb_query];
    [self cb_new];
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

                    main_vault.getItem<clientwarden::vendor::bitwarden::BitwardenLoginItem>(cipher.second)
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
 * @brief cb_query returns a list of ItemElement's from the passed search param.
*/
+ (void)cb_query {
    ItemsPanel.instance.cb_query = ^NSArray* _Nonnull(NSString* name) {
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

                ciphers = v_inst.getQuery()
                               ->filterByUnbinned()
                                .filterNameByRegex(c_name)
                                .GetCiphers();
                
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
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to query"];
                [[ToastStore instance] addToast:toast];
            });
            
            NSMutableArray<ItemElement*>* items = [NSMutableArray array];
            return items;
        }
    };
}

/**
 * @brief cb_new creates a new item using the provided item type and returns an Item Element, which
 *  is added to the items panel in the UI.
 */
+ (void)cb_new {
    ItemsPanel.instance.cb_new = ^ItemElement* _Nullable(ItemType i_type) {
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

                std::shared_ptr<clientwarden::GenericItem> item;

                ClientwardenImage* img = nil;
                NSString* name = @"New Item";
                
                if (i_type == ItemTypeLogin) {
                    item = v_inst.createItem<clientwarden::vendor::bitwarden::BitwardenLoginItem>();
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"globe"];
                } else if (i_type == ItemTypeCard) {
                    item = v_inst.createItem<clientwarden::vendor::bitwarden::BitwardenCardItem>();
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"creditcard"];
                } else if (i_type == ItemTypeIdentity) {
                    item = v_inst.createItem<clientwarden::vendor::bitwarden::BitwardenIdentityItem>();
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"person.text.rectangle"];
                } else if (i_type == ItemTypeNote) {
                    item = v_inst.createItem<clientwarden::vendor::bitwarden::BitwardenNoteItem>();
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"pad.header"];
                } else if (i_type == ItemTypeSSHKey) {
                    item = v_inst.createItem<clientwarden::vendor::bitwarden::BitwardenSSHKeyItem>();
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"key.viewfinder"];
                } else if (i_type == ItemTypeBankAccount) {
                    item = v_inst.createItem<clientwarden::vendor::bitwarden::BitwardenBankAccountItem>();
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"dollarsign.circle"];
                } else if (i_type == ItemTypeDriversLicense) {
                    item = v_inst.createItem<clientwarden::vendor::bitwarden::BitwardenDriversLicenseItem>();
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"licenseplate"];
                } else if (i_type == ItemTypePassport) {
                    item = v_inst.createItem<clientwarden::vendor::bitwarden::BitwardenPassportItem>();
                    img = [[ClientwardenImage alloc] initWithType:ImageTypeSystemImage path:@"list.bullet.rectangle.portrait"];
                } else {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Failed to create new item: Invalid Item Type"];
                        [[ToastStore instance] addToast:toast];
                    });

                    return nil;
                }

                Botan::secure_vector<uint8_t> b_name = clientwarden::utils::getSecureVector("New Item");

                std::expected<ItemId, ItemError> res_id = item->setName(b_name)
                    ->commitItem();
                
                if (!res_id.has_value()) {
                    return nil;
                }
                
                NSString* s_uuid = [NSString stringWithUTF8String: res_id.value().c_str()];
                NSUUID* uuid = [[NSUUID alloc] initWithUUIDString: s_uuid];

                return [[ItemElement alloc] initWithName:name uuid:uuid type:i_type image:img];
            }

        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to create new item"];
                [[ToastStore instance] addToast:toast];
            });

            return nil;
        }
    };
}

@end