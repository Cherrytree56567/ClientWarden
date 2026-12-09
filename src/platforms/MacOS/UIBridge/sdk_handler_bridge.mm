#import "sdk_handler_bridge.h"
#import <Cocoa/Cocoa.h>
#import "clientwarden-Swift.h"
#include <boost/algorithm/string/join.hpp>
#include <boost/url.hpp>
#include <vector>
#include <string>
#include "vault/vault.h"
#include "vendor/bitwarden/bitwarden_items/bitwarden_login_item/bitwarden_login_item.h"

@implementation SDKHandlerBridge


/*
 * Setup Callbacks will be called inside of the swift class
 * in SDK Handler. Setup Callbacks will setup all the necessary
 * callbacks for that class.
 */
+ (void)setupCallbacks {
    [self cb_getLogins];
    [self cb_getTitle];
    [self cb_getUsername];
    [self cb_getPassword];
    [self cb_createPasskey];
    [self cb_getPasskeys];
    [self cb_getPasskeyInfo];
}

bool compareURLs(std::string url1, std::string url2) {
    /*
     * First, we need to get the boost url thing
     * for the first URL
     */
    std::optional<boost::urls::url> b_url1;

    boost::system::result<boost::urls::url_view> res_u1 = boost::urls::parse_uri(url1);
    if (res_u1.has_error()) {
        boost::system::result<boost::urls::url_view> res1 = boost::urls::parse_uri("https://" + url1);
        if (res1.has_error()) {
            return false;
        }
        b_url1 = boost::urls::url(res1.value());
    }
    b_url1 = boost::urls::url(res_u1.value());

    /*
     * Then, we need to get the boost url thing
     * for the second URL
     */
    std::optional<boost::urls::url> b_url2;

    boost::system::result<boost::urls::url_view> res_u2 = boost::urls::parse_uri(url2);
    if (res_u2.has_error()) {
        boost::system::result<boost::urls::url_view> res1 = boost::urls::parse_uri("https://" + url2);
        if (res1.has_error()) {
            return false;
        }
        b_url2 = boost::urls::url(res1.value());
    }
    b_url2 = boost::urls::url(res_u2.value());

    /*
     * Get the url of both URLs in a standardised
     * format.
     */
    std::string u_url1 = b_url1->host();
    std::string u_url2 = b_url2->host();

    /*
     * Make them lowercase
     * just in case
     */
    std::transform(u_url1.begin(), u_url1.end(), u_url1.begin(), ::tolower);
    std::transform(u_url2.begin(), u_url2.end(), u_url2.begin(), ::tolower);

    return u_url1 == u_url2;
}

+ (void)cb_getLogins {
    SDKHandler.instance.cb_getLogins = ^NSString* (NSString* website) {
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

                std::string c_website = website.UTF8String;

                std::expected<std::vector<ItemId>, QueryError> ciphers;

                ciphers = main_vault.value()
                    ->getQuery()
                    ->filterByUnbinned()
                     .filterByUnarchived()
                     .filterByType(clientwarden::ItemType::Login)
                     .get();
                
                if (!ciphers.has_value()) {
                    return @"";
                }

                std::vector<std::string> matched_items;

                for (const ItemId& cipher : ciphers.value()) {
                    if (cipher == "") {
                        continue;
                    }
                    
                    std::vector<Botan::secure_vector<uint8_t>> websites;

                    main_vault.value()
                        ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenLoginItem>(cipher)
                        ->getWebsites(websites);
                    
                    bool web_matched = false;
                    for (const Botan::secure_vector<uint8_t>& b_website : websites) {
                        if (compareURLs(b_website, c_website)) {
                            web_matched = true;
                            break;
                        }
                    }

                    if (web_matched) {
                        matched_items.push_back(cipher);
                    }

                    websites.clear();
                }

                std::string result = boost::algorithm::join(matched_items, ",");

                return [NSString stringWithUTF8String: result.c_str()];
            }

            return @"";
        } catch (...) {
            /**
             * @todo Put an error thing for the log here
             * @note DO NOT USE THE SWIFT TOASTS FOR THIS
             */

            return @"";
        }
    };
}

+ (void)cb_getTitle {
    SDKHandler.instance.cb_getTitle = ^NSString* (NSString* uuid) {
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

                std::string c_uuid = uuid.UTF8String;
                std::transform(c_uuid.begin(), c_uuid.end(), c_uuid.begin(), ::tolower);

                if (c_uuid == "") {
                    return @"";
                }
                
                Botan::secure_vector<uint8_t> b_name = "";

                main_vault.value()
                    ->getItem(c_uuid)
                    ->getName(b_name);
                
                NSString* name = [[NSString alloc]
                                    initWithBytes:b_name.data()
                                    length:b_name.size()
                                    encoding:NSUTF8StringEncoding];

                Botan::secure_scrub_memory(b_name.data(), b_name.size());

                return name;
            }

            return @"";
        } catch (...) {
            /**
             * @todo Put an error thing for the log here
             * @note DO NOT USE THE SWIFT TOASTS FOR THIS
             */

            return @"";
        }
    };
}

+ (void)cb_getUsername {
    SDKHandler.instance.cb_getUsername = ^NSString* (NSString* uuid) {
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

                std::string c_uuid = uuid.UTF8String;
                std::transform(c_uuid.begin(), c_uuid.end(), c_uuid.begin(), ::tolower);

                if (c_uuid == "") {
                    return @"";
                }

                clientwarden::ItemType type;

                main_vault.value()
                    ->getItem(c_uuid)
                    ->getType(type);
                
                if (type != clientwarden::ItemType::Login) {
                    /**
                     * @todo Log an error here
                    */
                    return @"";
                }
                
                Botan::secure_vector<uint8_t> b_username = "";

                main_vault.value()
                    ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenLoginItem>(c_uuid)
                    ->getUsername(b_username);
                
                NSString* username = [[NSString alloc]
                                    initWithBytes:b_username.data()
                                    length:b_username.size()
                                    encoding:NSUTF8StringEncoding];

                Botan::secure_scrub_memory(b_username.data(), b_username.size());

                return username;
            }

            return @"";
        } catch (...) {
            /**
             * @todo Put an error thing for the log here
             * @note DO NOT USE THE SWIFT TOASTS FOR THIS
             */

            return @"";
        }
    };
}

+ (void)cb_getPassword {
    SDKHandler.instance.cb_getPassword = ^NSString* (NSString* uuid) {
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

                std::string c_uuid = uuid.UTF8String;
                std::transform(c_uuid.begin(), c_uuid.end(), c_uuid.begin(), ::tolower);

                if (c_uuid == "") {
                    return @"";
                }

                clientwarden::ItemType type;

                main_vault.value()
                    ->getItem(c_uuid)
                    ->getType(type);
                
                if (type != clientwarden::ItemType::Login) {
                    /**
                     * @todo Log an error here
                    */
                    return @"";
                }
                
                Botan::secure_vector<uint8_t> b_password = "";

                main_vault.value()
                    ->getDerivedItem<clientwarden::vendor::bitwarden::BitwardenLoginItem>(c_uuid)
                    ->getPassword(b_password);
                
                NSString* password = [[NSString alloc]
                                    initWithBytes:b_password.data()
                                    length:b_password.size()
                                    encoding:NSUTF8StringEncoding];

                Botan::secure_scrub_memory(b_password.data(), b_password.size());

                return password;
            }

            return @"";
        } catch (...) {
            /**
             * @todo Put an error thing for the log here
             * @note DO NOT USE THE SWIFT TOASTS FOR THIS
             */

            return @"";
        }
    };
}

+ (void)cb_createPasskey {
    SDKHandler.instance.cb_createPasskey = ^NSString* (NSString* info) {
        try {/*
            ClientWarden::Vault& v_inst = ClientWarden::Vault::Instance();

            
            std::string c_info = info.UTF8String;

            if (c_info == "") {
                return @"";
            }

            std::vector<std::string> parts;

            /&
             * THis part is from claude, but the rest isnt
             /
            for (auto part : c_info | std::views::split(',')) {
                parts.emplace_back(part.begin(), part.end());
            }

            if (parts.size() != 4) {
                return @"";
            }

            std::string relyingPartyIdentifier = ClientWarden::b64DecodeString(parts[0]);
            std::string userName = ClientWarden::b64DecodeString(parts[1]);
            std::string userHandle = ClientWarden::b64DecodeString(parts[2]);
            std::string clientDataHash = ClientWarden::b64DecodeString(parts[3]);

            std::string credentialId = "";
            std::string attestationObject = "";

            bool res = v_inst.createPasskey(relyingPartyIdentifier, userName, userHandle, clientDataHash, credentialId, attestationObject);

            if (!res) {
                /*
                 * Log an error here
                 /
                return @"";
            }

            std::string result = ClientWarden::b64EncodeString(credentialId) + "," + ClientWarden::b64EncodeString(attestationObject);

            return [NSString stringWithUTF8String: result.c_str()];*/
            return @"";
        } catch (...) {
            /**
             * @todo Put an error thing for the log here
             * @note DO NOT USE THE SWIFT TOASTS FOR THIS
             */

            return @"";
        }
    };
}

+ (void)cb_getPasskeys {
    SDKHandler.instance.cb_getPasskeys = ^NSString* (NSString* website) {
        try {/*
            ClientWarden::Vault& v_inst = ClientWarden::Vault::Instance();

            std::string c_website = website.UTF8String;

            std::vector<std::string> ciphers;
            
            ciphers = v_inst.GetCipherQuery()
                           ->FilterByUnbinned()
                            .FilterByUnarchived()
                            .FilterByType(ClientWarden::CipherType::Login)
                            .FilterByPasskey()
                            .Get();
            
            std::vector<std::string> matchedCips;

            for (auto& cipher : ciphers) {
                if (cipher == "") {
                    continue;
                }
                
                std::vector<std::string> websites;

                v_inst.GetItem<ClientWarden::LoginItem>(cipher)
                     ->GetWebsites(websites)
                     ->Close();
                
                bool webMatched = false;
                for (auto& l_website : websites) {
                    if (compareURLs(l_website, c_website)) {
                        webMatched = true;
                        break;
                    }
                }

                if (webMatched) {
                    matchedCips.push_back(cipher);
                }

                websites.clear();
            }

            std::string result = boost::algorithm::join(matchedCips, ",");

            return [NSString stringWithUTF8String: result.c_str()];*/
            return @"";
        } catch (...) {
            /**
             * @todo Put an error thing for the log here
             * @note DO NOT USE THE SWIFT TOASTS FOR THIS
             */

            return @"";
        }
    };
}

+ (void)cb_getPasskeyInfo {
    SDKHandler.instance.cb_getPasskeyInfo = ^NSString* (NSString* uuid) {
        try {/*
            ClientWarden::Vault& v_inst = ClientWarden::Vault::Instance();

            std::string c_uuid = uuid.UTF8String;
            std::transform(c_uuid.begin(), c_uuid.end(), c_uuid.begin(), ::tolower);

            if (c_uuid == "") {
                return @"";
            }

            std::string userHandle = "";
            std::string signature = "";
            std::string authenticatorData = "";
            std::string credentialID = "";

            bool res = v_inst.getPasskey(c_uuid, userHandle, signature, authenticatorData, credentialID);

            if (!res) {
                /*
                 * Log an error here
                 /
                return @"";
            }

            std::string result = ClientWarden::b64EncodeString(userHandle) + "," + ClientWarden::b64EncodeString(signature) + "," +
                ClientWarden::b64EncodeString(authenticatorData) + "," + ClientWarden::b64EncodeString(credentialID);

            return [NSString stringWithUTF8String: result.c_str()];*/
            return @"";
        } catch (...) {
            /**
             * @todo Put an error thing for the log here
             * @note DO NOT USE THE SWIFT TOASTS FOR THIS
             */

            return @"";
        }
    };
}

@end