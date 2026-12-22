#pragma once
#include <memory>
#include <variant>
#include <algorithm>
#include <botan/secmem.h>
#include "sync/sync.h"
#include "query/query.h"
#include "clientwarden.h"
#include "folder/folder.h"
#include "crypto/crypto.h"
#include "network/network.h"
#include "runtime/runtime.h"
#include "storage/storage.h"
#include "autofill/autofill.h"
#include "settings/settings.h"
#include "items/generic_item.h"
#include "clipboard/clipboard.h"
#include "versioning/versioning.h"
#include "orchestrator/orchestrator.h"

namespace clientwarden {
    using namespace ::clientwarden::vault;
    using namespace ::clientwarden::platforms;

    /**
     * @brief AuthResult is used to pass the auth status to the caller
     * @note Will return `Success` if the Vault is already authenticated.
    */
    enum class AuthResult {
        Failed,
        InvalidCreds,
        InvalidParams,
        NetworkError,
        KeychainError,
        SyncError,
        RuntimeError,
        SettingsError,
        CryptoError,
        InvalidVault,
        Unimplemented,
        Success,
        Unknown
    };

    /**
     * @brief Holds the values to authenticate via password
     */
    struct PasswordCredential {
        Botan::secure_vector<uint8_t> m_email;
        Botan::secure_vector<uint8_t> m_password;

        void clear() {
            Botan::secure_scrub_memory(m_email.data(), m_email.size());
            Botan::secure_scrub_memory(m_password.data(), m_password.size());
            m_email.clear();
            m_password.clear();
        }
    };

    /**
     * @brief Holds the values to unlock via password
    */
    struct UnlockPasswordCredential {
        Botan::secure_vector<uint8_t> m_password;
    };

    /**
     * @brief Holds the values to unlock via biometric
     * 
     * Intentionally empty since the biometric check is verified by the OS via keychain.
     */
    struct BiometricCredential {
        
    };

    /**
     * @brief Reperesents cred types that are accepted by login()
     */
    using Credential = std::variant<PasswordCredential, MultiFactorProof>;

    /**
     * @brief Reperesents cred types that are accepted by signup()
     */
    using SignupCredential = std::variant<PasswordCredential>;

    /**
     * @brief Reperesents cred types that are accepted by unlock()
     */
    using UnlockCredential = std::variant<UnlockPasswordCredential, BiometricCredential>;

    /**
     * @brief Holds the current state the Vault is in
     */
    enum class AuthState {
        Unknown,
        LoggedOut,
        Unlockable,
        WaitingFor2FA,
        Unlocked,
        Failed
    };

    /**
     * @brief Represents the Success or 2FA challenge that login can pass back
     */
    using LoginResult = std::variant<AuthResult, vault::MultiFactorChallenge>;

    class Vault {
    public:
        Vault(ItemId uuid);
        virtual ~Vault() = default;

        /**
         * @brief Authenticates with a Password, Code or Passkey creds and returns a 
         *  MultiFactorChallenge if additional 2FA is required
         */
        virtual LoginResult login(Credential cred) = 0;
        /**
         * @brief Creates a new account using the provided creds and returns an AuthResult
         */
        virtual AuthResult signup(SignupCredential cred) = 0;
        /**
         * @brief Unlocks the vault using a Password or Biometric auth
         */
        virtual AuthResult unlock(UnlockCredential cred) = 0;
        /**
         * @brief Clears sensitive data from memory and closes all active threads
         */
        virtual bool lock() = 0;
        /**
         * @brief Clears all sensitive data from memory, closes all active threads and deletes all
         *  keychain and vault folder.
         */
        virtual bool logout() = 0;

        /**
         * @brief Passes AuthKeys to Settings to setup Biometric Unlock
         */
        virtual bool setupBiometricUnlock(UnlockType type) = 0;

        /**
         * @brief Verifies Master Password for a reprompt check before revealing a
         *  sensitive item.
         */
        virtual std::expected<bool, AuthResult> checkReprompt(
            Botan::secure_vector<uint8_t> password) = 0;

        /**
         * @brief Retrieves an existing Item
         */
        template <typename Derived>
        std::shared_ptr<Derived> getDerivedItem(ItemId uuid) {
            return std::make_shared<Derived>(*this, uuid, false);
        }

        /**
         * @brief Creates an Item of the provided type
         */
        template <typename Derived>
        std::shared_ptr<Derived> createItem() {
            ItemId new_id = utils::getUniqueId();
            return std::make_shared<Derived>(*this, new_id, true);
        }
        
        /**
         * @brief Retrieves a generic item by UUID
         */
        virtual std::shared_ptr<GenericItem> getItem(ItemId uuid) = 0;
        /**
         * @brief Retrieves a folder with the provided uuid
         */
        virtual std::shared_ptr<Folder> getFolder(ItemId uuid) = 0;
        /**
         * @brief Creates a folder
         */
        virtual std::shared_ptr<Folder> createFolder() = 0;
        /**
         * @brief Retrieves a Cipher Query
         */
        virtual std::shared_ptr<Query> getQuery() = 0;

        /**
         * @brief Retrieves the Current Auth State of the Vault
         */
        AuthState getState();
        /**
         * @brief Returns the Vault's Orchestrator
         */
        std::shared_ptr<Orchestrator> getOrchestrator();
        /**
         * @brief Returns the Vault's Versioning System
         */
        std::shared_ptr<Versioning> getVersioning();
        /**
         * @brief Returns the Vault's Settings
         */
        std::shared_ptr<Settings> getSettings();
        /**
         * @brief Returns the Vault's AutoFill
         */
        std::shared_ptr<AutoFill> getAutoFill();
        /**
         * @brief Returns the Vault's AutoFill
         */
        std::shared_ptr<Network> getNetwork();
        /**
         * @brief Returns the Vault's Clipboard
         */
        std::shared_ptr<Clipboard> getClipboard();

        /**
         * @brief Returns the Vendor of the Vault
         */
        virtual Vendor getVendor() = 0;
    protected:
        /**
         * @brief Returns the Vault's Private Storage
         */
        std::shared_ptr<Storage> getStorage();

        AuthState m_state;
        std::shared_ptr<Crypto> m_crypto;
        std::shared_ptr<Network> m_network;
        std::shared_ptr<Settings> m_settings;
        std::shared_ptr<Versioning> m_versioning;
        std::shared_ptr<Runtime> m_runtime;
        std::shared_ptr<Orchestrator> m_orchestrator;
        std::shared_ptr<Sync> m_sync;
        std::shared_ptr<AutoFill> m_autofill;
        std::shared_ptr<Clipboard> m_clipboard;

    private:
        /**
         * @brief Each Vault has its own storage path which is passed by the VaultManager.
        */
        std::shared_ptr<Storage> m_storage_;
        ItemId m_uuid_;
    };
}