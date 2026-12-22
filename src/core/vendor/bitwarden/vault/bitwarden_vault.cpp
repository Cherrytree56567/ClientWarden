#include "bitwarden_vault.h"

namespace clientwarden::vendor::bitwarden {
    BitWardenVault::BitWardenVault(ItemId uuid) : Vault(uuid) {
        m_crypto = std::make_shared<BitwardenCrypto>();
        m_network = std::make_shared<BitwardenNetwork>(m_settings);
        m_runtime = std::make_shared<BitwardenRuntime>(getStorage());
        m_versioning = std::make_shared<BitwardenVersioning>(m_network, m_runtime);
        m_orchestrator = std::make_shared<BitwardenOrchestrator>(m_crypto, m_network, m_runtime, 
            getStorage());
        m_autofill = std::make_shared<BitwardenAutoFill>(m_runtime, m_orchestrator, m_crypto);
        m_sync = std::make_shared<BitwardenSync>(m_runtime, m_network, m_orchestrator, m_settings, 
            getStorage());

        std::expected<bool, StorageError> exist_err = 
            getStorage()->exists("vault.json");
        if (exist_err.has_value() && exist_err.value()) {
            m_state = AuthState::Unlockable;
        } else {
            m_state = AuthState::LoggedOut;
        }
        spdlog::info("vault created: uuid={} vault={} runtime={}", uuid,
    static_cast<const void*>(this), static_cast<const void*>(m_runtime.get()));
    }

    BitWardenVault::~BitWardenVault() {
        lock();
    }

    void BitWardenVault::onNetworkEvent_(NetworkEvent event, std::string context_id, 
        nlohmann::json payload_json) {
        std::expected<Botan::secure_vector<uint8_t>, SettingsError> res_device_id = 
            m_settings->keychainGet("device_id");
        
        /**
         * @brief If we can't find the device Id then proceed to sync anyway.
         */
        if (res_device_id.has_value()) {
            if (utils::getString(res_device_id.value()) == context_id) {
                return;
            }
        }

        switch (event) {
            case NetworkEvent::CipherUpdated:
                if (!payload_json.is_object() || !payload_json.contains("Id") ||
                    !payload_json["Id"].is_string()) {
                    return;
                }

                m_sync->syncItem(payload_json["Id"], SyncItem::Item, 
                    SyncState::Modified);
                break;
                
            case NetworkEvent::CipherCreated:
                if (!payload_json.is_object() || !payload_json.contains("Id") ||
                    !payload_json["Id"].is_string()) {
                    return;
                }

                m_sync->syncItem(payload_json["Id"], SyncItem::Item, 
                    SyncState::CreatedOffline);
                break;
                
            case NetworkEvent::CipherDeleted:
                if (!payload_json.is_object() || !payload_json.contains("Id") ||
                    !payload_json["Id"].is_string()) {
                    return;
                }

                m_sync->syncItem(payload_json["Id"], SyncItem::Item, 
                    SyncState::PendingDelete);
                break;
                
            case NetworkEvent::FolderDeleted:
                if (!payload_json.is_object() || !payload_json.contains("Id") ||
                    !payload_json["Id"].is_string()) {
                    return;
                }

                m_sync->syncItem(payload_json["Id"], SyncItem::Folder, 
                    SyncState::PendingDelete);
                break;
                
            case NetworkEvent::AccountSettingsChanged:
            case NetworkEvent::AllCiphersChanged:
            case NetworkEvent::WholeVaultChanged:
            case NetworkEvent::OrgKeysChanged:
                m_sync->fullSync();
                break;
                
            case NetworkEvent::FolderCreated:
                if (!payload_json.is_object() || !payload_json.contains("Id") ||
                    !payload_json["Id"].is_string()) {
                    return;
                }

                m_sync->syncItem(payload_json["Id"], SyncItem::Folder, 
                    SyncState::CreatedOffline);
                break;
                
            case NetworkEvent::FolderUpdated:
                if (!payload_json.is_object() || !payload_json.contains("Id") ||
                    !payload_json["Id"].is_string()) {
                    return;
                }

                m_sync->syncItem(payload_json["Id"], SyncItem::Folder, 
                    SyncState::Modified);
                break;
                
            case NetworkEvent::CipherBinned:
                if (!payload_json.is_object() || !payload_json.contains("Id") ||
                    !payload_json["Id"].is_string()) {
                    return;
                }

                m_sync->syncItem(payload_json["Id"], SyncItem::Item, 
                    SyncState::Modified);
                break;
                
            case NetworkEvent::AuthRequest:
                /**
                 * @todo Support Device Login Requests.
                 */
                break;
                
            case NetworkEvent::Notification:
                /**
                 * @todo Support Notifications.
                 */
                break;
                
            case NetworkEvent::ConnectivityChanged:
                if (context_id == "online") {
                    m_sync->syncVault();
                }

                break;
                
            case NetworkEvent::LogOut:
                logout();
                break;
                
            default:
                break;
        }
    }

    LoginResult BitWardenVault::login(Credential cred) {
        PasswordCredential credential;

        if (std::holds_alternative<PasswordCredential>(cred)) {
            credential = std::get<PasswordCredential>(cred);

            std::expected<PreLoginResult, NetworkError> pre_login_res = 
                m_network->preLogin(credential.m_email);
            
            if (!pre_login_res.has_value()) {
                return AuthResult::InvalidCreds;
            }

            /**
             * @note We don't need to store the KDF Params bc it should be in the vault.
             */
            std::expected<Botan::secure_vector<uint8_t>, CryptoErrors> internal_key = 
                m_crypto->makeInternalKey(credential.m_password, credential.m_email,
                pre_login_res.value().params);
            
            if (!internal_key.has_value()) {
                return AuthResult::InvalidCreds;
            }

            std::expected<Botan::secure_vector<uint8_t>, CryptoErrors> hashed_password = 
                m_crypto->hashedPassword(credential.m_password, internal_key.value());
            
            if (!hashed_password.has_value()) {
                return AuthResult::InvalidCreds;
            }

            AuthKeys keys;
            keys.internal_key = std::move(internal_key.value());
            keys.master_password_hash = std::move(hashed_password.value());

            CryptoErrors keys_err = m_crypto->setAuthKeys(keys);

            if (keys_err != CryptoErrors::Success) {
                return AuthResult::CryptoError;
            }
        } else if (std::holds_alternative<MultiFactorProof>(cred) && m_password_cred_set_) {
            credential = m_password_cred_;
        } else {
            return AuthResult::InvalidParams;
        }

        std::expected<AuthKeys, CryptoErrors> auth_keys = 
            m_crypto->getKeys();
        
        if (!auth_keys.has_value()) {
            return AuthResult::CryptoError;
        }

        std::expected<TokenResult, NetworkError> token;
        
        if (std::holds_alternative<PasswordCredential>(cred)) {
            token = m_network->getToken(credential.m_email, 
                auth_keys.value().master_password_hash);
        } else if (std::holds_alternative<MultiFactorProof>(cred)) {
            token = m_network->getToken2FA(credential.m_email, 
                auth_keys.value().master_password_hash, std::get<MultiFactorProof>(cred));
        }
            
        if (!token.has_value()) {
            return AuthResult::NetworkError;
        }

        if (std::holds_alternative<NetworkAuthResult>(token.value())) {
            NetworkAuthResult auth_result = std::get<NetworkAuthResult>(token.value());

            m_network->setSession(auth_result.session);

            std::expected<void, SettingsError> keychain_err = 
                m_settings->keychainSet(KeychainSecurity::Sensitive, "access_token", 
                auth_result.session.access_token);
                
            if (!keychain_err.has_value()) {
                return AuthResult::KeychainError;
            }

            keychain_err = m_settings->keychainSet(KeychainSecurity::Sensitive, 
                "refresh_token", auth_result.session.refresh_token);
                
            if (!keychain_err.has_value()) {
                return AuthResult::KeychainError;
            }

            keychain_err = m_settings->keychainSet(KeychainSecurity::Secure, 
                "expires_at", utils::getSecureVector(auth_result.session.expires_at));
                
            if (!keychain_err.has_value()) {
                return AuthResult::KeychainError;
            }

            std::expected<bool, SyncError> sync_err = m_sync->fullSync();

            if (!sync_err.has_value() || (sync_err.has_value() && !sync_err.value())) {
                return AuthResult::SyncError;
            }

            RuntimeError run_err = m_runtime->loadVault();

            if (run_err != RuntimeError::Success) {
                return AuthResult::RuntimeError;
            }

            std::expected<Profile, RuntimeError> profile_err = 
                m_runtime->getProfile();
                
            if (!profile_err.has_value()) {
                return AuthResult::RuntimeError;
            }

            if (!profile_err.value().raw.contains("key") ||
                !profile_err.value().raw["key"].is_string()) {
                return AuthResult::InvalidVault;
            }

            CryptoErrors keys_err =
                m_crypto->setVaultKeys(utils::getSecureVector(
                    profile_err.value().raw["key"].get<std::string>()));
                
            if (keys_err != CryptoErrors::Success) {
                return AuthResult::CryptoError;
            }

            m_network->startTokenRefreshThread();
            m_network->startConnectivityThread();

            /**
             * @brief Check if its a Classic or WebSocket Sync and handle accordingly.
             */
            SyncMethod sync_method = m_settings->getSyncMethod();

            m_network->setEventHandler([&](NetworkEvent event, 
                std::string context_id, nlohmann::json payload) { 
                    onNetworkEvent_(event, context_id, payload); });

            if (sync_method == SyncMethod::Classic) {
                m_sync->startSyncThread();
            } else if (sync_method == SyncMethod::WebSocket) {
                m_network->listen();
            }

            if (m_password_cred_set_) {
                m_password_cred_.clear();
                m_password_cred_set_ = false;
            }

            m_state = AuthState::Unlocked;

            return AuthResult::Success;
        } else if (std::holds_alternative<MultiFactorChallenge>(token.value())) {
            m_password_cred_.m_email = credential.m_email;
            m_password_cred_set_ = true;

            m_state = AuthState::WaitingFor2FA;

            return std::get<MultiFactorChallenge>(token.value());
        } else {
            return AuthResult::Failed;
        }
    }

    AuthResult BitWardenVault::signup(SignupCredential cred) {
        return AuthResult::Unimplemented;
    }

    AuthResult BitWardenVault::unlock(UnlockCredential cred) {
        AuthKeys auth_keys;

        RuntimeError vault_err = m_runtime->loadVault();

        if (vault_err != RuntimeError::Success) {
            return AuthResult::InvalidVault;
        }

        std::expected<void, NetworkError> net_err = m_network->getURLs();

        if (!net_err.has_value()) {
            return AuthResult::InvalidVault;
        }

        /**
         * @brief Get AuthSession.
         */
        std::expected<Botan::secure_vector<uint8_t>, SettingsError> access_token_err = 
            m_settings->keychainGet("access_token");
            
        if (!access_token_err.has_value()) {
            return AuthResult::KeychainError;
        }

        std::expected<Botan::secure_vector<uint8_t>, SettingsError> refresh_token_err = 
            m_settings->keychainGet("refresh_token");
            
        if (!refresh_token_err.has_value()) {
            return AuthResult::KeychainError;
        }

        std::expected<Botan::secure_vector<uint8_t>, SettingsError> expires_at_err = 
            m_settings->keychainGet("expires_at");
            
        if (!expires_at_err.has_value()) {
            return AuthResult::KeychainError;
        }

        AuthSession session;
        session.access_token = std::move(access_token_err.value());
        session.refresh_token = std::move(refresh_token_err.value());
        session.expires_at = utils::getTime(expires_at_err.value());

        if (std::holds_alternative<UnlockPasswordCredential>(cred)) {
            UnlockPasswordCredential credential = std::get<UnlockPasswordCredential>(cred);

            /**
             * @brief Get Salt and KDF Params.
             */
            std::expected<nlohmann::json, RuntimeError> vault_info_err = 
                m_runtime->getVaultInfo();
        
            if (!vault_info_err.has_value()) {
                return AuthResult::InvalidVault;
            }

            nlohmann::json vault_info = vault_info_err.value();

            /**
             * @note Huge Block!
             */
            if (!vault_info.contains("masterPasswordUnlock") ||
                !vault_info["masterPasswordUnlock"].is_object() ||
                !vault_info["masterPasswordUnlock"].contains("kdf") ||
                !vault_info["masterPasswordUnlock"]["kdf"].is_object() ||
                !vault_info["masterPasswordUnlock"]["kdf"].contains("iterations") ||
                !vault_info["masterPasswordUnlock"]["kdf"]["iterations"].is_number_integer() ||
                !vault_info["masterPasswordUnlock"]["kdf"].contains("kdfType") ||
                !vault_info["masterPasswordUnlock"]["kdf"]["kdfType"].is_number_integer() ||
                !vault_info["masterPasswordUnlock"].contains("salt") ||
                !vault_info["masterPasswordUnlock"]["salt"].is_string()) {
                return AuthResult::InvalidVault;
            }

            std::string salt = vault_info["masterPasswordUnlock"]["salt"];

            KDFParams kdf_params;
            kdf_params.type = static_cast<KDFType>(
                vault_info["masterPasswordUnlock"]["kdf"]["kdfType"]);
            kdf_params.iterations = vault_info["masterPasswordUnlock"]["kdf"]["iterations"];

            if (kdf_params.type == KDFType::Argon2ID) {
                /**
                 * @todo TESTING - Check if memory is in KiB or MiB
                 */
                if (!vault_info["masterPasswordUnlock"]["kdf"].contains("memory") ||
                    !vault_info["masterPasswordUnlock"]["kdf"]["memory"].is_number_integer() ||
                    !vault_info["masterPasswordUnlock"]["kdf"].contains("parallelism") ||
                    !vault_info["masterPasswordUnlock"]["kdf"]["parallelism"].is_number_integer()) {
                    return AuthResult::InvalidVault;
                }

                kdf_params.memory = vault_info["masterPasswordUnlock"]["kdf"]["memory"];
                kdf_params.parallel = vault_info["masterPasswordUnlock"]["kdf"]["parallelism"];
            }

            /**
             * @brief Get AuthKeys.
             */
            std::expected<Botan::secure_vector<uint8_t>, CryptoErrors> internal_key = 
                m_crypto->makeInternalKey(credential.m_password, utils::getSecureVector(salt),
                kdf_params);
            
            if (!internal_key.has_value()) {
                return AuthResult::InvalidCreds;
            }

            std::expected<Botan::secure_vector<uint8_t>, CryptoErrors> hashed_password = 
                m_crypto->hashedPassword(credential.m_password, internal_key.value());
            
            if (!hashed_password.has_value()) {
                return AuthResult::InvalidCreds;
            }
            
            auth_keys.internal_key = std::move(internal_key.value());
            auth_keys.master_password_hash = std::move(hashed_password.value());
        } else if (std::holds_alternative<BiometricCredential>(cred)) {
            UnlockType unlock_type = m_settings->getUnlockType();

            if (unlock_type != UnlockType::Biometric) {
                return AuthResult::InvalidParams;
            }

            std::expected<AuthKeys, SettingsError> auth_keys_err = 
                m_settings->getBiometricKeys();
            
            if (!auth_keys_err.has_value()) {
                return AuthResult::SettingsError;
            }

            auth_keys = std::move(auth_keys_err.value());
        } else {
            return AuthResult::InvalidParams;
        }

        CryptoErrors auth_err = m_crypto->setAuthKeys(auth_keys);

        if (auth_err != CryptoErrors::Success) {
            return AuthResult::CryptoError;
        }

        m_network->setSession(session);

        std::expected<bool, SyncError> sync_err = 
            m_sync->syncVault();
            
        if (!sync_err.has_value() || (sync_err.has_value() && !sync_err.value())) {
            return AuthResult::SyncError;
        }

        std::expected<Profile, RuntimeError> profile_err = 
            m_runtime->getProfile();
                
        if (!profile_err.has_value()) {
            return AuthResult::RuntimeError;
        }

        if (!profile_err.value().raw.contains("key") ||
            !profile_err.value().raw["key"].is_string()) {
            return AuthResult::InvalidVault;
        }

        CryptoErrors keys_err =
            m_crypto->setVaultKeys(utils::getSecureVector(
                profile_err.value().raw["key"].get<std::string>()));
                
        if (keys_err != CryptoErrors::Success) {
            return AuthResult::CryptoError;
        }

        m_network->startTokenRefreshThread();
        m_network->startConnectivityThread();

        /**
         * @brief Check if its a Classic or WebSocket Sync and handle accordingly.
         */
        SyncMethod sync_method = m_settings->getSyncMethod();

        m_network->setEventHandler([&](NetworkEvent event, 
            std::string context_id, nlohmann::json payload) { 
                onNetworkEvent_(event, context_id, payload); });

        if (sync_method == SyncMethod::Classic) {
            m_sync->startSyncThread();
        } else if (sync_method == SyncMethod::WebSocket) {
            m_network->listen();
        }

        m_state = AuthState::Unlocked;

        return AuthResult::Success;
    }

    bool BitWardenVault::lock() {
        m_sync->stopSyncThread();
        m_network->stopListening();
        m_network->stopTokenRefreshThread();
        m_network->stopConnectivityThread();

        m_network->eraseSession();
        m_crypto->eraseKeys();

        m_state = AuthState::Unlockable;

        return true;
    }

    bool BitWardenVault::logout() {
        lock();

        /**
         * @todo: Logout on UI
         * @note Even if clearing fails, the tokens will be invalidated.
         */
        m_settings->keychainClear("access_token");
        m_settings->keychainClear("refresh_token");
        m_settings->keychainClear("expires_at");

        m_state = AuthState::LoggedOut;

        return true;
    }

    bool BitWardenVault::setupBiometricUnlock(UnlockType type) {
        std::expected<AuthKeys, CryptoErrors> auth_keys_err = 
            m_crypto->getKeys();
        
        if (!auth_keys_err.has_value()) {
            return false;
        }

        std::expected<void, SettingsError> bio_err = 
            m_settings->enableBiometricUnlock(type, auth_keys_err.value());
        
        if (!bio_err.has_value()) {
            auth_keys_err.value().clear();
            return false;
        }

        return true;
    }

    std::expected<bool, AuthResult> BitWardenVault::checkReprompt(
        Botan::secure_vector<uint8_t> password) {
        std::expected<AuthKeys, CryptoErrors> auth_keys_err = 
            m_crypto->getKeys();
        
        if (!auth_keys_err.has_value()) {
            return std::unexpected(AuthResult::CryptoError);
        }

        std::expected<nlohmann::json, RuntimeError> vault_info_err = 
            m_runtime->getVaultInfo();
        
        if (!vault_info_err.has_value()) {
            return std::unexpected(AuthResult::InvalidVault);
        }

        nlohmann::json vault_info = vault_info_err.value();

        /**
         * @note Huge Block!
         */
        if (!vault_info.contains("masterPasswordUnlock") ||
            !vault_info["masterPasswordUnlock"].is_object() ||
            !vault_info["masterPasswordUnlock"].contains("kdf") ||
            !vault_info["masterPasswordUnlock"]["kdf"].is_object() ||
            !vault_info["masterPasswordUnlock"]["kdf"].contains("iterations") ||
            !vault_info["masterPasswordUnlock"]["kdf"]["iterations"].is_number_integer() ||
            !vault_info["masterPasswordUnlock"]["kdf"].contains("kdfType") ||
            !vault_info["masterPasswordUnlock"]["kdf"]["kdfType"].is_number_integer() ||
            !vault_info["masterPasswordUnlock"].contains("salt") ||
            !vault_info["masterPasswordUnlock"]["salt"].is_string()) {
            return std::unexpected(AuthResult::InvalidVault);
        }

        std::string salt = vault_info["masterPasswordUnlock"]["salt"];

        KDFParams kdf_params;
        kdf_params.type = static_cast<KDFType>(
            vault_info["masterPasswordUnlock"]["kdf"]["kdfType"]);
        kdf_params.iterations = vault_info["masterPasswordUnlock"]["kdf"]["iterations"];

        if (kdf_params.type == KDFType::Argon2ID) {
            /**
             * @todo TESTING - Check if memory is in KiB or MiB
             */
            if (!vault_info["masterPasswordUnlock"]["kdf"].contains("memory") ||
                !vault_info["masterPasswordUnlock"]["kdf"]["memory"].is_number_integer() ||
                !vault_info["masterPasswordUnlock"]["kdf"].contains("parallelism") ||
                !vault_info["masterPasswordUnlock"]["kdf"]["parallelism"].is_number_integer()) {
                return std::unexpected(AuthResult::InvalidVault);
            }

            kdf_params.memory = vault_info["masterPasswordUnlock"]["kdf"]["memory"];
            kdf_params.parallel = vault_info["masterPasswordUnlock"]["kdf"]["parallelism"];
        }

        std::expected<Profile, RuntimeError> profile = m_runtime->getProfile();

        if (!profile.has_value()) {
            return std::unexpected(AuthResult::RuntimeError);
        }

        /**
         * @brief Get AuthKeys.
         */
        std::expected<Botan::secure_vector<uint8_t>, CryptoErrors> internal_key = 
            m_crypto->makeInternalKey(password, profile.value().email, kdf_params);
            
        if (!internal_key.has_value()) {
            return std::unexpected(AuthResult::InvalidCreds);
        }

        std::expected<Botan::secure_vector<uint8_t>, CryptoErrors> hashed_password = 
            m_crypto->hashedPassword(password, internal_key.value());
            
        if (!hashed_password.has_value()) {
            return std::unexpected(AuthResult::InvalidCreds);
        }

        if ((internal_key.value() == auth_keys_err.value().internal_key) &&
            (hashed_password.value() == auth_keys_err.value().master_password_hash)) {
            return true;
        }

        return false;
    }
    
    std::shared_ptr<GenericItem> BitWardenVault::getItem(ItemId uuid) {
        return std::make_shared<BitwardenGenericItem>(*this, uuid, false);
    }

    std::shared_ptr<Folder> BitWardenVault::getFolder(ItemId uuid) {
        return std::make_shared<BitwardenFolder>(*this, uuid, false);
    }
    
    std::shared_ptr<Folder> BitWardenVault::createFolder() {
        return std::make_shared<BitwardenFolder>(*this, "", true);
    }
    
    std::shared_ptr<Query> BitWardenVault::getQuery() {
        return std::make_shared<BitwardenQuery>(*this);
    }

    Vendor BitWardenVault::getVendor() {
        return Vendor::BitWarden;
    }
}