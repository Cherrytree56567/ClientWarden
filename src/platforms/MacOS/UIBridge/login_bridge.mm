#import "login_bridge.h"
#import <Cocoa/Cocoa.h>
#import "clientwarden-Swift.h"
#include "vault/vault.h"

@implementation LoginBridge

/**
 * @brief SetupCallbacks runs all the callback funcs which setup callbacks for an individual 
 *  callback.
*/
+ (void)setupCallbacks {
    [self cb_login];
    [self cb_submitCode];
    [self cb_usePasskey];
}

/**
 * @brief cb_login takes in an email and password to generate a cred and generate a vector of urls
 *  that can be passed to login which will then create a vault, pass the urls and attempt to login.
*/
+ (void)cb_login {
    Login.instance.cb_login = ^BOOL(NSString* email, NSString* password, NSString* vaultURL, NSString* mainURL, 
                                                NSString* apiURL, NSString* wssURL, NSString* iconURL) {
        try {
            clientwarden::VaultManager& v_inst = clientwarden::VaultManager::instance();

            /**
             * @brief Get all the Urls
            */
            std::vector<Botan::secure_vector<uint8_t>> urls;
            urls.push_back(clientwarden::utils::getSecureVector(vaultURL.UTF8String));
            urls.push_back(clientwarden::utils::getSecureVector(mainURL.UTF8String));
            urls.push_back(clientwarden::utils::getSecureVector(apiURL.UTF8String));
            urls.push_back(clientwarden::utils::getSecureVector(iconURL.UTF8String));
            urls.push_back(clientwarden::utils::getSecureVector(wssURL.UTF8String));

            /**
             * @brief Get the password cred, and erase it after login.
            */
            clientwarden::PasswordCredential cred;
            cred.m_email = clientwarden::utils::getSecureVector(email.UTF8String);
            cred.m_password = clientwarden::utils::getSecureVector(password.UTF8String);

            ItemId vault_id;

            std::expected<LoginResult, VaultManagerError> login_res = 
                v_inst.login(cred, clientwarden::Vendor::BitWarden, vault_id, urls);
            
            cred.clear();
            
            /**
             * @brief If it fails, dispatch an invalid URL or invalid creds notif.
            */
            if (!login_res.has_value()) {
                if (login_res.error() == clientwarden::VaultManagerError::InvalidURLs) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Invalid URLs"];
                        [[ToastStore instance] addToast:toast];
                    });
                } else {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Wrong Email or Password"];
                        [[ToastStore instance] addToast:toast];
                    });
                }
                return NO;
            }

            /**
             * @brief If its a failed AuthResult, fail, otherwise, change the vault and succeed.
            */
            if (std::holds_alternative<clientwarden::AuthResult>(login_res.value()) &&
                std::get<clientwarden::AuthResult>(login_res.value()) != clientwarden::AuthResult::Success) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    Toast* toast = [[Toast alloc] initWithMessage:@"Wrong Email or Password"];
                    [[ToastStore instance] addToast:toast];
                });
                return NO;
            }

            /**
             * @brief Display the appropriate screen for the Multi Factor Challenge.
            */
            if (std::holds_alternative<clientwarden::vault::MultiFactorChallenge>(login_res.value())) {
                clientwarden::vault::MultiFactorChallenge mfc= 
                    std::get<clientwarden::vault::MultiFactorChallenge>(login_res.value());
                
                if (mfc.available_methods.size() < 1) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Invalid Multi Factor Challenge"];
                        [[ToastStore instance] addToast:toast];
                    });
                    return NO;
                }

                if (mfc.available_methods[0] == clientwarden::vault::MultiFactorChallenge::TOTP) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Login.instance.ViewType = LoginViewTypeTOTP;
                        ClientwardenWindow.instance.state = WindowStateLogin;
                    });
                    return YES;
                } else if (mfc.available_methods[0] == clientwarden::vault::MultiFactorChallenge::Email) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Login.instance.ViewType = LoginViewTypeEmail;
                        ClientwardenWindow.instance.state = WindowStateLogin;
                    });
                    return YES;
                } else if (mfc.available_methods[0] == clientwarden::vault::MultiFactorChallenge::Passkey) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Login.instance.ViewType = LoginViewTypePasskey;
                        ClientwardenWindow.instance.state = WindowStateLogin;
                    });
                    return YES;
                } else {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Invalid Multi Factor Challenge"];
                        [[ToastStore instance] addToast:toast];
                    });
                    return NO;
                }
            }

            dispatch_async(dispatch_get_main_queue(), ^{
                ClientwardenWindow.instance.state = WindowStateVault;
            });

            return YES;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Login.instance.ViewType = LoginViewTypeLogin;
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to Authenticate"];
                [[ToastStore instance] addToast:toast];
            });

            return NO;
        }
    };
}

/**
 * @brief submitCode creates a multi factor proof and passes the main vault id (this will prob be
 *  changed later on to support more vaults) to continue the login.
 */
+ (void)cb_submitCode {
    Login.instance.cb_submitCode = ^BOOL(NSString* code, BOOL remember) {
        try {
            ClientWarden::Vault& v_inst = ClientWarden::Vault::Instance();

            LoginViewType type = Login.instance.ViewType;

            clientwarden::vault::MultiFactorProof proof;
            proof = type == LoginViewTypeTOTP ? clientwarden::vault::MultiFactorAuth::TOTP :
                clientwarden::vault::MultiFactorAuth::Email;
            proof.code = clientwarden::utils::getSecureVector(code.UTF8String);
            proof.remember = (bool)remember;

            std::expected<LoginResult, VaultManagerError> login_res = 
                v_inst.continueLogin(proof, v_inst.getMainVault());
            
            Botan::secure_scrub_memory(proof.code.data(), proof.code.size());
            
            if (!login_res.has_value()) {
                if (login_res.error() == clientwarden::VaultManagerError::InvalidURLs) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Invalid URLs"];
                        [[ToastStore instance] addToast:toast];
                    });
                } else {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Wrong Email or Password"];
                        [[ToastStore instance] addToast:toast];
                    });
                }
                return NO;
            }

            /**
             * @brief If its a failed AuthResult, fail, otherwise, change the vault and succeed.
            */
            if (std::holds_alternative<clientwarden::AuthResult>(login_res.value()) &&
                std::get<clientwarden::AuthResult>(login_res.value()) != clientwarden::AuthResult::Success) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    Toast* toast = [[Toast alloc] initWithMessage:@"Wrong Email or Password"];
                    [[ToastStore instance] addToast:toast];
                });
                return NO;
            }

            /**
             * @brief Display the appropriate screen for the Multi Factor Challenge.
            */
            if (std::holds_alternative<clientwarden::vault::MultiFactorChallenge>(login_res.value())) {
                clientwarden::vault::MultiFactorChallenge mfc= 
                    std::get<clientwarden::vault::MultiFactorChallenge>(login_res.value());
                
                if (mfc.available_methods.size() < 1) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Invalid Multi Factor Challenge"];
                        [[ToastStore instance] addToast:toast];
                    });
                    return NO;
                }

                if (mfc.available_methods[0] == clientwarden::vault::MultiFactorChallenge::TOTP) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Login.instance.ViewType = LoginViewTypeTOTP;
                        ClientwardenWindow.instance.state = WindowStateLogin;
                    });
                    return YES;
                } else if (mfc.available_methods[0] == clientwarden::vault::MultiFactorChallenge::Email) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Login.instance.ViewType = LoginViewTypeEmail;
                        ClientwardenWindow.instance.state = WindowStateLogin;
                    });
                    return YES;
                } else if (mfc.available_methods[0] == clientwarden::vault::MultiFactorChallenge::Passkey) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Login.instance.ViewType = LoginViewTypePasskey;
                        ClientwardenWindow.instance.state = WindowStateLogin;
                    });
                    return YES;
                } else {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        Toast* toast = [[Toast alloc] initWithMessage:@"Invalid Multi Factor Challenge"];
                        [[ToastStore instance] addToast:toast];
                    });
                    return NO;
                }
            }

            dispatch_async(dispatch_get_main_queue(), ^{
                ClientwardenWindow.instance.state = WindowStateVault;
            });

            return YES;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to submit code"];
                [[ToastStore instance] addToast:toast];
            });
            return NO;
        }
    };
}

static LoginBridge* p_loginBridge = nil;

/*
 * usePasskey is used when BitWarden requests a Passkey
 * to be used to login.
 */
+ (void)cb_usePasskey {
    Login.instance.cb_usePasskey = ^BOOL() {
        try {/*
            p_loginBridge = [LoginBridge new];
            ClientWarden::Vault& v_inst = ClientWarden::Vault::Instance();

            keychain::Error e1;

            NSData* challenge = [NSData dataWithBytes:v_inst.passkeyChallenge.data() length:v_inst.passkeyChallenge.size()];
            NSString* rpID = [NSString stringWithUTF8String:keychain::getPassword(CWbundleID, "vaultURL", e1).c_str()];

            if (e1.type != keychain::ErrorType::NoError) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    Toast* toast = [[Toast alloc] initWithMessage:@"Failed to use KeyChain"];
                    [[ToastStore instance] addToast:toast];
                });
                return NO;
            }
            
            ASAuthorizationPlatformPublicKeyCredentialProvider* provider = 
                [[ASAuthorizationPlatformPublicKeyCredentialProvider alloc] initWithRelyingPartyIdentifier:rpID];

            ASAuthorizationPlatformPublicKeyCredentialAssertionRequest* request =
                [provider createCredentialAssertionRequestWithChallenge:challenge];

            ASAuthorizationController* controller = [[ASAuthorizationController alloc] initWithAuthorizationRequests:@[request]];
            controller.delegate = p_loginBridge;
            controller.presentationContextProvider = p_loginBridge;
            [controller performRequests];
*/
            return YES;
        } catch (...) {
            dispatch_async(dispatch_get_main_queue(), ^{
                Toast* toast = [[Toast alloc] initWithMessage:@"Failed to use passkey"];
                [[ToastStore instance] addToast:toast];
            });
            return NO;
        }
    };
}
/*
#pragma mark - ASAuthorizationControllerDelegate

- (void)authorizationController:(ASAuthorizationController *)controller
    didCompleteWithAuthorization:(ASAuthorization *)authorization {
    ClientWarden::Vault& v_inst = ClientWarden::Vault::Instance();

    clientwarden::vault::MultiFactorProof proof;
    proof = clientwarden::vault::MultiFactorAuth::Passkey;
    proof.code = clientwarden::utils::getSecureVector(code.UTF8String);
    proof.remember = (bool)remember;

    std::expected<LoginResult, VaultManagerError> login_res = 
        v_inst.continueLogin(proof, v_inst.getMainVault());

    ASAuthorizationPlatformPublicKeyCredentialAssertion* cred =
        (ASAuthorizationPlatformPublicKeyCredentialAssertion *)authorization.credential;

    NSData* credentialID = cred.credentialID;
    NSData* authData = cred.rawAuthenticatorData;
    NSData* clientData = cred.rawClientDataJSON;
    NSData* signature = cred.signature;
    
    std::string c_id = std::string((const char*)credentialID.bytes, credentialID.length);
    std::string c_authData = std::string((const char*)authData.bytes, authData.length);
    std::string c_clientData = std::string((const char*)clientData.bytes, clientData.length);
    std::string c_signature = std::string((const char*)signature.bytes, signature.length);

    bool result;

    if (v_inst.state == ClientWarden::AuthState::WaitingForPasskey) {
        result = v_inst.Login(c_id, c_authData, c_clientData, c_signature);
    } else {
        dispatch_async(dispatch_get_main_queue(), ^{
            Toast* toast = [[Toast alloc] initWithMessage:@"Failed to use passkey"];
            [[ToastStore instance] addToast:toast];
        });
        return;
    }

    if (!result) {
        dispatch_async(dispatch_get_main_queue(), ^{
            Toast* toast = [[Toast alloc] initWithMessage:@"Failed to use passkey"];
            [[ToastStore instance] addToast:toast];
        });
        return;
    }

    dispatch_async(dispatch_get_main_queue(), ^{
        Login.instance.ViewType = LoginViewTypeLogin;
        ClientwardenWindow.instance.state = WindowStateVault;
    });
}

- (void)authorizationController:(ASAuthorizationController *)controller
            didCompleteWithError:(NSError *)error {
    dispatch_async(dispatch_get_main_queue(), ^{
        Toast* toast = [[Toast alloc] initWithMessage:@"Failed to use passkey"];
        [[ToastStore instance] addToast:toast];
    });
}

#pragma mark - Presentation

- (ASPresentationAnchor)presentationAnchorForAuthorizationController:(ASAuthorizationController *)controller {
    return NSApplication.sharedApplication.keyWindow ?: NSApplication.sharedApplication.windows.firstObject;
}
*/
@end