import Foundation

@objcMembers
@Observable
final class UIFeatures: NSObject {
    static let instance = UIFeatures()
    @objc public var cb_checkBankAccount: (() -> Bool)?
    @objc public var cb_checkPassport: (() -> Bool)?
    @objc public var cb_checkDriversLicense: (() -> Bool)?
    
    func checkBankAccount() -> Bool {
        if let result = cb_checkBankAccount?() {
            return result
        } else {
            ToastStore.instance.toasts.append(Toast(message: "No callback set for checkBankAccount"))
            return false
        }
    }
    
    func checkPassport() -> Bool {
        if let result = cb_checkPassport?() {
            return result
        } else {
            ToastStore.instance.toasts.append(Toast(message: "No callback set for checkPassport"))
            return false
        }
    }
    
    func checkDriversLicense() -> Bool {
        if let result = cb_checkDriversLicense?() {
            return result
        } else {
            ToastStore.instance.toasts.append(Toast(message: "No callback set for checkDriversLicense"))
            return false
        }
    }
}
