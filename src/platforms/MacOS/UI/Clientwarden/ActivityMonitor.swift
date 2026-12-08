import AppKit

@objc
enum ActivityMonitorType: Int {
    case timer
    case app_backgrounded
    case sleep
    case none
}

@objcMembers
@Observable
final class ActivityMonitor: NSObject {
    static let instance = ActivityMonitor()
    private var lastActivityDate = Date()
    private var localMonitor: Any?

    @objc public var cb_getAutoLockDelay: (() -> Int)?
    @objc public var cb_getAutoLockType: (() -> ActivityMonitorType)?
    @objc public var cb_setAutoLock: ((Int, ActivityMonitorType) -> Bool)?
    
    func start() {
        localMonitor = NSEvent.addLocalMonitorForEvents(matching: [.mouseMoved, .leftMouseDown, .rightMouseDown, 
            .keyDown, .scrollWheel]) { [weak self] event in
            self?.lastActivityDate = Date()
            // TODO

            return event
        }
    }

    deinit {
        if let localMonitor {
            NSEvent.removeMonitor(localMonitor)
        }
    }
}
