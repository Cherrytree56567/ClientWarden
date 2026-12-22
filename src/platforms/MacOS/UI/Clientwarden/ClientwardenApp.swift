import SwiftUI

class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private var screenCaptureTimer: Timer?

    /*
     * Screen Capture stuff.
    */
    func applyScreenCaptureSetting() {
        DispatchQueue.main.async {
            for window in NSApplication.shared.windows {
                window.sharingType = SettingsPanel.instance.getScrshot() ? .readOnly : .none
            }
        }
    }

    /*
     * Screen Capture stuff + Window Closing Anim
    */
    func applicationDidFinishLaunching(_ notification: Notification) {
        /*
         * We need to call this here since its used here before the Settings View
         */
        #if NON_XCODE_BUILD
            SettingsBridge.setupCallbacks()
        #endif
        SettingsPanel.instance.getInfo()

        applyScreenCaptureSetting()

        screenCaptureTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            self?.applyScreenCaptureSetting()
        }

        /*
         * Window Closing Anim
         */
        for window in NSApplication.shared.windows {
            assignDelegate(window)
        }

        NotificationCenter.default.addObserver(
            self,
            selector: #selector(windowSelected(_:)),
            name: NSWindow.didBecomeKeyNotification,
            object: nil
        )
    }

    /*
     * Needs to be exposed
     * argument of '#selector' refers to instance method 'windowSelected' that is not exposed to Objective-C
    */
    @objc func windowSelected(_ notification: Notification) {
        if let window = notification.object as? NSWindow {
            assignDelegate(window)
        }
    }

    func assignDelegate(_ window: NSWindow) {
        if (window.delegate !== self && window.title == "Clientwarden") {
            window.delegate = self
        }
    }
    
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let window = NSApp.windows.first(where: { $0.title == "Clientwarden" }) else {
            return .terminateNow
        }

        window.close()
        
        if (ClientwardenWindow.instance.shutdown() == true) {
            return .terminateNow
        } else {
            return .terminateCancel
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if (sender.frame.width <= 1) {
            return true
        }

        sender.titleVisibility = .hidden
        
        var frame = sender.frame

        NSAnimationContext.runAnimationGroup({ context in
            context.duration = 0.3
            #if NON_XCODE_BUILD
                context.timingFunction = CAMediaTimingFunction(name: "easeIn")
            #endif
            
            frame.size.width = 0

            sender.animator().setFrame(frame, display: true)
        }, completionHandler: {
            sender.close()
        })

        return false
    }
}

@objc
enum WindowState: Int {
    case Login
    case Unlock
    case Vault
    case Empty
    case BSOD
}

@objcMembers
@Observable
final class ClientwardenWindow: NSObject {
    static let instance = ClientwardenWindow()

    /*
     * Needs to be public so that SDK Handler
     * can access it
     */
    public var p_state: WindowState = .Empty
    
    @objc public var state: WindowState {
        get { p_state }
        set {
            DispatchQueue.main.async {
                withAnimation(.easeInOut(duration: 0.25)) {
                    self.p_state = newValue
                }
            }
        }
    }
    
    @objc public var cb_getState: (() -> WindowState)?
    @objc public var cb_lock: (() -> Bool)?
    @objc public var cb_shutdown: (() -> Bool)?
    
    func getState() {
        if let res = cb_getState?() {
            state = res
        } else {
            ToastStore.instance.toasts.append(Toast(message: "No callback set for getState"))
        }
    }
    
    func shutdown() -> Bool {
        if let res = cb_shutdown?() {
            if (!res) {
                ToastStore.instance.toasts.append(Toast(message: "Failed to Shutdown"))
                return false
            }
            
            return true
        } else {
            ToastStore.instance.toasts.append(Toast(message: "No callback set for getState"))
            return false
        }
    }
    
    func lock() {
        state = WindowState.Empty
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let res = self?.cb_lock?()

            DispatchQueue.main.async {
                if let r_res = res {
                    if (r_res) {
                        ClientwardenWindow.instance.state = WindowState.Unlock
                        SidePanel.instance.closeItem()
                        ItemsPanel.instance.elements = []
                        ItemsPanel.instance.filteredElements = []
                        ItemsPanel.instance.searchQuery = ""
                    } else {
                        ToastStore.instance.toasts.append(Toast(message: "Failed to Lock Vault"))
                        ClientwardenWindow.instance.state = WindowState.Vault
                    }
                } else {
                    ToastStore.instance.toasts.append(Toast(message: "No callback set for lock"))
                    ClientwardenWindow.instance.state = WindowState.Vault
                }
            }
        }
    }
}

@main
struct ClientwardenApp: App {
    private var data: ClientwardenWindow = ClientwardenWindow.instance
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    @Environment(\.openWindow) private var openWindow
    
    var body: some Scene {
        WindowGroup("Clientwarden") {
            VStack {
                switch data.state {
                    case .Login:
                        LoginView()
                        .toast(
                            Binding(
                                get: { ToastStore.instance.toasts },
                                set: { ToastStore.instance.toasts = $0 }
                            )
                        )
                    case .Unlock:
                        UnlockView()
                        .toast(
                            Binding(
                                get: { ToastStore.instance.toasts },
                                set: { ToastStore.instance.toasts = $0 }
                            )
                        )
                    case .Vault:
                        HStack(spacing: 0) {
                            NavigationSplitView {
                                NavigationPanelView()
                            } content: {
                                ItemsPanelView()
                                    .id(NavigationPanel.instance.refresh)
                            } detail: {
                                SidePanelView()
                            }
                        }
                        .frame(minWidth: 700, maxWidth: 700, minHeight: 400, maxHeight: 400)
                        .toast(
                            Binding(
                                get: { ToastStore.instance.toasts },
                                set: { ToastStore.instance.toasts = $0 }
                            )
                        )
                    case .Empty:
                        VStack {
                            ProgressView()
                                .controlSize(.large)
                        }
                        .frame(minWidth: 700, maxWidth: 700, minHeight: 400, maxHeight: 400)
                    case .BSOD:
                        VStack(alignment: .leading) {
                            HStack(alignment: .top) {
                                Text(":(")
                                    .font(.system(size: 64, weight: .bold, design: .rounded))
                                    .padding(32)
                                    .padding(.leading, 20)
                                
                                Text("Oh No!")
                                    .font(.system(size: 64, weight: .bold))
                                    .padding(.top, 36)
                            }
                            HStack(alignment: .top) {
                                Text("Clientwarden has crashed!")
                                    .font(.system(size: 24))
                                    .padding(.leading, 48)
                                    .padding(.top, -36)
                                    .frame(maxHeight: .infinity, alignment: .top)
                            }
                        }
                        .frame(minWidth: 700, maxWidth: 700, minHeight: 400, maxHeight: 400)
                }
            }
            .onAppear {
                #if NON_XCODE_BUILD
                    CWAppBridge.setupCallbacks()
                    ActivityMonitorBridge.setupCallbacks()
                    UIFeaturesBridge.setupCallbacks()
                    SDKHandler.instance.observe()
                #endif
                data.getState()
            }
        }
        .windowResizability(.contentSize)
        .commands {
            CommandGroup(replacing: .newItem) { } 
            CommandGroup(replacing: .appInfo) {
                Button("About ClientWarden") {
                    openWindow(id: "about")
                }
            }
            if (data.state == WindowState.Vault) {
                CommandMenu("Vault") {
                    Button("Lock") {
                        withAnimation {
                            data.lock()
                        }
                    }
                    .keyboardShortcut("L", modifiers: [.command])
                }
            }
        }

        Window("Unlock Vault", id: "autofillUnlock") {
            AutofillUnlockView()
        }
        .windowResizability(.contentSize)
        .defaultPosition(.center)
        .windowStyle(.hiddenTitleBar)
        .windowToolbarStyle(.unified(showsTitle: false))
        .restorationBehavior(.disabled)
        .handlesExternalEvents(matching: ["autofillUnlock"])

        Window("About ClientWarden", id: "about") {
            AboutView()
        }
        .windowResizability(.contentSize)
        .defaultPosition(.center)
        .restorationBehavior(.disabled)
        
        Settings {
            SettingsView()
        }
    }
}

#Preview {
    
    PreviewData().test1()
}
