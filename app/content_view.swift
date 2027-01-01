import SwiftUI
import UIKit

@main
struct TerminusApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}

struct ContentView: View {
    @State private var running = false
    @State private var status = "READY"
    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            VStack(spacing: 20) {
                Text("Terminus").font(.system(size: 28, weight: .bold, design: .monospaced))
                Text("Kernel read/write + RemoteCall").font(.system(size: 13, design: .monospaced))
                Text(status).font(.system(size: 13, design: .monospaced))
                runButton("KRW POC") { run(remoteCall: false) }
                runButton("REMOTECALL") { run(remoteCall: true) }
            }
            .foregroundStyle(Color.white)
            .padding(24)
        }
        .preferredColorScheme(.dark)
        .onAppear {
            if automatic("--krw-only") { run(remoteCall: false) }
            else if automatic("--sbx-escape") { runSbxEscape() }
            else if automatic("--sbx-krw") { runSbxKrw() }
            else if automatic("--txm-probe1") { runTxmProbe1() }
            else if automatic("--auto-run") { run(remoteCall: true) }
        }
    }
    private func automatic(_ argument: String) -> Bool { CommandLine.arguments.contains(argument) }
    private func runButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(title, action: action)
            .font(.system(size: 14, weight: .semibold, design: .monospaced))
            .foregroundStyle(Color.black)
            .frame(maxWidth: .infinity, minHeight: 44)
            .background(Color.white)
            .disabled(running)
            .opacity(running ? 0.55 : 1)
    }
    private func runSbxEscape() {
        guard !running else { return }
        running = true
        status = "RUNNING SBX ESCAPE"
        DemoRunSbxEscape { success in
            DispatchQueue.main.async {
                running = false
                status = success ? "SBX ESCAPE PASS" : "SBX ESCAPE FAILED"
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { exit(success ? 0 : 1) }
            }
        }
    }
    private func runTxmProbe1() {
        guard !running else { return }
        running = true
        status = "RUNNING TXM PROBE1"
        DemoRunTxmProbe1 { success in
            DispatchQueue.main.async {
                running = false
                status = success ? "TXM PROBE1 DONE" : "TXM PROBE1 FAIL"
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { exit(success ? 0 : 1) }
            }
        }
    }
    private func runSbxKrw() {
        guard !running else { return }
        running = true
        status = "RUNNING SBX KRW"
        DemoRunSbxKrw { success in
            DispatchQueue.main.async {
                running = false
                status = success ? "SBX KRW PASS" : "SBX KRW FAILED"
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { exit(success ? 0 : 1) }
            }
        }
    }
    private func run(remoteCall: Bool) {
        guard !running else { return }
        running = true
        status = remoteCall ? "RUNNING REMOTECALL" : "STARTING KRW"
        UIApplication.shared.isIdleTimerDisabled = true
        DemoRun(remoteCall) { success in
            DispatchQueue.main.async {
                running = false
                status = success ? (remoteCall ? "REMOTECALL COMPLETE" : "KRW PASS") : "FAILED"
                UIApplication.shared.isIdleTimerDisabled = false
                let automaticRun = automatic("--auto-run") || automatic("--krw-only")
                if !success { if automaticRun { exit(1) }; return }
                if !remoteCall { if automatic("--krw-only") { exit(0) }; return }
                // The overlay belongs to SpringBoard, so it remains after this app exits.
                DispatchQueue.main.asyncAfter(deadline: .now() + 1) {
                    UIApplication.shared.perform(NSSelectorFromString("suspend"))
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { exit(0) }
                }
            }
        }
    }
}
