#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Initializes kernel read/write and optionally runs the RemoteCall overlay.
/// Both modes restore their temporary kernel state before reporting success.
void DemoRun(BOOL remoteCall, void (^completion)(BOOL passed));
void DemoRunSbxEscape(void (^completion)(BOOL passed));
void DemoRunSbxKrw(void (^completion)(BOOL passed));
void DemoRunTxmProbe1(void (^completion)(BOOL passed));

NS_ASSUME_NONNULL_END
