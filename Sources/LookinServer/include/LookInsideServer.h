#ifndef LookInsideServer_Public_h
#define LookInsideServer_Public_h

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Posted on the main thread whenever the server's license state flips.
/// Notification object is nil; read `+[LookInsideServer isLicensed]` to get
/// the current value. The notification fires on every transition — a new
/// client connecting without a valid handshake will flip to NO, a successful
/// verify flips to YES, and disconnecting flips back to NO.
FOUNDATION_EXPORT NSNotificationName const LookInsideServerLicenseStateDidChangeNotification;

/// Public entry point for consumers embedding the LookInsideServer package
/// in a target app. Everything else in this package is implementation detail
/// of the Peertalk wire protocol between the target and the LookInside host
/// application, and is not considered API.
@interface LookInsideServer : NSObject

/// YES when a LookInside host app is currently connected *and* has passed
/// the embedded-root license handshake. NO before any host connects, between
/// connections, and after a failed verify. Safe to read from any thread.
///
/// Typical use: gate any extra debug-only affordances you expose on top of
/// LookInside (overlays, custom attribute groups, in-app menus) on this
/// property so they never appear until an authorized inspector is attached.
@property(class, atomic, readonly) BOOL isLicensed;

@end

NS_ASSUME_NONNULL_END

#endif /* LookInsideServer_Public_h */
