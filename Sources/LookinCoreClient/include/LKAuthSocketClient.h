#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// MIT-safe JSON-over-Unix-socket client for the LookInside Authenticator helper.
///
/// The helper runs as `LookInsideAuthServer` (see the `LookInsideAuthenticator`
/// repo) and exposes a tiny JSON envelope protocol on
/// `/tmp/lookinside-auth.sock` by default. This class speaks that protocol from
/// the MIT side of the codebase so the `lookinside` CLI can request license
/// signatures without linking the Host App's proprietary bridge.
///
/// Every call opens a fresh socket, writes the request, half-closes the write
/// side, reads to EOF, and parses the response. Blocking; callers should run
/// on a background queue if they care about main-thread responsiveness.
@interface LKAuthSocketClient : NSObject

/// Default socket path. Mirrors `AuthServerConfiguration.defaultSocketPath`.
@property(class, nonatomic, readonly) NSString *defaultSocketPath;

/// Env var name that, if set, overrides `defaultSocketPath`.
/// Mirrors `AuthServerConfiguration.socketPathEnvironmentKey`.
@property(class, nonatomic, readonly) NSString *socketPathEnvironmentKey;

/// Uses `LOOKINSIDE_AUTH_SERVER_SOCKET_PATH` if set, else `defaultSocketPath`.
- (instancetype)init;

/// Uses an explicit socket path. Primarily for tests.
- (instancetype)initWithSocketPath:(NSString *)socketPath NS_DESIGNATED_INITIALIZER;

/// Round-trips a JSON-RPC style request. `payload` must be JSON-serialisable;
/// returns the decoded response payload dictionary on success.
///
/// Errors surface transport failures, invalid JSON, protocol-version mismatches,
/// and any `{ok: false, error: {code, message}}` envelope sent by the helper.
- (nullable NSDictionary<NSString *, id> *)
    sendMethod:(NSString *)method
       payload:(NSDictionary<NSString *, id> *)payload
         error:(NSError **)error;

@end

FOUNDATION_EXPORT NSString * const LKAuthSocketClientErrorDomain;

typedef NS_ERROR_ENUM(LKAuthSocketClientErrorDomain, LKAuthSocketClientErrorCode) {
    LKAuthSocketClientErrorCodeTransport       = 1,
    LKAuthSocketClientErrorCodeEncoding        = 2,
    LKAuthSocketClientErrorCodeInvalidResponse = 3,
    LKAuthSocketClientErrorCodeProtocolVersion = 4,
    LKAuthSocketClientErrorCodeServer          = 5,
};

/// When the helper returns `{ok: false, error: {code, message}}`, the NSError's
/// `userInfo[LKAuthSocketClientServerErrorCodeKey]` is the helper's string code
/// (e.g. `license_not_activated`, `signing_failed`, `invalid_request`).
FOUNDATION_EXPORT NSString * const LKAuthSocketClientServerErrorCodeKey;

NS_ASSUME_NONNULL_END
