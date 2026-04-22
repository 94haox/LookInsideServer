#if defined(SHOULD_COMPILE_LOOKIN_SERVER)

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Challenge / verify payload keys exchanged over Peertalk.
/// Clients (LookinCoreClient, LookInside Host App) must use these exact keys.
extern NSString * const LKSLicensePayloadKey_Nonce;
extern NSString * const LKSLicensePayloadKey_ServerInstanceID;
extern NSString * const LKSLicensePayloadKey_IssuedAt;
extern NSString * const LKSLicensePayloadKey_TTL;
extern NSString * const LKSLicensePayloadKey_Signature;
extern NSString * const LKSLicensePayloadKey_IntermediateCertDER;
extern NSString * const LKSLicensePayloadKey_UDID;

/// Server-side gatekeeper.
///
/// Lifecycle: one instance per `LKS_ConnectionManager`. Survives across
/// connections but rotates its per-connection state (`serverInstanceID`,
/// `isLicensed`) on every `-resetForNewConnection`. The nonce replay map is
/// process-wide so a replay across a reconnection cannot slip through inside
/// the TTL window.
@interface LKS_LicenseGatekeeper : NSObject

/// Returns a dictionary suitable for use as `LookinConnectionResponseAttachment.data`
/// in response to `LookinRequestTypeLicenseChallenge`.
/// Keys: Nonce (NSData 32B), ServerInstanceID (NSString UUID), IssuedAt (NSNumber double), TTL (NSNumber).
- (NSDictionary *)generateChallenge;

/// Validates a `LookinRequestTypeLicenseVerify` payload. On success flips
/// `isLicensed` to YES. On failure returns NO and populates `*outError`
/// with domain `LookinErrorDomain` and code `LookinErrCode_LicenseRequired`.
- (BOOL)verifyPayload:(nullable NSDictionary *)payload error:(NSError **)outError;

/// YES once a successful verify has been observed on the current connection.
@property(nonatomic, readonly) BOOL isLicensed;

/// Drops `isLicensed` and rotates `serverInstanceID`. Leaves the replay cache
/// intact. Call from `LKS_ConnectionManager` when a new Peertalk client is
/// accepted or the channel ends.
- (void)resetForNewConnection;

#pragma mark - Test-only hooks

/// Overrides the embedded root that will be used for chain evaluation. Intended
/// for unit/smoke tests. Pass `nil` to fall back to `kLKSRootCertDER`.
/// Callers are responsible for keeping the DER alive for the process lifetime.
+ (void)test_setOverrideRootCertificateDER:(nullable NSData *)der;

@end

NS_ASSUME_NONNULL_END

#endif /* SHOULD_COMPILE_LOOKIN_SERVER */
