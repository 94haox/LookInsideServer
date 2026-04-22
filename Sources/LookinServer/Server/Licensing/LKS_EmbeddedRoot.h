#if defined(SHOULD_COMPILE_LOOKIN_SERVER)

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// DER bytes of the self-signed root certificate that anchors the LookInside
/// license chain. Published by LookInsideWeb and embedded at release time.
///
/// Rotation policy: the anchor may only change in a new LookinServer release.
/// The gatekeeper validates the bytes against `kLKSRootCertSHA256Hex` at
/// startup and aborts if they diverge.
extern const uint8_t  kLKSRootCertDER[];
extern const size_t   kLKSRootCertDERLength;
extern NSString * const kLKSRootCertSHA256Hex;

NS_ASSUME_NONNULL_END

#endif /* SHOULD_COMPILE_LOOKIN_SERVER */
