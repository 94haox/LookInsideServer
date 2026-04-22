#if defined(SHOULD_COMPILE_LOOKIN_SERVER)

#import "LKS_LicenseGatekeeper.h"
#import "LKS_EmbeddedRoot.h"
#import "LookinDefines.h"
#import "LookInsideServer.h"

#import <Security/Security.h>
#import <CommonCrypto/CommonDigest.h>

NSString * const LKSLicensePayloadKey_Nonce                = @"nonce";
NSString * const LKSLicensePayloadKey_ServerInstanceID     = @"server_instance_id";
NSString * const LKSLicensePayloadKey_IssuedAt             = @"issued_at";
NSString * const LKSLicensePayloadKey_TTL                  = @"ttl";
NSString * const LKSLicensePayloadKey_Signature            = @"signature";
NSString * const LKSLicensePayloadKey_IntermediateCertDER  = @"intermediate_cert_der";
NSString * const LKSLicensePayloadKey_UDID                 = @"udid";

static const NSTimeInterval kLKSChallengeTTLSeconds  = 120.0;
static const NSTimeInterval kLKSClockSkewSeconds     = 30.0;
static const NSUInteger     kLKSNonceByteLength      = 32;

@interface LKS_LicenseGatekeeper ()
@property(nonatomic, copy)   NSString *serverInstanceID;
@property(nonatomic, strong) NSData *pendingNonce;
@property(nonatomic, assign) NSTimeInterval pendingIssuedAt;
@property(nonatomic, strong) NSMutableDictionary<NSData *, NSDate *> *usedNonces;
@property(nonatomic, assign) BOOL isLicensed;
@end

static SecCertificateRef sLKSTestOverrideRoot = NULL;

@implementation LKS_LicenseGatekeeper

+ (void)test_setOverrideRootCertificateDER:(NSData *)der {
    @synchronized ([LKS_LicenseGatekeeper class]) {
        if (sLKSTestOverrideRoot) {
            CFRelease(sLKSTestOverrideRoot);
            sLKSTestOverrideRoot = NULL;
        }
        if (der.length) {
            sLKSTestOverrideRoot = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)der);
        }
    }
}

+ (SecCertificateRef)embeddedRootCertificate {
    @synchronized ([LKS_LicenseGatekeeper class]) {
        if (sLKSTestOverrideRoot) {
            return sLKSTestOverrideRoot;
        }
    }
    static SecCertificateRef root = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSData *der = [NSData dataWithBytes:kLKSRootCertDER length:kLKSRootCertDERLength];
        if (![self embeddedRootIntegrityOK:der]) {
            NSLog(@"LookinServer - Embedded root SHA-256 mismatch; license gate will reject every handshake.");
            return;
        }
        root = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)der);
        if (root == NULL) {
            NSLog(@"LookinServer - SecCertificateCreateWithData returned NULL for the embedded root DER (placeholder build?).");
        }
    });
    return root;
}

+ (BOOL)embeddedRootIntegrityOK:(NSData *)der {
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(der.bytes, (CC_LONG)der.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (size_t i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return [hex isEqualToString:kLKSRootCertSHA256Hex];
}

- (instancetype)init {
    if (self = [super init]) {
        _usedNonces = [NSMutableDictionary dictionary];
        [self resetForNewConnection];
    }
    return self;
}

- (void)resetForNewConnection {
    BOOL wasLicensed;
    @synchronized (self) {
        wasLicensed = _isLicensed;
        _serverInstanceID = [[NSUUID UUID] UUIDString];
        _pendingNonce = nil;
        _pendingIssuedAt = 0;
        _isLicensed = NO;
    }
    if (wasLicensed) {
        [[self class] _postLicenseStateDidChange];
    }
}

+ (void)_postLicenseStateDidChange {
    dispatch_async(dispatch_get_main_queue(), ^{
        [[NSNotificationCenter defaultCenter]
            postNotificationName:LookInsideServerLicenseStateDidChangeNotification
                          object:nil];
    });
}

- (NSDictionary *)generateChallenge {
    @synchronized (self) {
        NSMutableData *nonce = [NSMutableData dataWithLength:kLKSNonceByteLength];
        int rc = SecRandomCopyBytes(kSecRandomDefault, kLKSNonceByteLength, nonce.mutableBytes);
        if (rc != errSecSuccess) {
            NSLog(@"LookinServer - SecRandomCopyBytes failed: %d", rc);
            return @{};
        }
        _pendingNonce = [nonce copy];
        _pendingIssuedAt = [[NSDate date] timeIntervalSince1970];
        return @{
            LKSLicensePayloadKey_Nonce:            [nonce copy],
            LKSLicensePayloadKey_ServerInstanceID: _serverInstanceID ?: @"",
            LKSLicensePayloadKey_IssuedAt:         @(_pendingIssuedAt),
            LKSLicensePayloadKey_TTL:              @(kLKSChallengeTTLSeconds),
        };
    }
}

- (BOOL)verifyPayload:(NSDictionary *)payload error:(NSError **)outError {
    @synchronized (self) {
        [self _pruneExpiredNoncesLocked];

        NSData *nonce             = [self _dataFor:LKSLicensePayloadKey_Nonce in:payload];
        NSString *serverID        = [self _stringFor:LKSLicensePayloadKey_ServerInstanceID in:payload];
        NSData *signature         = [self _dataFor:LKSLicensePayloadKey_Signature in:payload];
        NSData *intermediateDER   = [self _dataFor:LKSLicensePayloadKey_IntermediateCertDER in:payload];

        if (!nonce || nonce.length != kLKSNonceByteLength) {
            return [self _failWith:@"Invalid nonce." out:outError];
        }
        if (!serverID.length) {
            return [self _failWith:@"Missing server_instance_id." out:outError];
        }
        if (!signature.length) {
            return [self _failWith:@"Missing signature." out:outError];
        }
        if (!intermediateDER.length) {
            return [self _failWith:@"Missing intermediate certificate." out:outError];
        }

        if (![serverID isEqualToString:_serverInstanceID]) {
            return [self _failWith:@"server_instance_id mismatch." out:outError];
        }
        if (!_pendingNonce || ![nonce isEqualToData:_pendingNonce]) {
            return [self _failWith:@"Unknown or stale nonce." out:outError];
        }

        NSTimeInterval now = [[NSDate date] timeIntervalSince1970];
        if (now - _pendingIssuedAt > kLKSChallengeTTLSeconds) {
            return [self _failWith:@"Challenge expired." out:outError];
        }
        if (_pendingIssuedAt - now > kLKSClockSkewSeconds) {
            return [self _failWith:@"Challenge issued in the future." out:outError];
        }
        if (_usedNonces[nonce]) {
            return [self _failWith:@"Nonce already used." out:outError];
        }

        SecCertificateRef root = [[self class] embeddedRootCertificate];
        if (root == NULL) {
            return [self _failWith:@"Embedded root unavailable." out:outError];
        }

        SecCertificateRef intermediate = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)intermediateDER);
        if (intermediate == NULL) {
            return [self _failWith:@"Intermediate certificate is not valid DER." out:outError];
        }

        BOOL trustOK = [self _verifyChainForIntermediate:intermediate root:root];
        if (!trustOK) {
            CFRelease(intermediate);
            return [self _failWith:@"Intermediate certificate does not chain to the embedded root." out:outError];
        }

        SecKeyRef intermediatePublicKey = [self _copyPublicKeyFromCertificate:intermediate];
        CFRelease(intermediate);
        if (intermediatePublicKey == NULL) {
            return [self _failWith:@"Could not extract intermediate public key." out:outError];
        }

        NSMutableData *signedMessage = [NSMutableData dataWithCapacity:nonce.length + serverID.length];
        [signedMessage appendData:nonce];
        [signedMessage appendData:[serverID dataUsingEncoding:NSUTF8StringEncoding]];

        CFErrorRef sigErr = NULL;
        Boolean sigOK = SecKeyVerifySignature(intermediatePublicKey,
                                              kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256,
                                              (__bridge CFDataRef)signedMessage,
                                              (__bridge CFDataRef)signature,
                                              &sigErr);
        CFRelease(intermediatePublicKey);
        if (!sigOK) {
            NSString *reason = @"Signature verification failed.";
            if (sigErr) {
                reason = [NSString stringWithFormat:@"Signature verification failed: %@",
                          (__bridge NSError *)sigErr];
                CFRelease(sigErr);
            }
            return [self _failWith:reason out:outError];
        }

        _usedNonces[nonce] = [NSDate dateWithTimeIntervalSince1970:_pendingIssuedAt + kLKSChallengeTTLSeconds];
        BOOL wasLicensed = _isLicensed;
        _isLicensed = YES;
        _pendingNonce = nil;
        if (!wasLicensed) {
            [[self class] _postLicenseStateDidChange];
        }
        return YES;
    }
}

#pragma mark - Helpers

- (BOOL)_verifyChainForIntermediate:(SecCertificateRef)intermediate root:(SecCertificateRef)root {
    SecPolicyRef policy = SecPolicyCreateBasicX509();
    SecTrustRef trust = NULL;
    OSStatus status = SecTrustCreateWithCertificates(intermediate, policy, &trust);
    CFRelease(policy);
    if (status != errSecSuccess || trust == NULL) {
        if (trust) CFRelease(trust);
        return NO;
    }

    NSArray *anchors = @[ (__bridge id)root ];
    SecTrustSetAnchorCertificates(trust, (__bridge CFArrayRef)anchors);
    SecTrustSetAnchorCertificatesOnly(trust, true);

    CFErrorRef trustErr = NULL;
    Boolean evaluated = SecTrustEvaluateWithError(trust, &trustErr);
    if (trustErr) CFRelease(trustErr);
    CFRelease(trust);
    return evaluated ? YES : NO;
}

- (SecKeyRef)_copyPublicKeyFromCertificate:(SecCertificateRef)cert CF_RETURNS_RETAINED {
    if (@available(iOS 14.0, tvOS 14.0, macOS 11.0, *)) {
        return SecCertificateCopyKey(cert);
    }
#if TARGET_OS_IPHONE || TARGET_OS_TV
    return SecCertificateCopyPublicKey(cert);
#else
    // macOS-only pre-11.0 fallback would require SecTrust; unreachable because
    // our minimum macOS deployment is already 14.0.
    return NULL;
#endif
}

- (void)_pruneExpiredNoncesLocked {
    NSDate *now = [NSDate date];
    NSMutableArray<NSData *> *expired = nil;
    for (NSData *k in _usedNonces) {
        if ([_usedNonces[k] compare:now] == NSOrderedAscending) {
            if (!expired) expired = [NSMutableArray array];
            [expired addObject:k];
        }
    }
    for (NSData *k in expired) {
        [_usedNonces removeObjectForKey:k];
    }
}

- (NSData *)_dataFor:(NSString *)key in:(NSDictionary *)dict {
    id v = dict[key];
    return [v isKindOfClass:[NSData class]] ? (NSData *)v : nil;
}

- (NSString *)_stringFor:(NSString *)key in:(NSDictionary *)dict {
    id v = dict[key];
    return [v isKindOfClass:[NSString class]] ? (NSString *)v : nil;
}

- (BOOL)_failWith:(NSString *)reason out:(NSError **)outError {
    if (outError) {
        *outError = [NSError errorWithDomain:LookinErrorDomain
                                        code:LookinErrCode_LicenseRequired
                                    userInfo:@{NSLocalizedDescriptionKey: reason ?: @"License verification failed."}];
    }
    return NO;
}

@end

#endif /* SHOULD_COMPILE_LOOKIN_SERVER */
