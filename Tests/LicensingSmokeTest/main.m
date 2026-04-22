//
//  main.m — license handshake smoke test
//
//  Generates a synthetic root CA + intermediate cert/key via openssl, injects
//  the root into LKS_LicenseGatekeeper, and exercises the full challenge /
//  verify cycle including several failure modes. Exits 0 on success.
//
//  Run: swift run lookinside-licensing-smoke
//

#import <Foundation/Foundation.h>
#import "LKS_LicenseGatekeeper.h"

static NSString *gWork;

static int sh(NSString *cmd) {
    NSTask *t = [NSTask new];
    t.launchPath = @"/bin/sh";
    t.arguments = @[@"-c", [NSString stringWithFormat:@"cd %@ && %@", gWork, cmd]];
    NSPipe *out = [NSPipe pipe];
    t.standardOutput = out;
    t.standardError = out;
    [t launch];
    [t waitUntilExit];
    if (t.terminationStatus != 0) {
        NSData *d = [out.fileHandleForReading readDataToEndOfFile];
        fprintf(stderr, "shell failed (%d): %s\n%s\n",
                t.terminationStatus,
                cmd.UTF8String,
                [[[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] UTF8String]);
    }
    return t.terminationStatus;
}

static NSData *readf(NSString *rel) {
    return [NSData dataWithContentsOfFile:[gWork stringByAppendingPathComponent:rel]];
}

static void write_(NSString *rel, NSData *data) {
    [data writeToFile:[gWork stringByAppendingPathComponent:rel] atomically:YES];
}

static void die(NSString *reason) {
    fprintf(stderr, "FAIL: %s\n", reason.UTF8String);
    exit(1);
}

static void must(BOOL ok, NSString *what) {
    if (!ok) die(what);
    fprintf(stdout, "OK   %s\n", what.UTF8String);
}

static NSData *signWithIntermediate(NSData *message) {
    write_(@"msg.bin", message);
    int rc = sh(@"openssl dgst -sha256 -sign int.key.pem -out sig.bin msg.bin");
    if (rc != 0) die(@"openssl sign failed");
    return readf(@"sig.bin");
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        gWork = [NSTemporaryDirectory() stringByAppendingPathComponent:
                 [NSString stringWithFormat:@"lks-smoke-%@", [NSUUID UUID].UUIDString]];
        [[NSFileManager defaultManager] createDirectoryAtPath:gWork
                                  withIntermediateDirectories:YES
                                                   attributes:nil error:nil];
        fprintf(stdout, "workdir: %s\n", gWork.UTF8String);

        // 1. Generate root CA
        if (sh(@"openssl genrsa -out root.key.pem 2048 >/dev/null 2>&1") != 0) die(@"gen root key");
        if (sh(@"openssl req -x509 -new -nodes -key root.key.pem -sha256 -days 365 "
               "-subj '/CN=LookInside Test Root' -out root.cert.pem "
               "-addext 'basicConstraints=critical,CA:TRUE' >/dev/null 2>&1") != 0) die(@"gen root cert");
        if (sh(@"openssl x509 -in root.cert.pem -outform DER -out root.cert.der") != 0) die(@"root DER");

        // 2. Generate intermediate key + CSR + cert signed by root
        if (sh(@"openssl genrsa -out int.key.pem 2048 >/dev/null 2>&1") != 0) die(@"gen int key");
        if (sh(@"openssl req -new -key int.key.pem -subj '/CN=LookInside Test Intermediate' "
               "-out int.csr >/dev/null 2>&1") != 0) die(@"gen int csr");
        if (sh(@"printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature\n' > int.ext") != 0) die(@"write ext");
        if (sh(@"openssl x509 -req -in int.csr -CA root.cert.pem -CAkey root.key.pem "
               "-CAcreateserial -out int.cert.pem -days 30 -sha256 "
               "-extfile int.ext >/dev/null 2>&1") != 0) die(@"sign int cert");
        if (sh(@"openssl x509 -in int.cert.pem -outform DER -out int.cert.der") != 0) die(@"int DER");

        NSData *rootDER = readf(@"root.cert.der");
        NSData *intDER  = readf(@"int.cert.der");
        if (!rootDER.length || !intDER.length) die(@"empty DER");

        // 3. Inject test root into gatekeeper
        [LKS_LicenseGatekeeper test_setOverrideRootCertificateDER:rootDER];

        // ---- Happy path ----
        LKS_LicenseGatekeeper *gk = [LKS_LicenseGatekeeper new];
        NSDictionary *challenge = [gk generateChallenge];
        NSData *nonce = challenge[LKSLicensePayloadKey_Nonce];
        NSString *serverID = challenge[LKSLicensePayloadKey_ServerInstanceID];
        must(nonce.length == 32, @"challenge has 32-byte nonce");
        must(serverID.length > 0, @"challenge has server_instance_id");

        NSMutableData *msg = [NSMutableData data];
        [msg appendData:nonce];
        [msg appendData:[serverID dataUsingEncoding:NSUTF8StringEncoding]];
        NSData *signature = signWithIntermediate(msg);
        must(signature.length == 256, @"signature is 2048-bit RSA"); // 2048/8

        NSError *err = nil;
        BOOL ok = [gk verifyPayload:@{
            LKSLicensePayloadKey_Nonce:               nonce,
            LKSLicensePayloadKey_ServerInstanceID:    serverID,
            LKSLicensePayloadKey_Signature:           signature,
            LKSLicensePayloadKey_IntermediateCertDER: intDER,
            LKSLicensePayloadKey_UDID:                @"udid-test",
        } error:&err];
        must(ok && gk.isLicensed, @"verifyPayload succeeds on happy path");

        // ---- Replay detection ----
        LKS_LicenseGatekeeper *gk2 = [LKS_LicenseGatekeeper new];
        NSDictionary *c2 = [gk2 generateChallenge];
        // Try replaying the ORIGINAL nonce against a fresh server_instance_id.
        err = nil;
        BOOL replay = [gk2 verifyPayload:@{
            LKSLicensePayloadKey_Nonce:               nonce,
            LKSLicensePayloadKey_ServerInstanceID:    c2[LKSLicensePayloadKey_ServerInstanceID],
            LKSLicensePayloadKey_Signature:           signature,
            LKSLicensePayloadKey_IntermediateCertDER: intDER,
        } error:&err];
        must(!replay, @"stale nonce rejected by second gatekeeper");

        // ---- Tampered signature ----
        LKS_LicenseGatekeeper *gk3 = [LKS_LicenseGatekeeper new];
        NSDictionary *c3 = [gk3 generateChallenge];
        NSData *nonce3 = c3[LKSLicensePayloadKey_Nonce];
        NSString *serverID3 = c3[LKSLicensePayloadKey_ServerInstanceID];
        NSMutableData *msg3 = [NSMutableData data];
        [msg3 appendData:nonce3];
        [msg3 appendData:[serverID3 dataUsingEncoding:NSUTF8StringEncoding]];
        NSData *goodSig = signWithIntermediate(msg3);
        NSMutableData *badSig = [goodSig mutableCopy];
        ((uint8_t *)badSig.mutableBytes)[0] ^= 0xFF;
        err = nil;
        BOOL tampered = [gk3 verifyPayload:@{
            LKSLicensePayloadKey_Nonce:               nonce3,
            LKSLicensePayloadKey_ServerInstanceID:    serverID3,
            LKSLicensePayloadKey_Signature:           badSig,
            LKSLicensePayloadKey_IntermediateCertDER: intDER,
        } error:&err];
        must(!tampered, @"tampered signature rejected");

        // ---- Wrong server_instance_id ----
        LKS_LicenseGatekeeper *gk4 = [LKS_LicenseGatekeeper new];
        NSDictionary *c4 = [gk4 generateChallenge];
        NSData *nonce4 = c4[LKSLicensePayloadKey_Nonce];
        NSString *wrongID = [[NSUUID UUID] UUIDString];
        NSMutableData *msg4 = [NSMutableData data];
        [msg4 appendData:nonce4];
        [msg4 appendData:[wrongID dataUsingEncoding:NSUTF8StringEncoding]];
        NSData *sig4 = signWithIntermediate(msg4);
        err = nil;
        BOOL wrongIDresult = [gk4 verifyPayload:@{
            LKSLicensePayloadKey_Nonce:               nonce4,
            LKSLicensePayloadKey_ServerInstanceID:    wrongID,
            LKSLicensePayloadKey_Signature:           sig4,
            LKSLicensePayloadKey_IntermediateCertDER: intDER,
        } error:&err];
        must(!wrongIDresult, @"wrong server_instance_id rejected");

        // ---- Cert not chaining to root ----
        // Generate an unrelated self-signed cert, submit as intermediate.
        if (sh(@"openssl genrsa -out foreign.key.pem 2048 >/dev/null 2>&1") != 0) die(@"gen foreign key");
        if (sh(@"openssl req -x509 -new -nodes -key foreign.key.pem -sha256 -days 30 "
               "-subj '/CN=Foreign' -out foreign.cert.pem >/dev/null 2>&1") != 0) die(@"gen foreign cert");
        if (sh(@"openssl x509 -in foreign.cert.pem -outform DER -out foreign.cert.der") != 0) die(@"foreign DER");
        NSData *foreignDER = readf(@"foreign.cert.der");

        LKS_LicenseGatekeeper *gk5 = [LKS_LicenseGatekeeper new];
        NSDictionary *c5 = [gk5 generateChallenge];
        NSData *nonce5 = c5[LKSLicensePayloadKey_Nonce];
        NSString *serverID5 = c5[LKSLicensePayloadKey_ServerInstanceID];
        NSMutableData *msg5 = [NSMutableData data];
        [msg5 appendData:nonce5];
        [msg5 appendData:[serverID5 dataUsingEncoding:NSUTF8StringEncoding]];
        // Sign with foreign key so chain alone is the differentiator.
        write_(@"msg5.bin", msg5);
        if (sh(@"openssl dgst -sha256 -sign foreign.key.pem -out sig5.bin msg5.bin") != 0) die(@"sign foreign");
        NSData *sig5 = readf(@"sig5.bin");
        err = nil;
        BOOL foreignResult = [gk5 verifyPayload:@{
            LKSLicensePayloadKey_Nonce:               nonce5,
            LKSLicensePayloadKey_ServerInstanceID:    serverID5,
            LKSLicensePayloadKey_Signature:           sig5,
            LKSLicensePayloadKey_IntermediateCertDER: foreignDER,
        } error:&err];
        must(!foreignResult, @"cert not chaining to root rejected");

        // ---- Replay same nonce on same gatekeeper after success ----
        // (_pendingNonce is cleared on success so this also tests that path.)
        err = nil;
        BOOL redo = [gk verifyPayload:@{
            LKSLicensePayloadKey_Nonce:               nonce,
            LKSLicensePayloadKey_ServerInstanceID:    serverID,
            LKSLicensePayloadKey_Signature:           signature,
            LKSLicensePayloadKey_IntermediateCertDER: intDER,
        } error:&err];
        must(!redo, @"replay on same gatekeeper rejected");

        fprintf(stdout, "\nALL LICENSING SMOKE CHECKS PASSED\n");
        return 0;
    }
}
