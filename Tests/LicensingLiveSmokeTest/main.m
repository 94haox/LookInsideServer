//
//  main.m — live license handshake smoke test
//
//  Exercises the full production chain without stubs:
//    1. POST /v1/purchase-claims/resolve with a real Creem-issued license key
//       + email → activation_session_token
//    2. POST /v1/intermediate-certificates with a locally-generated RSA-2048
//       CSR → intermediate cert signed by root_prod_2026
//    3. Feed the real intermediate DER into LKS_LicenseGatekeeper with the
//       *embedded* root (no override) and run challenge / verify.
//
//  Env overrides (defaults target the test environment):
//    LOOKINSIDE_API_BASE      default "https://test.lookinside-app.com"
//    LOOKINSIDE_LICENSE_KEY   default "2JGSG-57091-R2TBP-T3CA7-IHXG5"
//    LOOKINSIDE_EMAIL         default "test_2@qaq.wiki"
//
//  Run: swift run lookinside-licensing-live-smoke
//

#import <Foundation/Foundation.h>
#import "LKS_LicenseGatekeeper.h"

static NSString *gWork;
static NSString *gAPIBase;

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

static NSString *readStr(NSString *rel) {
    NSData *d = readf(rel);
    return d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : nil;
}

static void writeStr(NSString *rel, NSString *s) {
    [[s dataUsingEncoding:NSUTF8StringEncoding]
     writeToFile:[gWork stringByAppendingPathComponent:rel] atomically:YES];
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

static NSString *envOr(const char *name, NSString *fallback) {
    const char *v = getenv(name);
    return (v && *v) ? [NSString stringWithUTF8String:v] : fallback;
}

static NSDictionary *postJSON(NSString *path, NSDictionary *body, NSString *bearer) {
    NSURL *url = [NSURL URLWithString:[gAPIBase stringByAppendingString:path]];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [req setValue:@"application/json" forHTTPHeaderField:@"Accept"];
    if (bearer.length) {
        [req setValue:[@"Bearer " stringByAppendingString:bearer]
         forHTTPHeaderField:@"Authorization"];
    }
    NSError *jsonErr = nil;
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:&jsonErr];
    if (jsonErr) die([@"json encode: " stringByAppendingString:jsonErr.localizedDescription]);

    __block NSData *respData = nil;
    __block NSHTTPURLResponse *respHTTP = nil;
    __block NSError *respErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [[[NSURLSession sharedSession] dataTaskWithRequest:req
        completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            respData = d;
            respHTTP = (NSHTTPURLResponse *)r;
            respErr = e;
            dispatch_semaphore_signal(sem);
        }] resume];
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);

    if (respErr) die([NSString stringWithFormat:@"%@ transport: %@", path, respErr.localizedDescription]);
    if (respHTTP.statusCode < 200 || respHTTP.statusCode >= 300) {
        NSString *body = [[NSString alloc] initWithData:respData encoding:NSUTF8StringEncoding];
        die([NSString stringWithFormat:@"%@ -> %ld %@", path, (long)respHTTP.statusCode, body ?: @""]);
    }
    NSError *parseErr = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:&parseErr];
    if (parseErr) die([@"json decode: " stringByAppendingString:parseErr.localizedDescription]);
    if (![parsed isKindOfClass:[NSDictionary class]]) die([path stringByAppendingString:@" not a dict"]);
    // API responses are always wrapped in `{meta, data}`; return the inner payload.
    id inner = parsed[@"data"];
    if ([inner isKindOfClass:[NSDictionary class]]) return inner;
    return parsed;
}

// Strip PEM headers and base64-decode to DER.
static NSData *pemToDER(NSString *pem) {
    NSMutableString *b64 = [pem mutableCopy];
    NSRegularExpression *re = [NSRegularExpression
        regularExpressionWithPattern:@"-----(BEGIN|END)[^-]+-----" options:0 error:nil];
    [re replaceMatchesInString:b64 options:0 range:NSMakeRange(0, b64.length) withTemplate:@""];
    [b64 replaceOccurrencesOfString:@"\n" withString:@""
                            options:0 range:NSMakeRange(0, b64.length)];
    [b64 replaceOccurrencesOfString:@"\r" withString:@""
                            options:0 range:NSMakeRange(0, b64.length)];
    [b64 replaceOccurrencesOfString:@" " withString:@""
                            options:0 range:NSMakeRange(0, b64.length)];
    NSData *der = [[NSData alloc] initWithBase64EncodedString:b64 options:0];
    if (!der.length) die(@"pem -> DER produced empty buffer");
    return der;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        gAPIBase = envOr("LOOKINSIDE_API_BASE", @"https://test.lookinside-app.com");
        NSString *licenseKey = envOr("LOOKINSIDE_LICENSE_KEY", @"2JGSG-57091-R2TBP-T3CA7-IHXG5");
        NSString *email = envOr("LOOKINSIDE_EMAIL", @"test_2@qaq.wiki");

        NSString *deviceID = [NSString stringWithFormat:@"live-smoke-%@",
                              [[NSUUID UUID] UUIDString].lowercaseString];

        gWork = [NSTemporaryDirectory() stringByAppendingPathComponent:
                 [NSString stringWithFormat:@"lks-live-smoke-%@", [NSUUID UUID].UUIDString]];
        [[NSFileManager defaultManager] createDirectoryAtPath:gWork
                                  withIntermediateDirectories:YES
                                                   attributes:nil error:nil];
        fprintf(stdout, "api:      %s\n", gAPIBase.UTF8String);
        fprintf(stdout, "license:  %s\n", licenseKey.UTF8String);
        fprintf(stdout, "email:    %s\n", email.UTF8String);
        fprintf(stdout, "device:   %s\n", deviceID.UTF8String);
        fprintf(stdout, "workdir:  %s\n", gWork.UTF8String);

        // 1. Generate RSA-2048 private key + CSR locally.
        if (sh(@"openssl genrsa -out device.key.pem 2048 >/dev/null 2>&1") != 0) die(@"gen device key");
        // X.509 CN is capped at 64 bytes; take the UUID prefix to stay under the limit.
        NSString *csrSubj = [NSString stringWithFormat:@"/CN=LookInside %@",
                             [deviceID substringFromIndex:MIN(deviceID.length, 11)]];
        NSString *csrCmd = [NSString stringWithFormat:
            @"openssl req -new -key device.key.pem -subj '%@' -out device.csr.pem 2>&1",
            csrSubj];
        if (sh(csrCmd) != 0) die(@"gen device csr");
        NSString *csrPEM = readStr(@"device.csr.pem");
        must(csrPEM.length > 0, @"CSR PEM generated");

        // 2. Purchase-claim resolve → activation_session_token.
        NSDictionary *claimBody = @{
            @"license_key":       licenseKey,
            @"email":             email,
            @"device_identifier": deviceID,
            @"hardware_model":    @"Mac16,1",
            @"app_bundle_id":     @"com.lookinside.app",
            @"request_nonce":     [NSString stringWithFormat:@"live-smoke-claim-%@",
                                   [[NSUUID UUID] UUIDString].lowercaseString],
        };
        NSDictionary *claim = postJSON(@"/v1/purchase-claims/resolve", claimBody, nil);
        NSString *activationToken = claim[@"activation_session_token"];
        NSDictionary *licenseSummary = claim[@"license"];
        must([activationToken isKindOfClass:[NSString class]] && activationToken.length > 0,
             @"activation_session_token returned");
        NSString *licenseClass = licenseSummary[@"license_class"];
        must([licenseClass isEqualToString:@"full"], @"license_class == full");
        fprintf(stdout, "license_id: %s\n", [licenseSummary[@"license_id"] UTF8String]);

        // 3. Issue intermediate certificate using the CSR.
        NSDictionary *certBody = @{
            @"activation_session_token": activationToken,
            @"device_identifier":        deviceID,
            @"csr_pem":                  csrPEM,
            @"request_nonce":            [NSString stringWithFormat:@"live-smoke-cert-%@",
                                          [[NSUUID UUID] UUIDString].lowercaseString],
        };
        NSDictionary *cert = postJSON(@"/v1/intermediate-certificates", certBody, nil);
        NSString *certPEM = cert[@"certificate_pem"];
        NSString *rootCertID = cert[@"root_certificate_id"];
        NSString *fullChainPEM = cert[@"full_chain_pem"];
        if (fullChainPEM.length) {
            writeStr(@"full_chain.pem", fullChainPEM);
            fprintf(stdout, "full_chain certs: %ld\n",
                    (long)[[fullChainPEM componentsSeparatedByString:@"BEGIN CERTIFICATE"] count] - 1);
        }
        must([certPEM isKindOfClass:[NSString class]] && [certPEM containsString:@"BEGIN CERTIFICATE"],
             @"certificate_pem returned");
        fprintf(stdout, "cert_id:  %s\n", [cert[@"certificate_id"] UTF8String]);
        fprintf(stdout, "root_id:  %s\n", rootCertID.UTF8String);

        NSData *intDER = pemToDER(certPEM);
        write_(@"int.cert.der", intDER);
        // Keep the PEM on-disk so openssl can sign with it later if needed.
        writeStr(@"int.cert.pem", certPEM);
        must(intDER.length > 0, @"intermediate DER extracted");

        // 4. Challenge / verify using the *embedded* root. No override.
        LKS_LicenseGatekeeper *gk = [LKS_LicenseGatekeeper new];
        // Ensure we aren't accidentally using any override from a prior test.
        [LKS_LicenseGatekeeper test_setOverrideRootCertificateDER:nil];

        NSDictionary *challenge = [gk generateChallenge];
        NSData *nonce = challenge[LKSLicensePayloadKey_Nonce];
        NSString *serverID = challenge[LKSLicensePayloadKey_ServerInstanceID];
        must(nonce.length == 32, @"challenge has 32-byte nonce");
        must(serverID.length > 0, @"challenge has server_instance_id");

        NSMutableData *msg = [NSMutableData data];
        [msg appendData:nonce];
        [msg appendData:[serverID dataUsingEncoding:NSUTF8StringEncoding]];
        write_(@"msg.bin", msg);
        if (sh(@"openssl dgst -sha256 -sign device.key.pem -out sig.bin msg.bin") != 0) {
            die(@"openssl sign with device key");
        }
        NSData *signature = readf(@"sig.bin");
        must(signature.length == 256, @"signature is 2048-bit RSA");

        NSError *err = nil;
        BOOL ok = [gk verifyPayload:@{
            LKSLicensePayloadKey_Nonce:               nonce,
            LKSLicensePayloadKey_ServerInstanceID:    serverID,
            LKSLicensePayloadKey_Signature:           signature,
            LKSLicensePayloadKey_IntermediateCertDER: intDER,
            LKSLicensePayloadKey_UDID:                deviceID,
        } error:&err];
        if (!ok) {
            fprintf(stderr, "verifyPayload error: %s\n", err.localizedDescription.UTF8String);
        }
        must(ok, @"real Web-issued intermediate verifies against embedded root");
        must(gk.isLicensed, @"gatekeeper.isLicensed flipped to YES");

        // 5. Replay on the same gatekeeper must still fail.
        err = nil;
        BOOL replay = [gk verifyPayload:@{
            LKSLicensePayloadKey_Nonce:               nonce,
            LKSLicensePayloadKey_ServerInstanceID:    serverID,
            LKSLicensePayloadKey_Signature:           signature,
            LKSLicensePayloadKey_IntermediateCertDER: intDER,
        } error:&err];
        must(!replay, @"replay on same gatekeeper rejected (post-success)");

        fprintf(stdout, "\nLIVE LICENSING HANDSHAKE OK — real intermediate chains to root_prod_2026\n");
        return 0;
    }
}
