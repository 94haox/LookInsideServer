#import "LKAuthSocketClient.h"

#import <sys/socket.h>
#import <sys/types.h>
#import <sys/un.h>
#import <unistd.h>
#import <errno.h>
#import <string.h>

NSString * const LKAuthSocketClientErrorDomain        = @"LKAuthSocketClient";
NSString * const LKAuthSocketClientServerErrorCodeKey = @"LKAuthSocketClientServerErrorCodeKey";

static const NSInteger kLKAuthSupportedProtocolVersion = 1;

@interface LKAuthSocketClient ()
@property(nonatomic, copy) NSString *socketPath;
@end

@implementation LKAuthSocketClient

+ (NSString *)defaultSocketPath {
    return @"/tmp/lookinside-auth.sock";
}

+ (NSString *)socketPathEnvironmentKey {
    return @"LOOKINSIDE_AUTH_SERVER_SOCKET_PATH";
}

- (instancetype)init {
    NSString *fromEnv = NSProcessInfo.processInfo.environment[[self.class socketPathEnvironmentKey]];
    NSString *resolved = (fromEnv.length > 0) ? fromEnv : [self.class defaultSocketPath];
    return [self initWithSocketPath:resolved];
}

- (instancetype)initWithSocketPath:(NSString *)socketPath {
    if (self = [super init]) {
        _socketPath = [socketPath copy];
    }
    return self;
}

- (NSDictionary<NSString *, id> *)sendMethod:(NSString *)method
                                     payload:(NSDictionary<NSString *, id> *)payload
                                       error:(NSError **)error {
    NSString *requestID = [[NSUUID UUID].UUIDString lowercaseString];
    NSDictionary *envelope = @{
        @"protocol_version": @(kLKAuthSupportedProtocolVersion),
        @"request_id":       requestID,
        @"method":           method,
        @"payload":          payload ?: @{},
    };

    NSError *jsonError = nil;
    NSData *requestData = [NSJSONSerialization dataWithJSONObject:envelope
                                                          options:0
                                                            error:&jsonError];
    if (!requestData) {
        if (error) {
            *error = [NSError errorWithDomain:LKAuthSocketClientErrorDomain
                                         code:LKAuthSocketClientErrorCodeEncoding
                                     userInfo:@{NSLocalizedDescriptionKey: jsonError.localizedDescription ?: @"Failed to serialize request."}];
        }
        return nil;
    }

    NSData *responseData = [self _roundTripData:requestData error:error];
    if (!responseData) {
        return nil;
    }

    id decoded = [NSJSONSerialization JSONObjectWithData:responseData options:0 error:&jsonError];
    if (![decoded isKindOfClass:[NSDictionary class]]) {
        if (error) {
            *error = [NSError errorWithDomain:LKAuthSocketClientErrorDomain
                                         code:LKAuthSocketClientErrorCodeInvalidResponse
                                     userInfo:@{NSLocalizedDescriptionKey: jsonError.localizedDescription ?: @"Response was not a JSON object."}];
        }
        return nil;
    }
    NSDictionary *response = (NSDictionary *)decoded;

    NSNumber *serverProtocolVersion = response[@"protocol_version"];
    if (![serverProtocolVersion isKindOfClass:[NSNumber class]] ||
        serverProtocolVersion.integerValue != kLKAuthSupportedProtocolVersion) {
        if (error) {
            NSString *message = [NSString stringWithFormat:
                @"Auth server spoke protocol v%@, client expected v%@.",
                serverProtocolVersion ?: @"(missing)", @(kLKAuthSupportedProtocolVersion)];
            *error = [NSError errorWithDomain:LKAuthSocketClientErrorDomain
                                         code:LKAuthSocketClientErrorCodeProtocolVersion
                                     userInfo:@{NSLocalizedDescriptionKey: message}];
        }
        return nil;
    }

    NSNumber *ok = response[@"ok"];
    if (![ok isKindOfClass:[NSNumber class]] || !ok.boolValue) {
        NSDictionary *err = [response[@"error"] isKindOfClass:[NSDictionary class]]
            ? (NSDictionary *)response[@"error"]
            : @{};
        NSString *code    = [err[@"code"] isKindOfClass:[NSString class]] ? err[@"code"] : @"unknown_error";
        NSString *message = [err[@"message"] isKindOfClass:[NSString class]] ? err[@"message"] : @"Auth server returned an error without a message.";
        if (error) {
            *error = [NSError errorWithDomain:LKAuthSocketClientErrorDomain
                                         code:LKAuthSocketClientErrorCodeServer
                                     userInfo:@{
                                         NSLocalizedDescriptionKey: message,
                                         LKAuthSocketClientServerErrorCodeKey: code,
                                     }];
        }
        return nil;
    }

    id payloadObj = response[@"payload"];
    if ([payloadObj isKindOfClass:[NSDictionary class]]) {
        return (NSDictionary *)payloadObj;
    }
    return @{};
}

#pragma mark - Private

- (NSData *)_roundTripData:(NSData *)requestData error:(NSError **)error {
    NSString *path = self.socketPath;
    const char *pathBytes = path.fileSystemRepresentation;
    if (!pathBytes) {
        if (error) {
            *error = [self _transportError:@"Socket path is not representable."];
        }
        return nil;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
#if defined(__APPLE__)
    addr.sun_len = (uint8_t)sizeof(addr);
#endif
    size_t maxLen = sizeof(addr.sun_path);
    size_t pathLen = strlen(pathBytes);
    if (pathLen >= maxLen) {
        if (error) {
            *error = [self _transportError:[NSString stringWithFormat:@"Socket path exceeds %zu bytes: %@", maxLen - 1, path]];
        }
        return nil;
    }
    memcpy(addr.sun_path, pathBytes, pathLen);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        if (error) {
            *error = [self _transportErrorFromErrno:@"socket(AF_UNIX)"];
        }
        return nil;
    }

    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        int connectErrno = errno;
        close(fd);
        if (error) {
            *error = [self _transportErrorFromErrno:[NSString stringWithFormat:
                                                     @"connect(%@)", path]
                                          overrideErrno:connectErrno];
        }
        return nil;
    }

    if (![self _writeAll:fd data:requestData error:error]) {
        close(fd);
        return nil;
    }

    shutdown(fd, SHUT_WR);

    NSData *response = [self _readToEOF:fd error:error];
    close(fd);
    if (!response) {
        return nil;
    }
    if (response.length == 0) {
        if (error) {
            *error = [NSError errorWithDomain:LKAuthSocketClientErrorDomain
                                         code:LKAuthSocketClientErrorCodeInvalidResponse
                                     userInfo:@{NSLocalizedDescriptionKey: @"Auth server closed the connection without a response payload."}];
        }
        return nil;
    }
    return response;
}

- (BOOL)_writeAll:(int)fd data:(NSData *)data error:(NSError **)error {
    const uint8_t *bytes = data.bytes;
    size_t total = data.length;
    size_t written = 0;
    while (written < total) {
        ssize_t n = write(fd, bytes + written, total - written);
        if (n > 0) {
            written += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (error) {
            *error = [self _transportErrorFromErrno:@"write"];
        }
        return NO;
    }
    return YES;
}

- (NSData *)_readToEOF:(int)fd error:(NSError **)error {
    NSMutableData *buffer = [NSMutableData data];
    uint8_t chunk[4096];
    while (YES) {
        ssize_t n = read(fd, chunk, sizeof(chunk));
        if (n > 0) {
            [buffer appendBytes:chunk length:(NSUInteger)n];
            continue;
        }
        if (n == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        if (error) {
            *error = [self _transportErrorFromErrno:@"read"];
        }
        return nil;
    }
    return buffer;
}

- (NSError *)_transportError:(NSString *)message {
    return [NSError errorWithDomain:LKAuthSocketClientErrorDomain
                               code:LKAuthSocketClientErrorCodeTransport
                           userInfo:@{NSLocalizedDescriptionKey: message ?: @"Socket transport failed."}];
}

- (NSError *)_transportErrorFromErrno:(NSString *)context {
    return [self _transportErrorFromErrno:context overrideErrno:errno];
}

- (NSError *)_transportErrorFromErrno:(NSString *)context overrideErrno:(int)capturedErrno {
    NSString *reason = [NSString stringWithFormat:@"%@ failed: %s",
                        context ?: @"operation",
                        strerror(capturedErrno)];
    return [self _transportError:reason];
}

@end
