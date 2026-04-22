#if defined(SHOULD_COMPILE_LOOKIN_SERVER)

#import "LookInsideServer.h"
#import "LKS_ConnectionManager.h"
#import "LKS_LicenseGatekeeper.h"

NSNotificationName const LookInsideServerLicenseStateDidChangeNotification =
    @"LookInsideServerLicenseStateDidChangeNotification";

@implementation LookInsideServer

+ (BOOL)isLicensed {
    return [LKS_ConnectionManager sharedInstance].licenseGatekeeper.isLicensed;
}

@end

#endif /* SHOULD_COMPILE_LOOKIN_SERVER */
