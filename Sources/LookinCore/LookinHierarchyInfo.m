#ifdef SHOULD_COMPILE_LOOKIN_SERVER 

//
//  LookinDisplayInfo.m
//  WeRead
//
//  Created by Li Kai on 2018/10/22.
//  Copyright © 2018年 tencent. All rights reserved.
//

#import <objc/runtime.h>
#import "LookinHierarchyInfo.h"
#import "LookinAttributesGroup.h"
#import "LookinDisplayItem.h"
#import "LookinAppInfo.h"
#import "NSArray+Lookin.h"
#import "NSString+Lookin.h"

@implementation LookinHierarchyInfo

#if TARGET_OS_IPHONE || TARGET_OS_MAC

+ (NSArray<LookinDisplayItem *> *)_displayItemsWithScreenshots:(BOOL)hasScreenshots
                                                     attrList:(BOOL)hasAttrList
                                              lowImageQuality:(BOOL)lowQuality
                                               readCustomInfo:(BOOL)readCustomInfo
                                             saveCustomSetter:(BOOL)saveCustomSetter {
    Class makerClass = NSClassFromString(@"LKS_HierarchyDisplayItemsMaker");
    SEL selector = NSSelectorFromString(@"itemsWithScreenshots:attrList:lowImageQuality:readCustomInfo:saveCustomSetter:");
    if (!makerClass || ![makerClass respondsToSelector:selector]) {
        return @[];
    }

    NSMethodSignature *signature = [makerClass methodSignatureForSelector:selector];
    NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:signature];
    invocation.target = makerClass;
    invocation.selector = selector;
    [invocation setArgument:&hasScreenshots atIndex:2];
    [invocation setArgument:&hasAttrList atIndex:3];
    [invocation setArgument:&lowQuality atIndex:4];
    [invocation setArgument:&readCustomInfo atIndex:5];
    [invocation setArgument:&saveCustomSetter atIndex:6];
    [invocation invoke];

    __unsafe_unretained NSArray<LookinDisplayItem *> *items = nil;
    [invocation getReturnValue:&items];
    return items ?: @[];
}

+ (instancetype)staticInfoWithLookinVersion:(NSString *)version {
    // Original gating: readCustomInfo defaulted to NO and only flipped YES when
    // the Lookin client reported clientVersion >= 1.0.4. The current lookinside
    // CLI (2.2.x) does not send clientVersion over the hierarchy request, so
    // this gate silently disables custom debug info on every CLI-driven fetch.
    // Additionally, attrList was hard-coded NO, which prevents
    // LKS_CustomAttrGroupsMaker from running and leaves LookinDisplayItem
    // customDisplayTitle empty — breaking the lookin_customDebugInfos_* hook
    // that downstream tooling relies on to correlate runtime views with
    // design-system metadata.
    //
    // Default to YES for both flags so the hierarchy payload carries the full
    // custom-info surface. The exportedInfo path already did this; align the
    // live-fetch path with it. If we ever need to opt back into the version
    // handshake for older Lookin clients, re-introduce it here keyed off an
    // explicit opt-out rather than silent suppression.
    BOOL readCustomInfo = YES;
    if (version && [version lookin_numbericOSVersion] > 0 && [version lookin_numbericOSVersion] < 10004) {
        readCustomInfo = NO;
    }

    LookinHierarchyInfo *info = [LookinHierarchyInfo new];
    info.serverVersion = LOOKIN_SERVER_VERSION;
    info.displayItems = [self _displayItemsWithScreenshots:NO attrList:YES lowImageQuality:NO readCustomInfo:readCustomInfo saveCustomSetter:YES];
    info.appInfo = [LookinAppInfo currentInfoWithScreenshot:NO icon:YES localIdentifiers:nil];
    info.collapsedClassList = @[];
    info.colorAlias = @{};
    return info;
}

+ (instancetype)exportedInfo {
    LookinHierarchyInfo *info = [LookinHierarchyInfo new];
    info.serverVersion = LOOKIN_SERVER_VERSION;
    info.displayItems = [self _displayItemsWithScreenshots:YES attrList:YES lowImageQuality:YES readCustomInfo:YES saveCustomSetter:NO];
    info.appInfo = [LookinAppInfo currentInfoWithScreenshot:NO icon:YES localIdentifiers:nil];
    info.collapsedClassList = @[];
    info.colorAlias = @{};
    return info;
}

#endif

#pragma mark - <NSSecureCoding>

static NSString * const LookinHierarchyInfoCodingKey_DisplayItems = @"1";
static NSString * const LookinHierarchyInfoCodingKey_AppInfo = @"2";
static NSString * const LookinHierarchyInfoCodingKey_ColorAlias = @"3";
static NSString * const LookinHierarchyInfoCodingKey_CollapsedClassList = @"4";

- (void)encodeWithCoder:(NSCoder *)aCoder {
    [aCoder encodeObject:self.displayItems forKey:LookinHierarchyInfoCodingKey_DisplayItems];
    [aCoder encodeObject:self.colorAlias forKey:LookinHierarchyInfoCodingKey_ColorAlias];
    [aCoder encodeObject:self.collapsedClassList forKey:LookinHierarchyInfoCodingKey_CollapsedClassList];
    [aCoder encodeObject:self.appInfo forKey:LookinHierarchyInfoCodingKey_AppInfo];
    [aCoder encodeInt:self.serverVersion forKey:@"serverVersion"];
}

- (instancetype)initWithCoder:(NSCoder *)aDecoder {
    if (self = [super init]) {
        self.displayItems = [aDecoder decodeObjectForKey:LookinHierarchyInfoCodingKey_DisplayItems];
        self.colorAlias = [aDecoder decodeObjectForKey:LookinHierarchyInfoCodingKey_ColorAlias];
        self.collapsedClassList = [aDecoder decodeObjectForKey:LookinHierarchyInfoCodingKey_CollapsedClassList];
        self.appInfo = [aDecoder decodeObjectForKey:LookinHierarchyInfoCodingKey_AppInfo];
        self.serverVersion = [aDecoder decodeIntForKey:@"serverVersion"];
    }
    return self;
}

+ (BOOL)supportsSecureCoding {
    return YES;
}

#pragma mark - <NSCopying>

- (id)copyWithZone:(NSZone *)zone {
    LookinHierarchyInfo *newAppInfo = [[LookinHierarchyInfo allocWithZone:zone] init];
    newAppInfo.serverVersion = self.serverVersion;
    newAppInfo.appInfo = self.appInfo.copy;
    newAppInfo.collapsedClassList = self.collapsedClassList;
    newAppInfo.colorAlias = self.colorAlias;
    newAppInfo.displayItems = [self.displayItems lookin_map:^id(NSUInteger idx, LookinDisplayItem *oldItem) {
        return oldItem.copy;
    }];
    
    return newAppInfo;
}

@end

#endif /* SHOULD_COMPILE_LOOKIN_SERVER */
