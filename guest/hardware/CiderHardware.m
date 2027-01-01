// SPDX-License-Identifier: GPL-3.0-or-later
#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <objc/runtime.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

// Each command owns a connection. Scans and association run off the UI thread.
static id request(NSString *command) {
    struct sockaddr_un address = {.sun_len = sizeof(address), .sun_family = AF_UNIX,
                                  .sun_path = "/CiderHardware/control.sock"};
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return nil;
    int yes = 1;
    struct timeval timeout = {5, 0};
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    NSData *line = [[command stringByAppendingString:@"\n"] dataUsingEncoding:NSASCIIStringEncoding];
    NSMutableData *data = [NSMutableData data];
    if (line && !connect(fd, (struct sockaddr *)&address, sizeof(address)) &&
        send(fd, line.bytes, line.length, 0) == (ssize_t)line.length) {
        char buf[4096];
        ssize_t n;
        while (data.length < 128 * 1024 && (n = recv(fd, buf, sizeof(buf), 0)) > 0) {
            [data appendBytes:buf length:n];
            if (buf[n - 1] == '\n') break;
        }
    }
    close(fd);
    return data.length ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
}

#ifdef CIDER_DisplayServices

// macOS 15 DisplaysExt asks DisplayServices before offering the brightness slider.
// The Intel guest exposes one built-in display. Other displays keep their own APIs.
extern int DisplayServicesCanChangeBrightness(uint32_t);
extern int DisplayServicesIsBuiltInDisplay(uint32_t);
extern int DisplayServicesGetBrightness(uint32_t, float *);
extern int DisplayServicesGetBrightnessIncrement(uint32_t, float *);
extern int DisplayServicesSetBrightness(uint32_t, float);
extern int DisplayServicesSetBrightnessWithType(uint32_t, float, uint32_t);

static BOOL internal(uint32_t display) {
    return display == CGMainDisplayID();
}

static int canChange(uint32_t d) {
    return internal(d) ? 1 : DisplayServicesCanChangeBrightness(d);
}

static int builtIn(uint32_t d) {
    return internal(d) ? 1 : DisplayServicesIsBuiltInDisplay(d);
}

static int getBrightness(uint32_t d, float *level) {
    if (!internal(d)) return DisplayServicesGetBrightness(d, level);
    if (!level) return kCGErrorIllegalArgument;
    @autoreleasepool {
        NSNumber *value = request(@"brightness")[@"percent"];
        if (!value) return kCGErrorFailure;
        *level = value.floatValue / 100.f;
        return 0;
    }
}

static int increment(uint32_t d, float *step) {
    if (!internal(d)) return DisplayServicesGetBrightnessIncrement(d, step);
    if (!step) return kCGErrorIllegalArgument;
    *step = .01f;
    return 0;
}

static int setBrightness(uint32_t d, float level) {
    if (!internal(d)) return DisplayServicesSetBrightness(d, level);
    if (!isfinite(level) || level < 0 || level > 1) return kCGErrorIllegalArgument;
    @autoreleasepool {
        NSString *command = [NSString stringWithFormat:@"brightness %ld", MAX(1L, lroundf(level * 100))];
        return request(command)[@"percent"] ? 0 : kCGErrorFailure;
    }
}

static int setTyped(uint32_t d, float level, uint32_t type) {
    return internal(d) ? setBrightness(d, level) : DisplayServicesSetBrightnessWithType(d, level, type);
}

__attribute__((used, section("__DATA,__interpose")))
static const struct { const void *replacement, *original; } displayMethods[] = {
    {canChange, DisplayServicesCanChangeBrightness}, {builtIn, DisplayServicesIsBuiltInDisplay},
    {getBrightness, DisplayServicesGetBrightness}, {increment, DisplayServicesGetBrightnessIncrement},
    {setBrightness, DisplayServicesSetBrightness}, {setTyped, DisplayServicesSetBrightnessWithType},
};
#elif defined(CIDER_CoreWiFi)

// The Wi-Fi extension uses CoreWiFi directly. Keep its actual model objects and
// callbacks, with NetworkManager responsible for authentication and association.
@interface CWFScanResult : NSObject
- (instancetype)initWithScanRecord:(NSDictionary *)record includeProperties:(id)properties;
@property(readonly) NSString *networkName;
@end
@interface CWFNetworkProfile : NSObject
@property(copy) NSData *SSID;
@property(readonly) NSString *networkName;
@end
@interface CWFAssocParameters : NSObject
@property(readonly) CWFScanResult *scanResult;
@property(readonly) CWFNetworkProfile *knownNetworkProfile;
@end

static NSError *failure(id reply) {
    NSString *message = reply ? reply[@"error"] : @"Host Wi-Fi unavailable";
    return message ? [NSError errorWithDomain:@"dev.cider.WiFi" code:1
                                     userInfo:@{NSLocalizedDescriptionKey: message}] : nil;
}

static CWFNetworkProfile *profile(NSString *ssid) {
    if (!ssid.length) return nil;
    CWFNetworkProfile *p = [CWFNetworkProfile new];
    p.SSID = [ssid dataUsingEncoding:NSUTF8StringEncoding];
    return p;
}

static CWFScanResult *result(NSDictionary *info) {
    NSString *name = info[@"ssid"];
    if (!name.length) return nil;
    NSMutableDictionary *record = [@{@"SSID": [name dataUsingEncoding:NSUTF8StringEncoding],
                                     @"SSID_STR": name, @"RSSI": info[@"dBm"] ?: @(-100)} mutableCopy];
    if (info[@"bssid"]) record[@"BSSID"] = info[@"bssid"];
    int mhz = [info[@"MHz"] intValue];
    if (mhz) record[@"CHANNEL"] = @(mhz == 2484 ? 14 : (mhz - (mhz < 2500 ? 2407 :
                                                    mhz < 5950 ? 5000 : 5950)) / 5);
    return [[CWFScanResult alloc] initWithScanRecord:record includeProperties:nil];
}

static NSError *join(CWFAssocParameters *params) {
    NSString *name = params.scanResult.networkName ?: params.knownNetworkProfile.networkName;
    id saved = request(@"wifi networks");
    if (![saved isKindOfClass:NSArray.class]) return failure(saved);
    NSString *uuid = nil;
    for (NSDictionary *item in saved) {
        if (![item[@"ssid"] isEqual:name]) continue;
        if (uuid) return failure(@{@"error": @"Multiple saved Wi-Fi profiles for this network"});
        uuid = item[@"uuid"];
    }
    if (!uuid) return failure(@{@"error": @"Save this network in NetworkManager first"});
    return failure(request([@"wifi join " stringByAppendingString:uuid]));
}

@interface CWFEventID : NSObject
@property NSInteger type;
@property(copy) NSString *interfaceName;
@end
@interface CWFEvent : NSObject
@property(strong) CWFEventID *eventID;
@property(strong) NSDate *timestamp;
@property(copy) NSDictionary *info;
@end

// A Settings window can stay open while the host switches access points.
// Deliver the same CoreWiFi event types used by the extension to reread state.
@interface CiderWiFiMonitor : NSObject
@property(copy) void (^handler)(CWFEvent *);
@property(strong) NSMutableIndexSet *subscriptions;
@property(strong) dispatch_source_t timer;
@property(copy) NSDictionary *last;
- (void)start;
- (void)stop;
@end

@implementation CiderWiFiMonitor
- (instancetype)init {
    if ((self = [super init])) _subscriptions = [NSMutableIndexSet indexSet];
    return self;
}
- (void)send:(NSInteger)type {
    void (^handler)(CWFEvent *) = self.handler;
    @synchronized(_subscriptions) {
        if (!handler || ![_subscriptions containsIndex:type]) return;
    }
    CWFEventID *key = [CWFEventID new];
    key.type = type;
    key.interfaceName = @"en0";
    CWFEvent *event = [CWFEvent new];
    event.eventID = key;
    event.timestamp = [NSDate date];
    event.info = @{};
    handler(event);
}
- (void)start {
    if (_timer) return;
    _timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
                                    dispatch_queue_create("dev.cider.radio", DISPATCH_QUEUE_SERIAL));
    dispatch_source_set_timer(_timer, DISPATCH_TIME_NOW, NSEC_PER_SEC, NSEC_PER_SEC / 10);
    __weak CiderWiFiMonitor *weak = self;
    dispatch_source_set_event_handler(_timer, ^{
        NSDictionary *next = request(@"wifi");
        if (!next[@"powered"]) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            CiderWiFiMonitor *monitor = weak;
            if (!monitor.timer) return;
            NSDictionary *old = monitor.last;
            monitor.last = next;
            if (!old) return;
            if (![old[@"powered"] isEqual:next[@"powered"]]) [monitor send:1];
            if (![old[@"ssid"] isEqual:next[@"ssid"]]) [monitor send:2];
            if (![old[@"bssid"] isEqual:next[@"bssid"]]) [monitor send:3];
            if (![old[@"connected"] isEqual:next[@"connected"]]) [monitor send:6];
        });
    });
    dispatch_resume(_timer);
}
- (void)stop {
    if (_timer) dispatch_source_cancel(_timer);
    _timer = nil;
    _last = nil;
}
- (void)dealloc { [self stop]; }
@end

static CiderWiFiMonitor *monitor(id interface) {
    static char key;
    @synchronized(interface) {
        CiderWiFiMonitor *m = objc_getAssociatedObject(interface, &key);
        if (!m) {
            m = [CiderWiFiMonitor new];
            objc_setAssociatedObject(interface, &key, m, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
        return m;
    }
}

@interface CiderRadio : NSObject
@end
@implementation CiderRadio
- (void)activate { [monitor(self) start]; }
- (BOOL)isActivated { return monitor(self).timer != nil; }
- (void)invalidate { [monitor(self) stop]; }
- (void)setEventHandler:(void (^)(CWFEvent *))handler { monitor(self).handler = handler; }
- (void (^)(CWFEvent *))eventHandler { return monitor(self).handler; }
- (BOOL)startMonitoringEventType:(NSInteger)type error:(NSError **)outError {
    if (type < 0) return NO;
    NSMutableIndexSet *subscriptions = monitor(self).subscriptions;
    @synchronized(subscriptions) { [subscriptions addIndex:type]; }
    [monitor(self) start];
    return YES;
}
- (void)stopMonitoringEventType:(NSInteger)type {
    NSMutableIndexSet *subscriptions = monitor(self).subscriptions;
    @synchronized(subscriptions) { if (type >= 0) [subscriptions removeIndex:type]; }
}
- (void)stopMonitoringAllEvents {
    NSMutableIndexSet *subscriptions = monitor(self).subscriptions;
    @synchronized(subscriptions) { [subscriptions removeAllIndexes]; }
}
- (NSString *)networkServiceID { return @"dev.idroid.en0"; }
- (NSString *)networkServiceName { return @"Wi-Fi"; }
- (NSString *)interfaceName { return @"en0"; }
- (NSArray *)interfaceNames { return @[@"en0"]; }
- (BOOL)isNetworkServiceEnabled { return YES; }
- (BOOL)powerOn { return [request(@"wifi")[@"powered"] boolValue]; }
- (int)state {
    NSDictionary *info = request(@"wifi");
    return [info[@"connected"] boolValue] ? 4 : [info[@"powered"] boolValue] ? 1 : 0;
}
- (BOOL)setPower:(BOOL)on error:(NSError **)outError {
    NSError *error = failure(request(on ? @"wifi power on" : @"wifi power off"));
    if (outError) *outError = error;
    return !error;
}
- (NSString *)networkName {
    NSDictionary *info = request(@"wifi");
    return [info[@"connected"] boolValue] ? info[@"ssid"] : nil;
}
- (NSData *)SSID { return [self.networkName dataUsingEncoding:NSUTF8StringEncoding]; }
- (NSString *)BSSID {
    NSDictionary *info = request(@"wifi");
    return [info[@"connected"] boolValue] ? info[@"bssid"] : nil;
}
- (NSInteger)RSSI { return [request(@"wifi")[@"dBm"] integerValue]; }
- (CWFScanResult *)currentScanResult { return result(request(@"wifi")); }
- (CWFNetworkProfile *)currentKnownNetworkProfile { return profile(self.networkName); }
- (NSArray *)knownNetworkProfilesWithProperties:(id)properties {
    NSMutableArray *profiles = [NSMutableArray array];
    id saved = request(@"wifi networks");
    if ([saved isKindOfClass:NSArray.class]) {
        for (NSDictionary *item in saved) {
            CWFNetworkProfile *p = profile(item[@"ssid"]);
            if (p) [profiles addObject:p];
        }
    }
    return profiles;
}
- (CWFNetworkProfile *)knownNetworkProfileMatchingScanResult:(CWFScanResult *)scan {
    for (CWFNetworkProfile *p in [self knownNetworkProfilesWithProperties:nil])
        if ([p.networkName isEqual:scan.networkName]) return p;
    return nil;
}
- (CWFNetworkProfile *)knownNetworkProfileMatchingNetworkProfile:(CWFNetworkProfile *)network {
    for (CWFNetworkProfile *p in [self knownNetworkProfilesWithProperties:nil])
        if ([p.networkName isEqual:network.networkName]) return p;
    return nil;
}
- (void)performScanWithParameters:(id)params reply:(void (^)(NSError *, NSArray *))reply {
    if (!reply) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        id points = request(@"wifi scan");
        NSMutableArray *networks = [NSMutableArray array];
        NSError *error = nil;
        if ([points isKindOfClass:NSArray.class]) {
            for (NSDictionary *point in points) {
                CWFScanResult *scan = result(point);
                if (scan) [networks addObject:scan];
            }
        } else error = failure(points);
        dispatch_async(dispatch_get_main_queue(), ^{ reply(error, networks); });
    });
}
- (void)associateWithParameters:(CWFAssocParameters *)params reply:(void (^)(NSError *))reply {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSError *error = join(params);
        if (reply) dispatch_async(dispatch_get_main_queue(), ^{ reply(error); });
    });
}
@end

__attribute__((constructor)) static void installRadio(void) {
    Class target = objc_getClass("CWFInterface");
    if (!target) return;
    unsigned count = 0;
    Method *methods = class_copyMethodList(objc_getClass("CiderRadio"), &count);
    for (unsigned i = 0; i < count; ++i) {
        SEL name = method_getName(methods[i]);
        Method original = class_getInstanceMethod(target, name);
        const char *signature = method_getTypeEncoding(methods[i]);
        if (original && !strcmp(signature, method_getTypeEncoding(original)))
            class_replaceMethod(target, name, method_getImplementation(methods[i]), signature);
    }
    free(methods);
}
#endif
