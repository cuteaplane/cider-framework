// SPDX-License-Identifier: GPL-3.0-or-later
#import <Cocoa/Cocoa.h>
#import <PreferencePanes/PreferencePanes.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

// Each command owns a connection. Never wait for NetworkManager on the UI thread.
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

@interface CiderHardwarePane : NSPreferencePane
@end

@implementation CiderHardwarePane {
    NSSwitch *_power;
    NSPopUpButton *_profiles;
    NSSlider *_light;
    NSTextField *_connection, *_level, *_status;
    NSButton *_refresh;
    dispatch_queue_t _queue;
    BOOL _busy;
}

- (NSTextField *)label:(NSString *)text frame:(NSRect)frame {
    NSTextField *field = [NSTextField labelWithString:text];
    field.frame = frame;
    field.lineBreakMode = NSLineBreakByTruncatingTail;
    [self.mainView addSubview:field];
    return field;
}

- (NSView *)loadMainView {
    _queue = dispatch_queue_create("dev.cider.hardware", DISPATCH_QUEUE_SERIAL);
    self.mainView = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 514, 268)];
    [self label:@"Wi-Fi" frame:NSMakeRect(24, 213, 88, 22)];
    _power = [[NSSwitch alloc] initWithFrame:NSMakeRect(441, 213, 48, 26)];
    _power.target = self;
    _power.action = @selector(powerChanged:);
    _power.accessibilityLabel = @"Wi-Fi";
    [self.mainView addSubview:_power];
    _connection = [self label:@"正在读取…" frame:NSMakeRect(124, 213, 306, 22)];
    _profiles = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(121, 171, 370, 30) pullsDown:NO];
    _profiles.target = self;
    _profiles.action = @selector(join:);
    _profiles.accessibilityLabel = @"已保存的网络";
    [self.mainView addSubview:_profiles];
    [self label:@"屏幕亮度" frame:NSMakeRect(24, 115, 90, 22)];
    _light = [NSSlider sliderWithValue:1 minValue:1 maxValue:100 target:self action:@selector(lightChanged:)];
    _light.frame = NSMakeRect(123, 113, 302, 26);
    _light.continuous = NO;
    _light.accessibilityLabel = @"屏幕亮度";
    [self.mainView addSubview:_light];
    _level = [self label:@"—" frame:NSMakeRect(437, 115, 56, 22)];
    [self label:@"更改会同时影响 Linux 宿主机。" frame:NSMakeRect(24, 71, 460, 22)].textColor =
        NSColor.secondaryLabelColor;
    _status = [self label:@"" frame:NSMakeRect(24, 25, 372, 22)];
    _refresh = [NSButton buttonWithTitle:@"刷新" target:self action:@selector(reload:)];
    _refresh.frame = NSMakeRect(402, 19, 90, 32);
    [self.mainView addSubview:_refresh];
    [self reload:nil];
    return self.mainView;
}

- (void)didSelect { [self reload:nil]; }
- (void)reload:(id)sender { [self update:nil]; }
- (void)powerChanged:(id)sender {
    [self update:_power.state == NSControlStateValueOn ? @"wifi power on" : @"wifi power off"];
}
- (void)lightChanged:(id)sender {
    [self update:[NSString stringWithFormat:@"brightness %ld", (long)_light.integerValue]];
}
- (void)join:(id)sender {
    NSString *uuid = _profiles.selectedItem.representedObject;
    if (uuid) [self update:[@"wifi join " stringByAppendingString:uuid]];
}

- (void)update:(NSString *)command {
    if (_busy) return;
    _busy = YES;
    _refresh.enabled = _light.enabled = _power.enabled = _profiles.enabled = NO;
    _status.stringValue = command ? @"正在应用…" : @"正在刷新…";
    dispatch_async(_queue, ^{
        NSDictionary *reply = command ? request(command) : @{};
        NSDictionary *caps = request(@"capabilities");
        BOOL wifi = [caps[@"wifi"] boolValue], brightness = [caps[@"brightness"] boolValue];
        NSDictionary *radio = wifi ? request(@"wifi") : nil;
        NSDictionary *light = brightness ? request(@"brightness") : nil;
        id networks = radio[@"powered"] && [radio[@"powered"] boolValue] ? request(@"wifi networks") : @[];
        NSString *error = reply[@"error"] ?: caps[@"error"] ?: radio[@"error"] ?: light[@"error"];
        if ([networks isKindOfClass:NSDictionary.class]) error = error ?: networks[@"error"];
        if (!reply || !caps || (wifi && !radio) || (brightness && !light) || !networks)
            error = @"无法连接到硬件服务";
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_busy = NO;
            self->_refresh.enabled = YES;
            self->_power.enabled = radio[@"powered"] != nil;
            self->_power.state = [radio[@"powered"] boolValue] ? NSControlStateValueOn : NSControlStateValueOff;
            self->_connection.stringValue = !wifi ? @"启动时未授权 Wi-Fi 控制" :
                [radio[@"connected"] boolValue] ? radio[@"ssid"] :
                [radio[@"powered"] boolValue] ? @"未连接" : @"已关闭";
            [self->_profiles removeAllItems];
            [self->_profiles addItemWithTitle:@"切换已保存的网络…"];
            if ([networks isKindOfClass:NSArray.class]) {
                for (NSDictionary *profile in networks) {
                    NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:profile[@"name"] action:nil keyEquivalent:@""];
                    item.representedObject = profile[@"uuid"];
                    [self->_profiles.menu addItem:item];
                }
            }
            self->_profiles.enabled = self->_profiles.numberOfItems > 1;
            self->_light.enabled = light[@"percent"] != nil;
            self->_light.integerValue = [light[@"percent"] integerValue];
            self->_level.stringValue = light[@"percent"] ?
                [NSString stringWithFormat:@"%@%%", light[@"percent"]] : @"未启用";
            self->_status.stringValue = error ?: ([reply[@"pending"] boolValue] ? @"正在连接，稍后刷新查看状态" : @"");
            self->_status.toolTip = error;
        });
    });
}
@end
