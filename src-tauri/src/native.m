#import <AppKit/AppKit.h>
#import <Security/Authorization.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <sys/mount.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <arpa/inet.h>

// The running TUN creates its own routes. Exclude that interface when
// compiling live changes or a replacement plan.
unsigned int nd_tun_index(const char *address) {
    struct in_addr target;
    struct ifaddrs *list = NULL;
    if (inet_pton(AF_INET, address, &target) != 1 || getifaddrs(&list) != 0) return 0;
    unsigned int index = 0;
    for (struct ifaddrs *it = list; it; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET) continue;
        struct sockaddr_in *addr = (struct sockaddr_in *)it->ifa_addr;
        if (addr->sin_addr.s_addr == target.s_addr) {
            index = if_nametoindex(it->ifa_name);
            break;
        }
    }
    freeifaddrs(list);
    return index;
}

bool nd_local(const char *path) {
    struct statfs info;
    return statfs(path, &info) == 0 && (info.f_flags & MNT_LOCAL) != 0;
}

// Called from blocking Rust workers. AppKit objects stay on the main thread.
char *nd_dialog(int kind, const char *title) {
    __block char *result = NULL;
    dispatch_sync(dispatch_get_main_queue(), ^{
        NSString *message = [NSString stringWithUTF8String:title];
        if (kind == 0) {
            NSAlert *alert = [NSAlert new];
            alert.messageText = @"NetDock · OpenConnect";
            alert.informativeText = message;
            NSSecureTextField *field = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(0, 0, 320, 26)];
            alert.accessoryView = field;
            [alert addButtonWithTitle:@"确认"];
            [alert addButtonWithTitle:@"取消"];
            alert.window.initialFirstResponder = field;
            if ([alert runModal] == NSAlertFirstButtonReturn) {
                result = strdup(field.stringValue.UTF8String);
            }
            field.stringValue = @"";
        } else {
            NSOpenPanel *panel = [NSOpenPanel openPanel];
            panel.message = message;
            panel.canChooseDirectories = kind == 2;
            panel.canChooseFiles = kind == 1;
            panel.resolvesAliases = NO;
            if ([panel runModal] == NSModalResponseOK && panel.URL.isFileURL) {
                result = strdup(panel.URL.fileSystemRepresentation);
            }
        }
    });
    return result;
}

// Compare and replace one service's Proxies entity under the preferences lock.
// Preserve the full settings dictionary, including unknown macOS keys.
static NSDictionary *proxyOperation(SCPreferencesRef prefs, NSDictionary *request) {
    NSString *serviceID = request[@"service"];
    if (!serviceID) {
        NSDictionary *state = CFBridgingRelease(SCDynamicStoreCopyValue(NULL, CFSTR("State:/Network/Global/IPv4")));
        serviceID = state[@"PrimaryService"];
    }
    if (![serviceID isKindOfClass:NSString.class]) return nil;
    SCNetworkServiceRef service = SCNetworkServiceCopy(prefs, (__bridge CFStringRef)serviceID);
    if (!service) return nil;
    SCNetworkInterfaceRef interface = SCNetworkServiceGetInterface(service);
    NSString *type = interface ? (__bridge NSString *)SCNetworkInterfaceGetInterfaceType(interface) : nil;
    BOOL physical = [type isEqualToString:(__bridge NSString *)kSCNetworkInterfaceTypeIEEE80211]
                 || [type isEqualToString:(__bridge NSString *)kSCNetworkInterfaceTypeEthernet];
    SCNetworkProtocolRef proxy = physical ? SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies) : NULL;
    CFRelease(service);
    if (!proxy) return nil;
    NSDictionary *current = (__bridge NSDictionary *)SCNetworkProtocolGetConfiguration(proxy) ?: @{};
    NSDictionary *response = @{@"service":serviceID, @"settings":current};
    if (request[@"desired"]) {
        if (![current isEqual:request[@"expected"]]) {
            response = @{@"changed":@YES};
        } else if (!SCNetworkProtocolSetConfiguration(proxy, (__bridge CFDictionaryRef)request[@"desired"])
                   || !SCPreferencesCommitChanges(prefs) || !SCPreferencesApplyChanges(prefs)) {
            response = nil;
        }
    }
    CFRelease(proxy);
    return response;
}

char *nd_proxy(const char *input) {
    @autoreleasepool {
        NSData *data = [NSData dataWithBytes:input length:strlen(input)];
        NSDictionary *request = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (!request) return NULL;
        AuthorizationRef auth = NULL;
        BOOL write = request[@"desired"] != nil;
        if (write && AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &auth) != errAuthorizationSuccess) return NULL;
        SCPreferencesRef prefs = write
            ? SCPreferencesCreateWithAuthorization(NULL, CFSTR("NetDock"), NULL, auth)
            : SCPreferencesCreate(NULL, CFSTR("NetDock"), NULL);
        NSDictionary *result = nil;
        if (prefs) {
            if (!write || SCPreferencesLock(prefs, TRUE)) {
                result = proxyOperation(prefs, request);
                if (write) SCPreferencesUnlock(prefs);
            }
            CFRelease(prefs);
        }
        if (auth) AuthorizationFree(auth, kAuthorizationFlagDefaults);
        if (!result || ![NSJSONSerialization isValidJSONObject:result]) return NULL;
        NSData *bytes = [NSJSONSerialization dataWithJSONObject:result options:0 error:nil];
        return bytes ? strndup(bytes.bytes, bytes.length) : NULL;
    }
}
