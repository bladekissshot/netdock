#import <AppKit/AppKit.h>
#import <Security/Authorization.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <sys/mount.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <unistd.h>
#import <sys/un.h>
#import <mach/message.h>
#import <stdatomic.h>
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

void nd_activate_existing(void) {
    @autoreleasepool {
        NSString *identifier = [[NSBundle mainBundle] bundleIdentifier];
        if (!identifier) return;
        for (NSRunningApplication *app in [NSRunningApplication runningApplicationsWithBundleIdentifier:identifier]) {
            if (app.processIdentifier != getpid() && app.activationPolicy == NSApplicationActivationPolicyRegular) {
                [app activateWithOptions:NSApplicationActivateAllWindows];
                break;
            }
        }
    }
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
    NSString *serviceName = (__bridge NSString *)SCNetworkServiceGetName(service);
    SCNetworkProtocolRef proxy = physical ? SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies) : NULL;
    CFRelease(service);
    if (!proxy) return nil;
    NSDictionary *current = (__bridge NSDictionary *)SCNetworkProtocolGetConfiguration(proxy) ?: @{};
    NSDictionary *response = @{@"service":serviceID, @"name":serviceName ?: @"", @"settings":current};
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
        BOOL authorize = write && geteuid() != 0;
        if (authorize && AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &auth) != errAuthorizationSuccess) return NULL;
        SCPreferencesRef prefs = authorize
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

// Pin the requirement of the administrator-installed service. For local
// releases this is the NetDock identifier and the exact signing certificate.
// The requirement comes from our own signed code, never from the caller.
bool nd_trusted_client(int fd) {
    @autoreleasepool {
        audit_token_t token = {};
        socklen_t length = sizeof(token);
        if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) != 0 || length != sizeof(token)) return false;
        NSDictionary *attributes = @{(__bridge NSString *)kSecGuestAttributeAudit:
            [NSData dataWithBytes:&token length:sizeof(token)]};
        SecCodeRef peer = NULL;
        if (SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attributes,
                                          kSecCSDefaultFlags, &peer) != errSecSuccess) return false;
        SecCodeRef service = NULL;
        SecRequirementRef requirement = NULL;
        bool valid = SecCodeCopySelf(kSecCSDefaultFlags, &service) == errSecSuccess
            && SecCodeCopyDesignatedRequirement((SecStaticCodeRef)service, kSecCSDefaultFlags,
                                                &requirement) == errSecSuccess
            && SecCodeCheckValidity(peer, kSecCSDefaultFlags, requirement) == errSecSuccess;
        if (requirement) CFRelease(requirement);
        if (service) CFRelease(service);
        CFRelease(peer);
        return valid;
    }
}

static _Atomic unsigned int wake_count;
unsigned int nd_wakes(void) { return atomic_load(&wake_count); }

void nd_observe_wake(void) {
    [[[NSWorkspace sharedWorkspace] notificationCenter]
        addObserverForName:NSWorkspaceDidWakeNotification object:nil queue:nil
        usingBlock:^(NSNotification *note) { (void)note; atomic_fetch_add(&wake_count, 1); }];
}
