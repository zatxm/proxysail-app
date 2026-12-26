//go:build ios && cgo

#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#include <string.h>
#include <stdint.h>

extern void ProxySailIOSEvent(int64_t, int, char *);
extern void ProxySailIOSReply(int64_t, void *, int);

static NETunnelProviderManager *manager;
static id observer;
static int64_t current;
static BOOL started;
static BOOL connected;
static NSData *pendingConfig;

char *lbSecret(const char *ref, const char *value) {
    @autoreleasepool {
        NSDictionary *item = @{(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                               (__bridge id)kSecAttrService: @"org.proxysail.mobile.backup",
                               (__bridge id)kSecAttrAccount: [NSString stringWithUTF8String:ref]};
        if (!value) {
            NSMutableDictionary *query = [item mutableCopy];
            query[(__bridge id)kSecReturnData] = @YES;
            CFTypeRef data = NULL;
            if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &data) != errSecSuccess) return NULL;
            NSString *text = [[NSString alloc] initWithData:CFBridgingRelease(data) encoding:NSASCIIStringEncoding];
            return text ? strdup(text.UTF8String) : NULL;
        }
        if (!*value) {
            OSStatus status = SecItemDelete((__bridge CFDictionaryRef)item);
            return status == errSecSuccess || status == errSecItemNotFound ? strdup("") : NULL;
        }
        NSDictionary *attrs = @{(__bridge id)kSecValueData: [NSData dataWithBytes:value length:strlen(value)],
                                (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly};
        OSStatus status = SecItemUpdate((__bridge CFDictionaryRef)item, (__bridge CFDictionaryRef)attrs);
        if (status == errSecItemNotFound) {
            NSMutableDictionary *entry = [item mutableCopy];
            [entry addEntriesFromDictionary:attrs];
            status = SecItemAdd((__bridge CFDictionaryRef)entry, NULL);
        }
        return status == errSecSuccess ? strdup("") : NULL;
    }
}

static void sendEvent(int64_t id, int event, NSString *text) {
    ProxySailIOSEvent(id, event, (char *)text.UTF8String);
}

static void removeObserver(void) {
    if (observer) [[NSNotificationCenter defaultCenter] removeObserver:observer];
    observer = nil;
}

static void fail(int64_t id, NSError *error) {
    if (current != id) return;
    current = 0;
    pendingConfig = nil;
    removeObserver();
    sendEvent(id, -1, error.localizedDescription ?: @"无法启动 iOS VPN");
}

static void startTunnel(int64_t id) {
    if (current != id || started || !pendingConfig) return;
    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;
    if (session.status != NEVPNStatusDisconnected && session.status != NEVPNStatusInvalid) return;
    started = YES;
    NSError *error = nil;
    NSData *config = pendingConfig;
    pendingConfig = nil;
    if (![session startTunnelWithOptions:@{@"proxysail": config} andReturnError:&error]) {
        fail(id, error);
    }
}

static void attachManager(int64_t id) {
    if (current != id) return;
    removeObserver();
    observer = [[NSNotificationCenter defaultCenter]
        addObserverForName:NEVPNStatusDidChangeNotification object:manager.connection queue:[NSOperationQueue mainQueue]
        usingBlock:^(NSNotification *note) {
            if (current != id) return;
            switch (manager.connection.status) {
                case NEVPNStatusConnected:
                    if (started && !connected) {
                        connected = YES;
                        sendEvent(id, 1, @"");
                    }
                    break;
                case NEVPNStatusDisconnected:
                case NEVPNStatusInvalid:
                    if (!started) {
                        startTunnel(id);
                    } else {
                        current = 0;
                        removeObserver();
                        sendEvent(id, connected ? 0 : -1, @"iOS VPN 扩展未能启动");
                    }
                    break;
                default: break;
            }
        }];
    if (manager.connection.status == NEVPNStatusDisconnected || manager.connection.status == NEVPNStatusInvalid) {
        startTunnel(id);
    } else {
        [manager.connection stopVPNTunnel];
    }
}

void lbIOSStart(int64_t id, const void *data, int length) {
    @autoreleasepool {
        NSData *config = [NSData dataWithBytes:data length:(NSUInteger)length];
        dispatch_async(dispatch_get_main_queue(), ^{
            removeObserver();
            current = id;
            pendingConfig = config;
            started = NO;
            connected = NO;
            NSString *providerID = [NSBundle.mainBundle.bundleIdentifier stringByAppendingString:@".PacketTunnel"];
            [NETunnelProviderManager loadAllFromPreferencesWithCompletionHandler:^(NSArray<NETunnelProviderManager *> *items, NSError *error) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    if (current != id) return;
                    if (error) { fail(id, error); return; }
                    manager = nil;
                    for (NETunnelProviderManager *item in items) {
                        NEVPNProtocol *configuration = item.protocolConfiguration;
                        if ([configuration isKindOfClass:NETunnelProviderProtocol.class] &&
                            [((NETunnelProviderProtocol *)configuration).providerBundleIdentifier isEqualToString:providerID]) {
                            manager = item;
                            break;
                        }
                    }
                    if (manager && manager.enabled) { attachManager(id); return; }
                    if (!manager) manager = [NETunnelProviderManager new];
                    NETunnelProviderProtocol *protocol = [NETunnelProviderProtocol new];
                    protocol.providerBundleIdentifier = providerID;
                    protocol.serverAddress = @"ProxySail";
                    manager.protocolConfiguration = protocol;
                    manager.localizedDescription = @"ProxySail";
                    manager.enabled = YES;
                    [manager saveToPreferencesWithCompletionHandler:^(NSError *saveError) {
                        dispatch_async(dispatch_get_main_queue(), ^{
                            if (current != id) return;
                            if (saveError) { fail(id, saveError); return; }
                            [manager loadFromPreferencesWithCompletionHandler:^(NSError *loadError) {
                                dispatch_async(dispatch_get_main_queue(), ^{
                                    if (current != id) return;
                                    if (loadError) fail(id, loadError);
                                    else attachManager(id);
                                });
                            }];
                        });
                    }];
                });
            }];
        });
    }
}

void lbIOSStop(int64_t id) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (current != id) return;
        current = 0;
        pendingConfig = nil;
        removeObserver();
        [manager.connection stopVPNTunnel];
    });
}

void lbIOSMessage(int64_t id, int64_t ticket, const void *data, int length) {
    @autoreleasepool {
        NSData *message = [NSData dataWithBytes:data length:(NSUInteger)length];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (current != id || !connected) { ProxySailIOSReply(ticket, NULL, 0); return; }
            NSError *error = nil;
            BOOL accepted = [(NETunnelProviderSession *)manager.connection
                sendProviderMessage:message returnError:&error
                responseHandler:^(NSData *reply) {
                    ProxySailIOSReply(ticket, (void *)reply.bytes, (int)reply.length);
                }];
            if (!accepted) ProxySailIOSReply(ticket, NULL, 0);
        });
    }
}

int lbIOSOpen(const char *url) {
    @autoreleasepool {
        NSURL *target = [NSURL URLWithString:[NSString stringWithUTF8String:url]];
        if (![@[@"http", @"https"] containsObject:target.scheme.lowercaseString]) return 0;
        dispatch_async(dispatch_get_main_queue(), ^{
            [UIApplication.sharedApplication openURL:target options:@{} completionHandler:nil];
        });
        return 1;
    }
}

#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <PhotosUI/PhotosUI.h>
#import <ImageIO/ImageIO.h>

extern void ProxySailFileResult(char *);

@interface ProxySailFiles : NSObject<UIDocumentPickerDelegate, PHPickerViewControllerDelegate>
@property(nonatomic, assign) BOOL exporting;
@end

@implementation ProxySailFiles
- (void)picker:(PHPickerViewController *)picker didFinishPicking:(NSArray<PHPickerResult *> *)results {
    [picker dismissViewControllerAnimated:YES completion:nil];
    NSItemProvider *provider = results.firstObject.itemProvider;
    if (!provider) {
        ProxySailFileResult("");
        return;
    }
    // Load a bounded thumbnail, including for HEIC photos. The provider owns
    // the source URL and only guarantees its lifetime during this callback.
    [provider loadFileRepresentationForTypeIdentifier:UTTypeImage.identifier completionHandler:^(NSURL *source, NSError *error) {
        CGImageSourceRef src = source ? CGImageSourceCreateWithURL((__bridge CFURLRef)source, NULL) : NULL;
        if (!src) { ProxySailFileResult("-"); return; }
        NSDictionary *options = @{
            (__bridge NSString *)kCGImageSourceCreateThumbnailFromImageAlways: @YES,
            (__bridge NSString *)kCGImageSourceCreateThumbnailWithTransform: @YES,
            (__bridge NSString *)kCGImageSourceThumbnailMaxPixelSize: @2048
        };
        CGImageRef thumb = CGImageSourceCreateThumbnailAtIndex(src, 0, (__bridge CFDictionaryRef)options);
        CFRelease(src);
        if (!thumb) { ProxySailFileResult("-"); return; }
        NSData *png = UIImagePNGRepresentation([UIImage imageWithCGImage:thumb]);
        CGImageRelease(thumb);
        NSString *dir = [NSTemporaryDirectory() stringByAppendingPathComponent:
            [@"proxysail-import-" stringByAppendingString:NSUUID.UUID.UUIDString]];
        NSString *path = [dir stringByAppendingPathComponent:@"qr.png"];
        NSFileManager *files = NSFileManager.defaultManager;
        if (![files createDirectoryAtPath:dir withIntermediateDirectories:NO attributes:nil error:NULL] ||
            ![png writeToFile:path atomically:YES]) {
            [files removeItemAtPath:dir error:NULL];
            ProxySailFileResult("-");
            return;
        }
        ProxySailFileResult((char *)path.UTF8String);
    }];
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    ProxySailFileResult("");
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    if (self.exporting) {
        ProxySailFileResult("");
        return;
    }
    NSURL *source = urls.firstObject;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSNumber *length = nil;
        NSError *error = nil;
        if (!source || ![source getResourceValue:&length forKey:NSURLFileSizeKey error:&error] ||
            length.unsignedLongLongValue > (512ULL << 20)) {
            ProxySailFileResult("-");
            return;
        }
        NSURL *dir = [[NSURL fileURLWithPath:NSTemporaryDirectory() isDirectory:YES]
            URLByAppendingPathComponent:[@"proxysail-import-" stringByAppendingString:NSUUID.UUID.UUIDString] isDirectory:YES];
        NSURL *target = [dir URLByAppendingPathComponent:source.lastPathComponent];
        NSFileManager *files = NSFileManager.defaultManager;
        if (![files createDirectoryAtURL:dir withIntermediateDirectories:YES attributes:nil error:&error] ||
            ![files copyItemAtURL:source toURL:target error:&error]) {
            [files removeItemAtURL:dir error:nil];
            ProxySailFileResult("-");
            return;
        }
        ProxySailFileResult((char *)target.path.UTF8String);
    });
}
@end

static ProxySailFiles *filesDelegate;

static int chooseDocument(NSURL *target, BOOL photo) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *window = nil;
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if ([scene isKindOfClass:UIWindowScene.class] && scene.activationState == UISceneActivationStateForegroundActive) {
                for (UIWindow *candidate in ((UIWindowScene *)scene).windows) {
                    if (candidate.isKeyWindow) { window = candidate; break; }
                }
            }
        }
        UIViewController *presenter = window.rootViewController;
        while (presenter.presentedViewController) presenter = presenter.presentedViewController;
        if (!presenter) {
            ProxySailFileResult("-");
            return;
        }
        filesDelegate = [ProxySailFiles new];
        if (photo) {
            PHPickerConfiguration *config = [[PHPickerConfiguration alloc] init];
            config.filter = PHPickerFilter.imagesFilter;
            config.selectionLimit = 1;
            PHPickerViewController *picker = [[PHPickerViewController alloc] initWithConfiguration:config];
            picker.delegate = filesDelegate;
            [presenter presentViewController:picker animated:YES completion:nil];
            return;
        }
        UIDocumentPickerViewController *picker = target
            ? [[UIDocumentPickerViewController alloc] initForExportingURLs:@[target] asCopy:YES]
            : [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeData] asCopy:YES];
        filesDelegate.exporting = target != nil;
        picker.delegate = filesDelegate;
        [presenter presentViewController:picker animated:YES completion:nil];
    });
    return 1;
}

int lbPickFile(int photo) { return chooseDocument(nil, photo != 0); }

int lbSaveFile(const char *path) {
    @autoreleasepool {
        return chooseDocument([NSURL fileURLWithPath:[NSString stringWithUTF8String:path]], NO);
    }
}
