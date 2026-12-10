#import <UIKit/UIKit.h>
#import "FegoMobile.h"

extern void ProxySailHome(char *, char *, char *);

@interface ProxySailScene : UIResponder <UIWindowSceneDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation ProxySailScene
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session
                 options:(UISceneConnectionOptions *)options {
    NSURL *dataDir = [NSFileManager.defaultManager URLsForDirectory:NSApplicationSupportDirectory
                                                 inDomains:NSUserDomainMask].firstObject;
    ProxySailHome((char *)dataDir.path.UTF8String,
                (char *)NSTimeZone.localTimeZone.name.UTF8String,
                (char *)NSLocale.preferredLanguages.firstObject.UTF8String);
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = FegoMobileViewController();
    [self.window makeKeyAndVisible];
}
@end

@interface ProxySailDelegate : UIResponder <UIApplicationDelegate>
@end
@implementation ProxySailDelegate
@end

int main(int argc, char **argv) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(ProxySailDelegate.class));
    }
}
