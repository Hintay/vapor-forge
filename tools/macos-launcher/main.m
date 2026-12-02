// Starts the macOS Steam client with Vapor Forge loaded.
//
// /Applications/Steam.app runs with the hardened runtime and drops DYLD_*
// variables, so the client is started from here instead: steam_osx gets
// DYLD_INSERT_LIBRARIES pointing at the library bundled in this app, and
// VAPOR_FORGE_LAUNCHER naming this app so the library can route Steam's own
// restart after an update back through it. steam:// links and command-line
// arguments are passed on; when the client already runs, steam_osx hands
// them to it and exits, so no library is loaded for that. Steam's own restart
// arrives with --vapor-forge-restart: the launcher then waits for the old
// client to exit and starts the new one with the library.
//
// `VaporForgeSteam --login-item on|off|status` registers this app as a login
// item through SMAppService instead of starting Steam. Started that way at
// login, it passes -silent so Steam opens in the background.

#import <Cocoa/Cocoa.h>
#import <CoreServices/CoreServices.h>
#import <ServiceManagement/ServiceManagement.h>
#include <fcntl.h>
#include <spawn.h>

extern char **environ;

static NSString *const kClient =
    @"Library/Application Support/Steam/Steam.AppBundle/Steam/Contents/MacOS/steam_osx";
static NSString *const kLog = @"Library/Logs/VaporForgeSteam.log";
static NSString *const kSteamBundle = @"com.valvesoftware.steam";
static NSString *const kRestartFlag = @"--vapor-forge-restart";
/// How long a restart waits for the old client to exit.
static const NSTimeInterval kRestartWait = 30;

@interface Launcher : NSObject <NSApplicationDelegate>
@property(strong) NSMutableArray<NSString *> *urls;
@property BOOL atLogin;
@end

@implementation Launcher

- (void)applicationWillFinishLaunching:(NSNotification *)notification {
    self.urls = [NSMutableArray array];
    [[NSAppleEventManager sharedAppleEventManager]
        setEventHandler:self
            andSelector:@selector(getURL:withReplyEvent:)
          forEventClass:kInternetEventClass
             andEventID:kAEGetURL];
}

- (void)getURL:(NSAppleEventDescriptor *)event withReplyEvent:(NSAppleEventDescriptor *)reply {
    NSString *url = [[event paramDescriptorForKeyword:keyDirectObject] stringValue];
    if (url.length > 0) {
        [self.urls addObject:url];
    }
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    // The launch event is current only while AppKit handles it, which is when
    // it posts this notification.
    NSAppleEventDescriptor *launch = NSAppleEventManager.sharedAppleEventManager.currentAppleEvent;
    self.atLogin = launch.eventID == kAEOpenApplication &&
                   [launch paramDescriptorForKeyword:keyAEPropData].enumCodeValue ==
                       keyAELaunchedAsLogInItem;
    int status = [self startClient];
    if (status != 0) {
        NSAlert *alert = [[NSAlert alloc] init];
        alert.messageText = @"Steam could not be started";
        alert.informativeText = [NSString
            stringWithFormat:@"%@ (error %d). Install Steam and start it once from /Applications.",
                             [NSHomeDirectory() stringByAppendingPathComponent:kClient], status];
        [alert runModal];
    }
    [self claimSteamLinksThen:^{
      [NSApp terminate:nil];
    }];
}

/// Become the handler for steam:// links, so a link starts Steam with the
/// library instead of through the hardened bootstrapper.
- (void)claimSteamLinksThen:(void (^)(void))done {
    NSWorkspace *workspace = NSWorkspace.sharedWorkspace;
    NSURL *own = NSBundle.mainBundle.bundleURL;
    dispatch_group_t group = dispatch_group_create();
    for (NSString *scheme in @[ @"steam", @"steamlink" ]) {
        NSURL *link = [NSURL URLWithString:[scheme stringByAppendingString:@"://"]];
        NSURL *current = [workspace URLForApplicationToOpenURL:link];
        if ([current.URLByStandardizingPath isEqual:own.URLByStandardizingPath]) {
            continue;
        }
        dispatch_group_enter(group);
        [workspace setDefaultApplicationAtURL:own
                         toOpenURLsWithScheme:scheme
                            completionHandler:^(NSError *error) {
                              if (error != nil) {
                                  NSLog(@"steam link handler for %@ not set: %@", scheme, error);
                              }
                              dispatch_group_leave(group);
                            }];
    }
    dispatch_group_notify(group, dispatch_get_main_queue(), done);
}

- (BOOL)clientRunning {
    for (NSRunningApplication *app in
         [NSRunningApplication runningApplicationsWithBundleIdentifier:kSteamBundle]) {
        if (!app.terminated &&
            [app.executableURL.lastPathComponent isEqualToString:@"steam_osx"]) {
            return YES;
        }
    }
    return NO;
}

- (int)startClient {
    NSString *client = [NSHomeDirectory() stringByAppendingPathComponent:kClient];
    if (![[NSFileManager defaultManager] isExecutableFileAtPath:client]) {
        return ENOENT;
    }
    NSMutableArray<NSString *> *arguments = [NSMutableArray arrayWithObject:client];
    NSArray<NSString *> *own = NSProcessInfo.processInfo.arguments;
    BOOL restart = NO;
    for (NSUInteger index = 1; index < own.count; index++) {
        if ([own[index] isEqualToString:kRestartFlag]) {
            restart = YES;
        } else if (![own[index] hasPrefix:@"-psn_"]) {
            [arguments addObject:own[index]];
        }
    }
    BOOL running = [self clientRunning];
    for (NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:kRestartWait];
         restart && running && deadline.timeIntervalSinceNow > 0; running = [self clientRunning]) {
        [NSThread sleepForTimeInterval:0.1];
    }
    if (self.atLogin) {
        [arguments addObject:@"-silent"];
    }
    [arguments addObjectsFromArray:self.urls];

    NSMutableDictionary<NSString *, NSString *> *environment =
        [NSProcessInfo.processInfo.environment mutableCopy];
    if (!running) {
        NSString *library =
            [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"libvapor_forge.dylib"];
        environment[@"DYLD_INSERT_LIBRARIES"] = library;
        environment[@"VAPOR_FORGE_LAUNCHER"] = NSBundle.mainBundle.bundlePath;
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    NSString *log = [NSHomeDirectory() stringByAppendingPathComponent:kLog];
    posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, log.fileSystemRepresentation,
                                     O_WRONLY | O_CREAT | O_APPEND, 0644);
    posix_spawn_file_actions_adddup2(&actions, STDOUT_FILENO, STDERR_FILENO);
    posix_spawnattr_t attributes;
    posix_spawnattr_init(&attributes);
    posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETSID);

    char **argv = calloc(arguments.count + 1, sizeof(char *));
    for (NSUInteger index = 0; index < arguments.count; index++) {
        argv[index] = strdup(arguments[index].UTF8String);
    }
    char **envp = calloc(environment.count + 1, sizeof(char *));
    NSUInteger slot = 0;
    for (NSString *key in environment) {
        NSString *entry = [NSString stringWithFormat:@"%@=%@", key, environment[key]];
        envp[slot++] = strdup(entry.UTF8String);
    }

    // Run from the client's directory, as the bootstrapper does.
    NSString *directory = client.stringByDeletingLastPathComponent;
    NSString *previous = NSFileManager.defaultManager.currentDirectoryPath;
    [NSFileManager.defaultManager changeCurrentDirectoryPath:directory];
    pid_t pid = 0;
    int status = posix_spawn(&pid, client.fileSystemRepresentation, &actions, &attributes, argv, envp);
    [NSFileManager.defaultManager changeCurrentDirectoryPath:previous];

    for (NSUInteger index = 0; argv[index] != NULL; index++) {
        free(argv[index]);
    }
    free(argv);
    for (NSUInteger index = 0; envp[index] != NULL; index++) {
        free(envp[index]);
    }
    free(envp);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attributes);
    return status;
}

@end

static const char *DescribeStatus(SMAppServiceStatus status) API_AVAILABLE(macos(13.0)) {
    switch (status) {
    case SMAppServiceStatusNotRegistered:
    case SMAppServiceStatusNotFound:
        return "off";
    case SMAppServiceStatusEnabled:
        return "on";
    case SMAppServiceStatusRequiresApproval:
        return "waiting for approval in System Settings > General > Login Items";
    }
    return "unknown";
}

/// Handles `--login-item on|off|status` and returns the process exit code.
static int LoginItemCommand(const char *action) {
    if (@available(macOS 13.0, *)) {
        SMAppService *service = SMAppService.mainAppService;
        NSError *error = nil;
        BOOL ok = YES;
        if (strcmp(action, "on") == 0) {
            ok = [service registerAndReturnError:&error];
        } else if (strcmp(action, "off") == 0) {
            ok = service.status == SMAppServiceStatusNotRegistered ||
                 service.status == SMAppServiceStatusNotFound ||
                 [service unregisterAndReturnError:&error];
        } else if (strcmp(action, "status") != 0) {
            fprintf(stderr, "usage: --login-item on|off|status\n");
            return 2;
        }
        if (!ok) {
            fprintf(stderr, "login item %s failed: %s\n", action,
                    error.localizedDescription.UTF8String);
            return 1;
        }
        printf("login item: %s\n", DescribeStatus(service.status));
        return 0;
    }
    fprintf(stderr, "login items need macOS 13 or later\n");
    return 1;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc >= 2 && strcmp(argv[1], "--login-item") == 0) {
            return LoginItemCommand(argc >= 3 ? argv[2] : "status");
        }
        NSApplication *application = [NSApplication sharedApplication];
        Launcher *launcher = [[Launcher alloc] init];
        application.delegate = launcher;
        [application run];
    }
    return 0;
}
