// SPDX-License-Identifier: GPL-3.0-or-later

#import <Foundation/Foundation.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>

// A fixed destination. Even a server redirect must not trigger a second request.
@interface IDroidNetworkCheck : NSObject <NSURLSessionTaskDelegate>
@end
@implementation IDroidNetworkCheck
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task
    willPerformHTTPRedirection:(NSHTTPURLResponse *)response newRequest:(NSURLRequest *)request
    completionHandler:(void (^)(NSURLRequest *))completionHandler {
  completionHandler(nil);
}
@end

// Same interfaces as tests/guest/network.c and dnslookup.c, without reporting any addresses.
static BOOL guestInterfaceUp(void) {
  struct ifaddrs *list = NULL;
  if (getifaddrs(&list)) return NO;
  BOOL up = NO;
  for (struct ifaddrs *i = list; i; i = i->ifa_next) {
    if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET && (i->ifa_flags & IFF_UP) &&
        !strcmp(i->ifa_name, "en0") && ((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr) up = YES;
  }
  freeifaddrs(list);
  return up;
}

// #210: keep the resolver's answer and error in the guest's private log so a
// field run can distinguish libc DNS from Network.framework's reachability.
static BOOL resolveIPv4(const char *host, FILE *log) {
  struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *answer = NULL;
  int err = getaddrinfo(host, NULL, &hints, &answer);
  BOOL found = !err && answer && answer->ai_addr && answer->ai_family == AF_INET &&
               ((struct sockaddr_in *)answer->ai_addr)->sin_addr.s_addr;
  char ip[INET_ADDRSTRLEN] = "-";
  if (found) inet_ntop(AF_INET, &((struct sockaddr_in *)answer->ai_addr)->sin_addr, ip, sizeof ip);
  if (log) fprintf(log, "getaddrinfo(%s): %s%s%s\n", host, found ? ip : "FAILED",
                   err ? " " : "", err ? gai_strerror(err) : "");
  if (answer) freeaddrinfo(answer);
  return found;
}

static char httpsResult(NSURLResponse *response, NSError *error) {
  if ([error.domain isEqual:NSURLErrorDomain]) {
    if (error.code == NSURLErrorTimedOut) return 'T';
    if (error.code <= NSURLErrorSecureConnectionFailed && error.code >= NSURLErrorClientCertificateRequired)
      return 'S';
  }
  if (error || ![response isKindOfClass:NSHTTPURLResponse.class]) return '-';
  NSInteger status = ((NSHTTPURLResponse *)response).statusCode;
  return status >= 200 && status < 300 ? '+' : 'H';
}

// 每次检查只打开一次结果文件。即使 Android 超时后重试，迟到的写入也只会落到旧文件。
static void checkNetwork(void) {
  int fd = open("/dev/idroid-network-report", O_WRONLY | O_CLOEXEC);
  if (fd < 0) return;
  static dispatch_semaphore_t idle;
  static dispatch_once_t once;
  dispatch_once(&once, ^{ idle = dispatch_semaphore_create(1); });
  if (dispatch_semaphore_wait(idle, DISPATCH_TIME_NOW)) {
    write(fd, "B", 1);
    close(fd);
    return;
  }
  void (^finish)(char) = ^(char code) {
    write(fd, &code, 1);
    close(fd);
    dispatch_semaphore_signal(idle);
  };
  // Do not block the control FIFO or the IPA installer on the guest resolver.
  NSTimeInterval start = NSProcessInfo.processInfo.systemUptime;
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
    @autoreleasepool {
      write(fd, guestInterfaceUp() ? "+" : "-", 1);
      FILE *log = fopen("/private/var/tmp/idroid-network-check.log", "w");
      BOOL example = resolveIPv4("example.com.", log);
      BOOL baidu = resolveIPv4("www.baidu.com", log);
      BOOL apple = resolveIPv4("apple.com", log);
      BOOL found = example && baidu && apple;
      if (log) fclose(log);
      if (NSProcessInfo.processInfo.systemUptime - start >= 10) { finish('T'); return; }
      if (!found) { finish('-'); return; }
      write(fd, "+", 1);
      NSURLSessionConfiguration *config = NSURLSessionConfiguration.ephemeralSessionConfiguration;
      config.HTTPCookieStorage = nil;
      config.HTTPShouldSetCookies = NO;
      config.URLCredentialStorage = nil;
      config.URLCache = nil;
      config.timeoutIntervalForRequest = 8;
      config.timeoutIntervalForResource = 10;
      NSURLSession *session = [NSURLSession sessionWithConfiguration:config delegate:[IDroidNetworkCheck new]
                                                       delegateQueue:nil];
      NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://example.com/"]];
      req.HTTPMethod = @"HEAD";
      [req setValue:@"iDroid" forHTTPHeaderField:@"User-Agent"];
      [req setValue:@"*" forHTTPHeaderField:@"Accept-Language"];
      [[session dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        finish(httpsResult(response, error));
      }] resume];
      [session finishTasksAndInvalidate];
    }
  });
}
