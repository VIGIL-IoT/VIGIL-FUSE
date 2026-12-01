#import <Foundation/Foundation.h>
@interface Runner : NSObject
- (void)run;
@end
@implementation Runner
- (void)run {
    system("ipconfig");
}
@end
