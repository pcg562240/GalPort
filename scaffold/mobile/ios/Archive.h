#import <Foundation/Foundation.h>

typedef BOOL (^GPZipSink)(const void *bytes, NSUInteger length);

FOUNDATION_EXPORT BOOL GPRegularFile(NSURL *url, uint64_t *size);
FOUNDATION_EXPORT BOOL GPFileHasEncryptedPackHeader(NSURL *url);

@interface GPArchive : NSObject
@property (nonatomic, readonly) NSDictionary<NSString *, NSNumber *> *entries;
- (instancetype)initWithURL:(NSURL *)url
                 maxEntries:(NSUInteger)limit
            expectedTargets:(NSSet<NSString *> *)expectedLower
            explicitCharset:(NSString *)explicitCharset
                      error:(NSError **)error;
- (instancetype)initWithURL:(NSURL *)url maxEntries:(NSUInteger)limit error:(NSError **)error;
- (BOOL)read:(NSString *)name limit:(uint64_t)limit sink:(GPZipSink)sink error:(NSError **)error;
@end

@interface GPSaveBackup : NSObject
+ (BOOL)recoverPendingTransactionAtRoot:(NSURL *)root
                              profileId:(NSString *)profileId
                                  error:(NSError **)error;
+ (void)recoverPendingTransactionAtRoot:(NSURL *)root profileId:(NSString *)profileId;
+ (NSNumber *)exportFrom:(NSURL *)root
               profileId:(NSString *)profileId
             saveSubpath:(NSString *)saveSubpath
               saveRoots:(NSArray<NSString *> *)saveRoots
           saveRootFiles:(NSSet<NSString *> *)saveRootFiles
                      to:(NSURL *)url
                   error:(NSError **)error;
+ (NSString *)importFrom:(NSURL *)url
                    into:(NSURL *)root
               profileId:(NSString *)profileId
             saveSubpath:(NSString *)saveSubpath
               saveRoots:(NSArray<NSString *> *)saveRoots
           saveRootFiles:(NSSet<NSString *> *)saveRootFiles
               overwrite:(BOOL)overwrite
                   error:(NSError **)error;
@end
