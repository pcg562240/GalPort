#import <Foundation/Foundation.h>

@interface GPGameData : NSObject
@property (nonatomic, readonly) NSURL *rootURL;
@property (nonatomic, readonly) NSURL *userDataURL;
@property (nonatomic, readonly) NSURL *documentsURL;
@property (nonatomic, readonly) NSString *profileId;
@property (nonatomic, readonly) NSString *displayName;
@property (nonatomic, readonly) NSString *entryExe;
@property (nonatomic, readonly) NSString *originalJaExe;
- (BOOL)originalReadyAtURL:(NSURL *)folder verifyDigest:(BOOL)verify;
@property (nonatomic, readonly) NSString *saveSubpath;
@property (nonatomic, readonly) NSString *archiveEncoding;
@property (nonatomic, readonly) NSArray<NSString *> *saveRoots;
@property (nonatomic, readonly) NSSet<NSString *> *saveRootFiles;
@property (nonatomic, readonly) NSString *recommendedPackName;
@property (nonatomic, readonly) NSArray *entries;
@property (nonatomic, readonly) uint64_t requiredBytes;
- (NSURL *)activeURL;
- (uint64_t)availableDiskBytes;
- (BOOL)clearInstalledGameData:(NSError **)error;
- (void)ensureDocumentsGuide;
- (NSArray<NSURL *> *)candidateDataArchivesInDocuments;
- (NSArray<NSURL *> *)unsupportedArchivesInDocuments;
- (NSArray<NSURL *> *)candidateFoldersInDocuments;
- (NSURL *)importFolder:(NSURL *)source cancelled:(BOOL (^)(void))cancelled
               progress:(void (^)(NSString *file, double fraction))progress error:(NSError **)error;
- (NSURL *)importZip:(NSURL *)url cancelled:(BOOL (^)(void))cancelled
            progress:(void (^)(NSString *file, double fraction))progress error:(NSError **)error;
@end
