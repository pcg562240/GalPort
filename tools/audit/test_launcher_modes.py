"""Synthetic dual-entry and quick bar regressions. These are NOT device tests."""
from hashlib import sha256
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
ANDROID = ROOT / "scaffold/mobile/android/java"
IOS = ROOT / "scaffold/mobile/ios"
sys.path.insert(0, str(ROOT / "tools/mobile"))
import sync_mobile_config as ux


def section(src, start, end):
    pos = src.index(start)
    return src[pos:src.index(end, pos)]


class LauncherModes(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.profiles = [self.root / "ports/android/app/src/main/assets/profiles/demo.json",
                         self.root / "ports/ios/Resources/gp_profile.json"]
        self.rows = [dict(name="Default.exe", bytes=2, sha256=sha256(b"cn").hexdigest()),
                     dict(name="原版.exe", bytes=2, sha256=sha256(b"ja").hexdigest(), required=False)]
        for path in self.profiles:
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(dict(entry_exe="Default.exe", files=self.rows, profile_id="demo")))
        self.config = self.root / "game.toml"
        self.configure("原版.exe")

    def configure(self, name):
        self.config.write_text('game_id="demo"\n[entry]\nexe_name="Default.exe"\n[launcher]\n' +
                               ('original_ja_exe=' + json.dumps(name, ensure_ascii=False) if name is not None else ""))

    def test_dual_entry_and_legacy(self):
        for name in ["原版.exe", None, "原版.exe", ""]:
            self.configure(name)
            self.assertTrue(ux.sync_project(self.root)[0])
            self.assertTrue(ux.sync_project(self.root, verify_only=True)[0])
            for path in self.profiles:
                data = json.loads(path.read_text())
                self.assertEqual(data["entry_exe"], "Default.exe")
                self.assertEqual(data["files"], self.rows)
                self.assertEqual(data.get("original_ja_exe"), name or None)
        self.configure("原版.exe")
        self.assertFalse(ux.sync_project(self.root, verify_only=True)[0])

    def test_bad_entries_do_not_rewrite_profiles(self):
        for name in ("DEFAULT.exe", "原版", "sub/原版.exe", "../game.exe", "sub\\game.exe",
                     "/Game.exe", "C:Game.exe", " game.exe", "missing.exe", True):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.configure(name)
                ux.sync_project(self.root)
        self.configure("原版.exe")
        first, second = self.profiles
        before = first.read_bytes()
        good = json.loads(second.read_text())
        for rows in (self.rows[:1], self.rows[1:], self.rows + [dict(self.rows[1], name="原版.EXE")],
                     [self.rows[0], dict(self.rows[1], sha256="f"*64)],
                     [self.rows[0], dict(self.rows[1], bytes=0)], [self.rows[0], dict(self.rows[1], sha256="bad")]):
            second.write_text(json.dumps(dict(good, files=rows)))
            with self.assertRaises(ValueError):
                ux.sync_project(self.root)
            self.assertEqual(first.read_bytes(), before)
        second.unlink()
        with self.assertRaises(ValueError):
            ux.sync_project(self.root)

    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "NOT_RUN: no JDK")
    def test_android_entry_preferences_and_timer(self):
        store = (ANDROID / "GameDataStore.java.template").read_text()
        game = (ANDROID / "GameActivity.java.template").read_text()
        mode = (ANDROID / "QuickBarMode.java.template").read_text()
        profile = (ANDROID / "DataProfile.java.template").read_text()
        src = r'''
import java.io.*;
import java.nio.file.Files;
import java.util.*;
import java.security.*;
class Probe {
    static class DataProfile {
        static class Item { long bytes=2; String sha256="HASH"; }
        String originalJaExe="原版.exe", entryExe="Default.exe";
        Map<String, Item> files = new HashMap<>();
''' + section(profile, "static final int MAX_RESOURCE_PATH_SEGMENTS", "/** Shared relative path") + '''
    }
''' + section(store, "static boolean originalReady", "private void copy(") + '''
    static class SharedPreferences {
        Map<String,Boolean> data=new HashMap<>();
        SharedPreferences edit(){ return this; }
        void apply(){}
        boolean getBoolean(String k, boolean d){return data.getOrDefault(k,d);}
        SharedPreferences putBoolean(String k,boolean v){data.put(k,v); return this;}
    }
    static class Context extends SharedPreferences {
        static final int MODE_PRIVATE=0;
        Context getResources(){return this;}
        int getIdentifier(String a,String b,String c){return 0;}
        String getPackageName(){return "demo";}
        boolean getBoolean(int id){throw new Error();}
        SharedPreferences getSharedPreferences(String n,int m){return this;}
    }
    static ''' + mode[mode.index("final class QuickBarMode"):] + '''
    static class View {
        static final int VISIBLE=0, GONE=8;
        int visibility;
        Runnable pending;
        void setVisibility(int v){visibility=v;}
        int getVisibility(){return visibility;}
        void removeCallbacks(Runnable r){if (pending==r) pending=null;}
        void postDelayed(Runnable r,long ms){assert ms==5000 && pending==null; pending=r;}
        void fire(){Runnable r=pending; pending=null; r.run();}
    }
    boolean hideIdle, hudResumed, destroying, focused=true, expanded=true;
    boolean hasWindowFocus(){return focused;}
    View togglePill=new View(), wakeTarget=new View();
    void syncSkipFromRuntime(){}
    void setMenuExpanded(boolean show){expanded=show;}
''' + section(game, "private final Runnable hideQuickBar", "private void installQuickBar()") + '''
    void exercise() throws Exception {
        File dir=new File(".").getCanonicalFile(), exe=new File(dir,"原版.exe");
        DataProfile p=new DataProfile();
        p.files.put(p.originalJaExe,new DataProfile.Item());
        assert !originalReady(p,dir,false);
        Files.write(exe.toPath(),new byte[]{106,97});
        assert originalReady(p,dir,true);
        p.entryExe="原版.EXE"; assert !originalReady(p,dir,true);
        p.entryExe="Default.exe"; Files.write(exe.toPath(),new byte[]{99,110});
        assert originalReady(p,dir,false) && !originalReady(p,dir,true);
        Files.delete(exe.toPath());
        Context c=new Context();
        assert QuickBarMode.read(c) && !QuickBarMode.hideIdle(c);
        c.putBoolean("show_quick_bar",false);
        assert !QuickBarMode.read(c) && !QuickBarMode.hideIdle(c);
        QuickBarMode.write(c,true,true);
        assert QuickBarMode.read(c) && QuickBarMode.hideIdle(c);
        QuickBarMode.write(c,true,false);
        assert QuickBarMode.read(c) && !QuickBarMode.hideIdle(c);
        QuickBarMode.write(c,false,true);
        assert !QuickBarMode.read(c) && !QuickBarMode.hideIdle(c);
        hudResumed=true; scheduleIdleHide(); assert togglePill.pending==null;
        hideIdle=true; scheduleIdleHide(); scheduleIdleHide(); cancelIdleHide();
        assert togglePill.pending==null;
        scheduleIdleHide(); togglePill.fire();
        assert !expanded && togglePill.visibility==View.GONE && wakeTarget.visibility==View.VISIBLE;
        scheduleIdleHide(); assert togglePill.pending==null;
        wakeQuickBar();
        assert !expanded && togglePill.visibility==View.VISIBLE && wakeTarget.visibility==View.GONE;
        focused=false; togglePill.fire(); assert togglePill.visibility==View.VISIBLE;
        focused=true; hudResumed=false; scheduleIdleHide(); assert togglePill.pending==null;
        hudResumed=true; destroying=true; scheduleIdleHide(); assert togglePill.pending==null;
    }
    public static void main(String[] args) throws Exception { new Probe().exercise(); }
}
'''
        (self.root / "Probe.java").write_text(src.replace('"HASH"', '"'+self.rows[1]["sha256"]+'"'))
        subprocess.run(["javac", "-encoding", "UTF-8", "Probe.java"], cwd=self.root, check=True)
        subprocess.run(["java", "-ea", "Probe"], cwd=self.root, check=True)

    def test_ios_entry_and_idle_wiring(self):
        src = (IOS / "Launcher.m.template").read_text()
        self.assertIn("playEntry:self.store.originalJaExe inFolder:folder", src)
        self.assertIn("playEntry:self.store.entryExe inFolder:self.store.activeURL", src)
        self.assertIn("const char *exe = entry.UTF8String", src)
        self.assertIn("action:@selector(wakeQuickBar)", src)
        timer = section(src, "- (void)cancelIdleHide {", "- (void)didMoveToWindow {")
        self.assertNotIn("trigger_quick_action", timer)
        if platform.system() != "Darwin":
            return  # UIKit wiring only; Foundation execution requires a Darwin host.
        # Exercise the actual data store and NSTimer callback with Foundation-only UI doubles.
        probe = '''
#import "GameData.h"
#include <assert.h>
@interface Demo : GPGameData
@end
@implementation Demo
- (NSDictionary *)profile {
    return @{@"entry_exe":@"Default.exe", @"original_ja_exe":@"原版.exe",
             @"files":@[@{@"name":@"原版.exe", @"bytes":@2, @"sha256":@"HASH", @"required":@NO}]};
}
@end
#define UIApplicationStateActive 0
@interface UIApplication : NSObject
@property(nonatomic) int applicationState;
@property(nonatomic) BOOL hidden;
@end
@implementation UIApplication
+ (instancetype)sharedApplication { return nil; }
@end
static BOOL g_iosIdleHide = NO;
@interface GPTouchOverlayView : NSObject
@property(nonatomic) BOOL window;
@end
@implementation GPTouchOverlayView {
    UIApplication *_bar, *_wakeTarget;
    NSTimer *_idleTimer;
    BOOL _expanded;
}
- (void)syncFromRuntime {}
- (void)refreshAppearance {}
''' + timer + '''
- (void)exercise {
    self.window = YES;
    _bar = [UIApplication new]; _wakeTarget = [UIApplication new];
    _expanded = YES;
    [self scheduleIdleHide]; assert(!_idleTimer);
    g_iosIdleHide = YES; [self scheduleIdleHide];
    NSTimer *first = _idleTimer;
    [self scheduleIdleHide];
    NSTimeInterval delay = _idleTimer.fireDate.timeIntervalSinceNow;
    assert(!first.valid && _idleTimer.valid && delay > 4.5 && delay < 5.1);
    [_idleTimer fire];
    assert(!_expanded && _bar.hidden && !_wakeTarget.hidden && !_idleTimer);
    [self wakeQuickBar]; assert(!_expanded && !_bar.hidden && _wakeTarget.hidden && _idleTimer.valid);
    [self cancelIdleHide]; assert(!_idleTimer);
    self.window = NO; [self scheduleIdleHide]; assert(!_idleTimer);
}
@end
int main(void) {
    @autoreleasepool {
        Demo *store = [Demo new];
        NSURL *dir = [NSURL fileURLWithPath:NSFileManager.defaultManager.currentDirectoryPath];
        NSURL *file = [dir URLByAppendingPathComponent:store.originalJaExe];
        assert(![store originalReadyAtURL:dir verifyDigest:NO]);
        [@"ja" writeToURL:file atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        assert([store originalReadyAtURL:dir verifyDigest:YES]);
        [@"cn" writeToURL:file atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        assert([store originalReadyAtURL:dir verifyDigest:NO] && ![store originalReadyAtURL:dir verifyDigest:YES]);
        [[GPTouchOverlayView new] exercise];
    }
    return 0;
}
'''
        for name in ("GameData.m", "Archive.m"):
            shutil.copyfile(IOS / (name + ".template"), self.root / name)
        (self.root / "test.m").write_text(probe.replace('"HASH"', '"'+self.rows[1]["sha256"]+'"'))
        subprocess.run(["cc", "-fobjc-arc", "-I", str(IOS), "GameData.m", "Archive.m", "test.m",
                        "-framework", "Foundation", "-lz", "-o", "probe"], cwd=self.root, check=True)
        subprocess.run(["./probe"], cwd=self.root, check=True)


if __name__ == "__main__":
    unittest.main()
