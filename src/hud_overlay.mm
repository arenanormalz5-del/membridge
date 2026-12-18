#import <UIKit/UIKit.h>
#include "common.h"

@interface MBPassthroughWindow : UIWindow
@end

@implementation MBPassthroughWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    if (hit == self || hit == self.rootViewController.view) {
        return nil; // Pass touch through to game
    }
    return hit;
}
@end

@interface MBHudController : UIViewController
@property (nonatomic, strong) UIButton *badgeBtn;
@property (nonatomic, strong) UIView *statusDot;
@property (nonatomic, strong) UIView *panelView;
@property (nonatomic, strong) UILabel *ipLabel;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UILabel *watchLabel;
@property (nonatomic, strong) UIButton *pauseBtn;
@property (nonatomic, strong) UIButton *srvBtn;
@property (nonatomic, strong) NSTimer *refreshTimer;
@end

@implementation MBHudController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor clearColor];

    // Floating Draggable Badge
    self.badgeBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    self.badgeBtn.frame = CGRectMake(20, 100, 48, 48);
    self.badgeBtn.backgroundColor = [UIColor colorWithWhite:0.08 alpha:0.85];
    self.badgeBtn.layer.cornerRadius = 24;
    self.badgeBtn.layer.borderWidth = 1.5;
    self.badgeBtn.layer.borderColor = [UIColor colorWithWhite:0.4 alpha:0.8].CGColor;
    [self.badgeBtn setTitle:@"MB" forState:UIControlStateNormal];
    self.badgeBtn.titleLabel.font = [UIFont boldSystemFontOfSize:13];
    [self.badgeBtn addTarget:self action:@selector(togglePanel) forControlEvents:UIControlEventTouchUpInside];

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handleDrag:)];
    [self.badgeBtn addGestureRecognizer:pan];

    self.statusDot = [[UIView alloc] initWithFrame:CGRectMake(34, 4, 10, 10)];
    self.statusDot.layer.cornerRadius = 5;
    self.statusDot.backgroundColor = [UIColor grayColor];
    self.statusDot.userInteractionEnabled = NO;
    [self.badgeBtn addSubview:self.statusDot];
    [self.view addSubview:self.badgeBtn];

    // Mini Control Panel
    self.panelView = [[UIView alloc] initWithFrame:CGRectMake(20, 156, 260, 230)];
    self.panelView.backgroundColor = [UIColor colorWithWhite:0.06 alpha:0.92];
    self.panelView.layer.cornerRadius = 12;
    self.panelView.layer.borderWidth = 1.0;
    self.panelView.layer.borderColor = [UIColor colorWithWhite:0.3 alpha:0.8].CGColor;
    self.panelView.hidden = YES;

    self.ipLabel = [[UILabel alloc] initWithFrame:CGRectMake(12, 10, 236, 18)];
    self.ipLabel.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightSemibold];
    self.ipLabel.textColor = [UIColor colorWithRed:0.4 green:0.9 blue:1.0 alpha:1.0];
    [self.panelView addSubview:self.ipLabel];

    self.statusLabel = [[UILabel alloc] initWithFrame:CGRectMake(12, 30, 236, 18)];
    self.statusLabel.font = [UIFont systemFontOfSize:11];
    self.statusLabel.textColor = [UIColor whiteColor];
    [self.panelView addSubview:self.statusLabel];

    self.watchLabel = [[UILabel alloc] initWithFrame:CGRectMake(12, 50, 236, 48)];
    self.watchLabel.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    self.watchLabel.textColor = [UIColor colorWithRed:0.6 green:1.0 blue:0.6 alpha:1.0];
    self.watchLabel.numberOfLines = 3;
    [self.panelView addSubview:self.watchLabel];

    // Row 1: Pause / Server
    self.pauseBtn = [self makeBtn:@"Pause" frame:CGRectMake(12, 106, 114, 30) bg:[UIColor darkGrayColor] sel:@selector(onPauseToggle)];
    self.srvBtn   = [self makeBtn:@"Net: ON" frame:CGRectMake(134, 106, 114, 30) bg:[UIColor colorWithRed:0.1 green:0.5 blue:0.2 alpha:1] sel:@selector(onSrvToggle)];
    [self.panelView addSubview:self.pauseBtn];
    [self.panelView addSubview:self.srvBtn];

    // Row 2: Speed 1x / 2x
    UIButton *sp1 = [self makeBtn:@"Speed 1x" frame:CGRectMake(12, 144, 114, 30) bg:[UIColor colorWithWhite:0.22 alpha:1] sel:@selector(onSpeed1x)];
    UIButton *sp2 = [self makeBtn:@"Speed 2x" frame:CGRectMake(134, 144, 114, 30) bg:[UIColor colorWithWhite:0.22 alpha:1] sel:@selector(onSpeed2x)];
    [self.panelView addSubview:sp1];
    [self.panelView addSubview:sp2];

    // Row 3: PANIC + Hide
    UIButton *panicBtn = [self makeBtn:@"PANIC (Reset All)" frame:CGRectMake(12, 184, 170, 32) bg:[UIColor colorWithRed:0.75 green:0.15 blue:0.15 alpha:1] sel:@selector(onPanic)];
    UIButton *closeBtn = [self makeBtn:@"Close" frame:CGRectMake(190, 184, 58, 32) bg:[UIColor darkGrayColor] sel:@selector(togglePanel)];
    [self.panelView addSubview:panicBtn];
    [self.panelView addSubview:closeBtn];

    [self.view addSubview:self.panelView];

    self.refreshTimer = [NSTimer scheduledTimerWithTimeInterval:0.5 target:self selector:@selector(refreshUI) userInfo:nil repeats:YES];
    [self refreshUI];
}

- (UIButton *)makeBtn:(NSString *)title frame:(CGRect)f bg:(UIColor *)bg sel:(SEL)sel {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.frame = f;
    b.backgroundColor = bg;
    b.layer.cornerRadius = 6;
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont boldSystemFontOfSize:11];
    [b addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (void)handleDrag:(UIPanGestureRecognizer *)pan {
    CGPoint delta = [pan translationInView:self.view];
    CGPoint c = self.badgeBtn.center;
    self.badgeBtn.center = CGPointMake(c.x + delta.x, c.y + delta.y);
    [pan setTranslation:CGPointZero inView:self.view];
}

- (void)togglePanel {
    self.panelView.hidden = !self.panelView.hidden;
}

- (void)onPauseToggle {
    if (mb::state().game_paused.load()) mb::api_resume();
    else mb::api_pause("timeout_ms=10000");
    [self refreshUI];
}

- (void)onSrvToggle {
    bool cur = mb::state().server_enabled.load();
    mb::state().server_enabled.store(!cur);
    mb::set_last_action(!cur ? "Server ON" : "Server OFF");
    [self refreshUI];
}

- (void)onSpeed1x { mb::api_unity_timescale("val=1.0"); [self refreshUI]; }
- (void)onSpeed2x { mb::api_unity_timescale("val=2.0"); [self refreshUI]; }
- (void)onPanic   { mb::api_panic(); [self refreshUI]; }

- (void)refreshUI {
    auto &st = mb::state();
    uint64_t now = mb::now_ms();
    bool ai_active = (st.last_ai_ms.load() > 0 && (now - st.last_ai_ms.load()) < 5000);
    bool ce_on = st.ce_connected.load();

    size_t f_count = 0;
    {
        std::lock_guard<std::mutex> lk(st.freeze_mtx);
        for (const auto &f : st.freezes) if (f.enabled) f_count++;
    }

    if (ai_active)          self.statusDot.backgroundColor = [UIColor greenColor];
    else if (ce_on)         self.statusDot.backgroundColor = [UIColor cyanColor];
    else if (f_count > 0)   self.statusDot.backgroundColor = [UIColor orangeColor];
    else                    self.statusDot.backgroundColor = [UIColor lightGrayColor];

    if (!self.panelView.hidden) {
        std::string ip = mb::get_wifi_ip();
        self.ipLabel.text = [NSString stringWithFormat:@"%s :%d | CE:%d", ip.c_str(), mb::kHttpPort, mb::kCePort];
        self.statusLabel.text = [NSString stringWithFormat:@"%s (F:%zu)", mb::get_last_action().c_str(), f_count];

        [self.pauseBtn setTitle:(st.game_paused.load() ? @"Resume" : @"Pause") forState:UIControlStateNormal];
        bool srv = st.server_enabled.load();
        [self.srvBtn setTitle:(srv ? @"Net: ON" : @"Net: OFF") forState:UIControlStateNormal];
        self.srvBtn.backgroundColor = srv ? [UIColor colorWithRed:0.1 green:0.5 blue:0.2 alpha:1] : [UIColor darkGrayColor];

        std::string wtxt;
        {
            std::lock_guard<std::mutex> lk(st.watch_mtx);
            for (size_t i = 0; i < st.watches.size() && i < 3; ++i) {
                if (i > 0) wtxt += "\n";
                wtxt += st.watches[i].label + ": " + st.watches[i].last_val;
            }
        }
        self.watchLabel.text = wtxt.empty() ? @"Watch: (none)" : [NSString stringWithUTF8String:wtxt.c_str()];
    }
}
@end

static MBPassthroughWindow *g_hudWindow = nil;

namespace mb {

void hud_overlay_start() {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        UIWindowScene *activeScene = nil;
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if (scene.activationState == UISceneActivationStateForegroundActive && [scene isKindOfClass:[UIWindowScene class]]) {
                activeScene = (UIWindowScene *)scene;
                break;
            }
        }
        if (activeScene) {
            g_hudWindow = [[MBPassthroughWindow alloc] initWithWindowScene:activeScene];
        } else {
            g_hudWindow = [[MBPassthroughWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
        }
        g_hudWindow.windowLevel = UIWindowLevelAlert + 100;
        g_hudWindow.backgroundColor = [UIColor clearColor];
        g_hudWindow.rootViewController = [[MBHudController alloc] init];
        g_hudWindow.hidden = NO;
    });
}

} // namespace mb
