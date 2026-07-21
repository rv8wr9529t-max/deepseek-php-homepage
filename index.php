<?php
declare(strict_types=1);

session_start([
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax',
    'use_strict_mode' => true,
]);

const APP_VERSION = '1.0.0';

function dataMarkers(): array
{
    return [
        '/*__MOUNTAIN_DATA_' . 'START__*/',
        '/*__MOUNTAIN_DATA_' . 'END__*/',
    ];
}

function defaultData(): array
{
    return [
        'admin_hash' => '',
        'name' => 'Your Name',
        'role' => 'Full-stack Developer · Designer · Explorer',
        'intro' => 'Exploring the possibilities between code, design, and AI.',
        'about' => 'Focusing on development, design, and new technologies.',
        'location' => 'Your Location',
        'status' => 'Developing and Exploring',
        'avatar' => 'https://via.placeholder.com/800x1000',
        'accent' => '#a8ff3e',
        'skills' => ['PHP', 'JavaScript', 'Design', 'AI'],
        'projects' => [
            [
                'title' => 'Project One',
                'description' => 'Description of your first project.',
                'url' => 'https://example.com',
                'tags' => 'WEB, DEV',
            ],
        ],
        'links' => [
            ['label' => 'GitHub', 'url' => 'https://github.com/yourusername'],
            ['label' => 'Twitter', 'url' => 'https://twitter.com/yourusername'],
        ],
        'updated_at' => '',
    ];
}

function loadData(): array
{
    [$start, $end] = dataMarkers();
    $source = @file_get_contents(__FILE__);

    if ($source === false) {
        return defaultData();
    }

    $from = strrpos($source, $start);
    $to = strrpos($source, $end);

    if ($from === false || $to === false || $to <= $from) {
        return defaultData();
    }

    $json = trim(substr($source, $from + strlen($start), $to - $from - strlen($start)));
    $decoded = json_decode($json, true);

    return is_array($decoded)
        ? array_replace_recursive(defaultData(), $decoded)
        : defaultData();
}

function saveData(array $data): bool
{
    [$start, $end] = dataMarkers();

    $json = json_encode(
        $data,
        JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
    );

    if ($json === false) {
        return false;
    }

    $handle = @fopen(__FILE__, 'c+');

    if ($handle === false || !flock($handle, LOCK_EX)) {
        if (is_resource($handle)) {
            fclose($handle);
        }
        return false;
    }

    rewind($handle);
    $source = stream_get_contents($handle);

    if ($source === false) {
        flock($handle, LOCK_UN);
        fclose($handle);
        return false;
    }

    $from = strrpos($source, $start);
    $to = strrpos($source, $end);

    if ($from === false || $to === false || $to <= $from) {
        flock($handle, LOCK_UN);
        fclose($handle);
        return false;
    }

    $replacement = $start . PHP_EOL . $json . PHP_EOL . $end;
    $newSource = substr($source, 0, $from)
        . $replacement
        . substr($source, $to + strlen($end));

    rewind($handle);
    $written = fwrite($handle, $newSource);
    $success = $written !== false
        && $written === strlen($newSource)
        && ftruncate($handle, strlen($newSource));

    fflush($handle);
    flock($handle, LOCK_UN);
    fclose($handle);

    if (function_exists('opcache_invalidate')) {
        @opcache_invalidate(__FILE__, true);
    }

    return $success;
}

function e(mixed $value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function csrfToken(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }

    return $_SESSION['csrf'];
}

function validCsrf(): bool
{
    $token = (string)($_POST['csrf'] ?? '');
    return isset($_SESSION['csrf']) && hash_equals($_SESSION['csrf'], $token);
}

function redirect(string $url): never
{
    header('Location: ' . $url);
    exit;
}

function cleanUrl(string $url, bool $allowMail = false): string
{
    $url = trim($url);

    if ($url === '') {
        return '';
    }

    if ($allowMail && str_starts_with(strtolower($url), 'mailto:')) {
        $email = substr($url, 7);
        return filter_var($email, FILTER_VALIDATE_EMAIL) ? 'mailto:' . $email : '';
    }

    if (!filter_var($url, FILTER_VALIDATE_URL)) {
        return '';
    }

    $scheme = strtolower((string)parse_url($url, PHP_URL_SCHEME));
    return in_array($scheme, ['http', 'https'], true) ? $url : '';
}

function lines(string $text, int $limit = 20): array
{
    $items = preg_split('/\R/u', $text) ?: [];
    $items = array_values(array_filter(array_map('trim', $items)));

    return array_slice($items, 0, $limit);
}

function parseRows(string $text, int $columns, int $limit): array
{
    $result = [];

    foreach (lines($text, $limit) as $line) {
        $parts = array_map('trim', explode('|', $line, $columns));
        $result[] = array_pad($parts, $columns, '');
    }

    return $result;
}

function flash(string $message, string $type = 'ok'): void
{
    $_SESSION['flash'] = ['message' => $message, 'type' => $type];
}

$data = loadData();
$isAdminPage = isset($_GET['admin']);
$isLoggedIn = !empty($_SESSION['mountain_admin']);
$action = (string)($_POST['action'] ?? '');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!validCsrf()) {
        http_response_code(403);
        exit('请求已失效，请返回并刷新页面。');
    }

    if ($action === 'setup' && empty($data['admin_hash'])) {
        $password = (string)($_POST['password'] ?? '');
        $confirm = (string)($_POST['confirm'] ?? '');

        if (strlen($password) < 10) {
            flash('密码至少需要 10 个字符。', 'error');
        } elseif ($password !== $confirm) {
            flash('两次输入的密码不一致。', 'error');
        } else {
            $data['admin_hash'] = password_hash($password, PASSWORD_DEFAULT);

            if (saveData($data)) {
                session_regenerate_id(true);
                $_SESSION['mountain_admin'] = true;
                flash('后台已经启用。');
            } else {
                flash('无法写入 index.php，请检查文件写入权限。', 'error');
            }
        }

        redirect('?admin');
    }

    if ($action === 'login' && !empty($data['admin_hash'])) {
        $blockedUntil = (int)($_SESSION['blocked_until'] ?? 0);

        if ($blockedUntil > time()) {
            flash('尝试次数过多，请稍后再试。', 'error');
            redirect('?admin');
        }

        $password = (string)($_POST['password'] ?? '');

        if (password_verify($password, (string)$data['admin_hash'])) {
            session_regenerate_id(true);
            $_SESSION['mountain_admin'] = true;
            $_SESSION['login_attempts'] = 0;
            flash('已进入后台。');
        } else {
            $attempts = (int)($_SESSION['login_attempts'] ?? 0) + 1;
            $_SESSION['login_attempts'] = $attempts;

            if ($attempts >= 5) {
                $_SESSION['blocked_until'] = time() + 300;
                $_SESSION['login_attempts'] = 0;
            }

            flash('密码不正确。', 'error');
        }

        redirect('?admin');
    }

    if ($action === 'logout') {
        unset($_SESSION['mountain_admin']);
        session_regenerate_id(true);
        redirect('?admin');
    }

    if ($action === 'save' && $isLoggedIn) {
        $data['name'] = mb_substr(trim((string)($_POST['name'] ?? 'mountain')), 0, 60);
        $data['role'] = mb_substr(trim((string)($_POST['role'] ?? '')), 0, 120);
        $data['intro'] = mb_substr(trim((string)($_POST['intro'] ?? '')), 0, 500);
        $data['about'] = mb_substr(trim((string)($_POST['about'] ?? '')), 0, 1500);
        $data['location'] = mb_substr(trim((string)($_POST['location'] ?? '')), 0, 80);
        $data['status'] = mb_substr(trim((string)($_POST['status'] ?? '')), 0, 100);

        $accent = trim((string)($_POST['accent'] ?? '#a8ff3e'));
        $data['accent'] = preg_match('/^#[0-9a-fA-F]{6}$/', $accent)
            ? strtolower($accent)
            : '#a8ff3e';

        $avatarUrl = cleanUrl((string)($_POST['avatar'] ?? ''));

        if ($avatarUrl !== '') {
            $data['avatar'] = $avatarUrl;
        }

        if (
            isset($_FILES['avatar_file'])
            && is_uploaded_file($_FILES['avatar_file']['tmp_name'])
            && (int)$_FILES['avatar_file']['size'] <= 2 * 1024 * 1024
        ) {
            $imageInfo = @getimagesize($_FILES['avatar_file']['tmp_name']);
            $allowed = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];

            if ($imageInfo && in_array($imageInfo['mime'], $allowed, true)) {
                $binary = file_get_contents($_FILES['avatar_file']['tmp_name']);

                if ($binary !== false) {
                    $data['avatar'] = 'data:' . $imageInfo['mime']
                        . ';base64,' . base64_encode($binary);
                }
            }
        }

        $data['skills'] = lines((string)($_POST['skills'] ?? ''), 20);

        $projectRows = parseRows((string)($_POST['projects'] ?? ''), 4, 12);
        $data['projects'] = [];

        foreach ($projectRows as [$title, $description, $url, $tags]) {
            if ($title === '') {
                continue;
            }

            $data['projects'][] = [
                'title' => mb_substr($title, 0, 100),
                'description' => mb_substr($description, 0, 300),
                'url' => cleanUrl($url),
                'tags' => mb_substr($tags, 0, 120),
            ];
        }

        $linkRows = parseRows((string)($_POST['links'] ?? ''), 2, 12);
        $data['links'] = [];

        foreach ($linkRows as [$label, $url]) {
            $safeUrl = cleanUrl($url, true);

            if ($label !== '' && $safeUrl !== '') {
                $data['links'][] = [
                    'label' => mb_substr($label, 0, 40),
                    'url' => $safeUrl,
                ];
            }
        }

        $newPassword = (string)($_POST['new_password'] ?? '');

        if ($newPassword !== '') {
            if (strlen($newPassword) < 10) {
                flash('其他内容未保存：新密码至少需要 10 个字符。', 'error');
                redirect('?admin');
            }

            $data['admin_hash'] = password_hash($newPassword, PASSWORD_DEFAULT);
        }

        $data['updated_at'] = gmdate('c');

        if (saveData($data)) {
            flash('内容已保存并发布。');
        } else {
            flash('保存失败，请确保 index.php 可写。', 'error');
        }

        redirect('?admin');
    }
}

$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);

$projectsText = implode("\n", array_map(
    fn(array $p): string => implode(' | ', [
        $p['title'] ?? '',
        $p['description'] ?? '',
        $p['url'] ?? '',
        $p['tags'] ?? '',
    ]),
    $data['projects']
));

$linksText = implode("\n", array_map(
    fn(array $link): string => ($link['label'] ?? '') . ' | ' . ($link['url'] ?? ''),
    $data['links']
));

$accent = preg_match('/^#[0-9a-fA-F]{6}$/', (string)$data['accent'])
    ? $data['accent']
    : '#a8ff3e';
?>
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#090b0a">
<title><?= e($isAdminPage ? 'Mountain Console' : $data['name']) ?></title>
<meta name="description" content="<?= e($data['intro']) ?>">
<style>
:root{
    --ink:#f5f7f3;
    --muted:#9da39d;
    --bg:#090b0a;
    --panel:#111411;
    --line:#293029;
    --accent:<?= e($accent) ?>;
    --danger:#ff6b64;
    --max:1180px;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{
    margin:0;
    color:var(--ink);
    background:var(--bg);
    font:15px/1.6 Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
    letter-spacing:0;
}
body::selection{color:#050605;background:var(--accent)}
a{color:inherit}
button,input,textarea{font:inherit}
button{cursor:pointer}
.site-header{
    position:fixed;
    z-index:20;
    top:0;
    left:0;
    right:0;
    height:64px;
    display:flex;
    align-items:center;
    justify-content:space-between;
    padding:0 max(20px,calc((100vw - var(--max))/2));
    border-bottom:1px solid rgba(255,255,255,.08);
    background:rgba(9,11,10,.76);
    backdrop-filter:blur(16px);
}
.brand{
    display:flex;
    gap:10px;
    align-items:center;
    text-decoration:none;
    font-weight:800;
}
.brand-mark{
    width:13px;
    height:13px;
    background:var(--accent);
    clip-path:polygon(50% 0,100% 100%,0 100%);
}
.nav{display:flex;gap:24px}
.nav a{color:var(--muted);text-decoration:none}
.nav a:hover{color:var(--ink)}
.hero{
    position:relative;
    min-height:calc(100svh - 36px);
    overflow:hidden;
    display:grid;
    align-items:center;
    border-bottom:1px solid var(--line);
}
#terrain{
    position:absolute;
    inset:0;
    width:100%;
    height:100%;
    opacity:.72;
}
.hero-inner{
    position:relative;
    z-index:2;
    width:min(var(--max),calc(100% - 40px));
    margin:auto;
    padding:116px 0 76px;
    display:grid;
    grid-template-columns:minmax(0,1fr) minmax(250px,390px);
    gap:clamp(40px,8vw,110px);
    align-items:center;
}
.coordinate{
    display:flex;
    align-items:center;
    gap:10px;
    color:var(--accent);
    font:700 12px/1.2 ui-monospace,SFMono-Regular,Menlo,monospace;
    text-transform:uppercase;
}
.coordinate::before{content:"";width:36px;height:1px;background:var(--accent)}
h1{
    margin:22px 0 18px;
    max-width:800px;
    font-size:clamp(60px,10vw,142px);
    line-height:.82;
    letter-spacing:0;
    overflow-wrap:anywhere;
}
.lead{
    max-width:650px;
    margin:0;
    color:#c8cec8;
    font-size:clamp(18px,2vw,25px);
    line-height:1.45;
}
.avatar-stage{
    position:relative;
    width:100%;
    aspect-ratio:4/5;
}
.avatar-stage::before,.avatar-stage::after{
    content:"";
    position:absolute;
    z-index:2;
    pointer-events:none;
}
.avatar-stage::before{
    inset:-12px 12px 12px -12px;
    border:1px solid var(--accent);
    clip-path:polygon(0 0,38% 0,38% 1px,100% 1px,100% 68%,calc(100% - 1px) 68%,calc(100% - 1px) 100%,63% 100%,63% calc(100% - 1px),0 calc(100% - 1px));
}
.avatar-stage::after{
    width:58px;
    height:58px;
    right:-22px;
    bottom:28px;
    border:1px solid var(--accent);
    border-radius:50%;
    box-shadow:inset 0 0 0 10px var(--bg),inset 0 0 0 11px var(--accent);
}
.avatar{
    width:100%;
    height:100%;
    object-fit:cover;
    filter:saturate(.8) contrast(1.05);
    background:var(--panel);
}
.scroll-tag{
    position:absolute;
    z-index:3;
    left:24px;
    bottom:18px;
    color:var(--muted);
    writing-mode:vertical-rl;
    font:11px/1 ui-monospace,monospace;
}
.section{
    padding:110px max(20px,calc((100vw - var(--max))/2));
    border-bottom:1px solid var(--line);
}
.section-head{
    display:grid;
    grid-template-columns:180px 1fr;
    gap:40px;
    margin-bottom:54px;
}
.index{
    color:var(--accent);
    font:700 12px/1.4 ui-monospace,monospace;
}
.section h2{
    margin:0;
    max-width:850px;
    font-size:clamp(32px,5vw,66px);
    line-height:1.05;
    letter-spacing:0;
}
.about-grid{
    display:grid;
    grid-template-columns:1.35fr .65fr;
    gap:70px;
}
.about-copy{
    margin:0;
    color:#c5cbc5;
    font-size:clamp(19px,2.4vw,30px);
    line-height:1.5;
}
.facts{margin:0;padding:0;list-style:none;border-top:1px solid var(--line)}
.facts li{
    display:flex;
    justify-content:space-between;
    gap:20px;
    padding:16px 0;
    border-bottom:1px solid var(--line);
}
.facts span:first-child{color:var(--muted)}
.skills{display:flex;flex-wrap:wrap;gap:9px;margin-top:50px}
.skill{
    padding:8px 12px;
    border:1px solid var(--line);
    color:#dbe0db;
    font:12px/1.2 ui-monospace,monospace;
}
.project-list{border-top:1px solid var(--line)}
.project{
    position:relative;
    display:grid;
    grid-template-columns:70px minmax(180px,.8fr) minmax(220px,1.2fr) 170px;
    gap:24px;
    align-items:center;
    min-height:132px;
    padding:25px 10px;
    border-bottom:1px solid var(--line);
    text-decoration:none;
    overflow:hidden;
}
.project::before{
    content:"";
    position:absolute;
    inset:0;
    background:var(--accent);
    transform:translateX(-101%);
    transition:transform .35s ease;
}
.project:hover::before{transform:translateX(0)}
.project>*{position:relative;z-index:1}
.project:hover{color:#071007}
.project-number{font:12px/1 ui-monospace,monospace;color:var(--muted)}
.project-title{font-size:clamp(21px,3vw,34px);font-weight:800;line-height:1.1}
.project-desc{color:var(--muted)}
.project:hover .project-desc,.project:hover .project-number{color:#173017}
.project-tags{font:11px/1.4 ui-monospace,monospace;text-transform:uppercase}
.contact{
    min-height:68vh;
    display:flex;
    flex-direction:column;
    justify-content:space-between;
}
.contact-title{
    margin:0;
    max-width:900px;
    font-size:clamp(48px,9vw,120px);
    line-height:.9;
    letter-spacing:0;
}
.links{display:flex;flex-wrap:wrap;gap:10px;margin-top:70px}
.link-button,.button{
    min-height:44px;
    display:inline-flex;
    align-items:center;
    justify-content:center;
    gap:8px;
    padding:10px 16px;
    border:1px solid var(--line);
    border-radius:0;
    color:var(--ink);
    background:transparent;
    text-decoration:none;
}
.link-button:hover,.button.primary{color:#071007;background:var(--accent);border-color:var(--accent)}
.footer{
    display:flex;
    justify-content:space-between;
    gap:20px;
    padding:24px max(20px,calc((100vw - var(--max))/2));
    color:var(--muted);
    font:11px/1.4 ui-monospace,monospace;
}
.admin-shell{
    width:min(980px,calc(100% - 32px));
    margin:96px auto 50px;
}
.admin-top{
    display:flex;
    align-items:center;
    justify-content:space-between;
    gap:20px;
    margin-bottom:28px;
}
.admin-top h1{margin:0;font-size:32px;line-height:1}
.admin-actions{display:flex;gap:9px}
.panel{
    padding:24px;
    border:1px solid var(--line);
    background:var(--panel);
}
.panel+.panel{margin-top:18px}
.panel h2{margin:0 0 20px;font-size:18px}
.form-grid{display:grid;grid-template-columns:1fr 1fr;gap:18px}
.field{display:grid;gap:7px}
.field.full{grid-column:1/-1}
label{color:#cbd0cb;font-size:13px}
input,textarea{
    width:100%;
    color:var(--ink);
    background:#090b0a;
    border:1px solid #353c35;
    border-radius:0;
    padding:11px 12px;
    outline:none;
}
input:focus,textarea:focus{border-color:var(--accent)}
textarea{min-height:112px;resize:vertical}
textarea.tall{min-height:190px}
input[type=color]{height:44px;padding:4px}
.notice{
    margin-bottom:18px;
    padding:12px 14px;
    border:1px solid var(--accent);
    color:var(--accent);
}
.notice.error{border-color:var(--danger);color:var(--danger)}
.meta{color:var(--muted);font-size:12px}
.login{
    width:min(440px,calc(100% - 32px));
    margin:15vh auto;
}
.login h1{font-size:42px;margin:0 0 12px}
.login .button{width:100%;margin-top:12px}
.file-state{color:<?= is_writable(__FILE__) ? 'var(--accent)' : 'var(--danger)' ?>}
@media(max-width:760px){
    .nav{display:none}
    .hero-inner{grid-template-columns:1fr;padding-top:100px}
    h1{font-size:clamp(56px,20vw,94px)}
    .avatar-stage{width:min(78vw,360px);justify-self:end}
    .section{padding-top:80px;padding-bottom:80px}
    .section-head,.about-grid{grid-template-columns:1fr;gap:24px}
    .project{grid-template-columns:40px 1fr;gap:12px;min-height:150px}
    .project-desc,.project-tags{grid-column:2}
    .form-grid{grid-template-columns:1fr}
    .field.full{grid-column:auto}
    .admin-top{align-items:flex-start;flex-direction:column}
    .footer{flex-direction:column}
}
@media(prefers-reduced-motion:reduce){
    html{scroll-behavior:auto}
    .project::before{transition:none}
}
</style>
</head>
<body>
<?php if ($isAdminPage): ?>
    <?php if (empty($data['admin_hash'])): ?>
        <main class="login">
            <div class="coordinate">FIRST ACCESS</div>
            <h1>Mountain Console</h1>
            <p class="meta">
                文件状态：
                <span class="file-state"><?= is_writable(__FILE__) ? '可写入' : '不可写入' ?></span>
            </p>

            <?php if ($flash): ?>
                <div class="notice <?= e($flash['type']) ?>"><?= e($flash['message']) ?></div>
            <?php endif; ?>

            <form method="post" class="panel">
                <input type="hidden" name="csrf" value="<?= e(csrfToken()) ?>">
                <input type="hidden" name="action" value="setup">

                <div class="field">
                    <label for="password">创建后台密码</label>
                    <input id="password" name="password" type="password" minlength="10" required autocomplete="new-password">
                </div>

                <div class="field" style="margin-top:14px">
                    <label for="confirm">确认密码</label>
                    <input id="confirm" name="confirm" type="password" minlength="10" required autocomplete="new-password">
                </div>

                <button class="button primary" type="submit">启用后台</button>
            </form>
        </main>

    <?php elseif (!$isLoggedIn): ?>
        <main class="login">
            <div class="coordinate">PRIVATE AREA</div>
            <h1>Mountain Console</h1>

            <?php if ($flash): ?>
                <div class="notice <?= e($flash['type']) ?>"><?= e($flash['message']) ?></div>
            <?php endif; ?>

            <form method="post" class="panel">
                <input type="hidden" name="csrf" value="<?= e(csrfToken()) ?>">
                <input type="hidden" name="action" value="login">

                <div class="field">
                    <label for="password">后台密码</label>
                    <input id="password" name="password" type="password" required autocomplete="current-password">
                </div>

                <button class="button primary" type="submit">进入控制台</button>
            </form>
        </main>

    <?php else: ?>
        <header class="site-header">
            <a class="brand" href="./">
                <span class="brand-mark"></span>
                <?= e($data['name']) ?>
            </a>
            <span class="meta">CONSOLE / <?= e(APP_VERSION) ?></span>
        </header>

        <main class="admin-shell">
            <div class="admin-top">
                <div>
                    <div class="coordinate">CONTENT SYSTEM</div>
                    <h1>控制台</h1>
                </div>

                <div class="admin-actions">
                    <a class="button" href="./" target="_blank" rel="noopener">查看主页</a>
                    <form method="post">
                        <input type="hidden" name="csrf" value="<?= e(csrfToken()) ?>">
                        <input type="hidden" name="action" value="logout">
                        <button class="button" type="submit">退出</button>
                    </form>
                </div>
            </div>

            <?php if ($flash): ?>
                <div class="notice <?= e($flash['type']) ?>"><?= e($flash['message']) ?></div>
            <?php endif; ?>

            <form method="post" enctype="multipart/form-data">
                <input type="hidden" name="csrf" value="<?= e(csrfToken()) ?>">
                <input type="hidden" name="action" value="save">

                <section class="panel">
                    <h2>身份</h2>
                    <div class="form-grid">
                        <div class="field">
                            <label for="name">名字</label>
                            <input id="name" name="name" maxlength="60" value="<?= e($data['name']) ?>" required>
                        </div>

                        <div class="field">
                            <label for="role">身份标题</label>
                            <input id="role" name="role" maxlength="120" value="<?= e($data['role']) ?>">
                        </div>

                        <div class="field full">
                            <label for="intro">首屏介绍</label>
                            <textarea id="intro" name="intro" maxlength="500"><?= e($data['intro']) ?></textarea>
                        </div>

                        <div class="field full">
                            <label for="about">关于我</label>
                            <textarea id="about" name="about" maxlength="1500"><?= e($data['about']) ?></textarea>
                        </div>

                        <div class="field">
                            <label for="location">所在地</label>
                            <input id="location" name="location" maxlength="80" value="<?= e($data['location']) ?>">
                        </div>

                        <div class="field">
                            <label for="status">当前状态</label>
                            <input id="status" name="status" maxlength="100" value="<?= e($data['status']) ?>">
                        </div>

                        <div class="field">
                            <label for="accent">主题色</label>
                            <input id="accent" name="accent" type="color" value="<?= e($accent) ?>">
                        </div>
                    </div>
                </section>

                <section class="panel">
                    <h2>头像</h2>
                    <div class="form-grid">
                        <div class="field full">
                            <label for="avatar">图片网址</label>
                            <input id="avatar" name="avatar" type="url" value="<?= str_starts_with((string)$data['avatar'], 'data:') ? '' : e($data['avatar']) ?>">
                        </div>

                        <div class="field full">
                            <label for="avatar_file">上传图片，最大 2MB</label>
                            <input id="avatar_file" name="avatar_file" type="file" accept="image/jpeg,image/png,image/webp,image/gif">
                        </div>
                    </div>
                </section>

                <section class="panel">
                    <h2>技能</h2>
                    <div class="field">
                        <label for="skills">每行一个</label>
                        <textarea id="skills" name="skills"><?= e(implode("\n", $data['skills'])) ?></textarea>
                    </div>
                </section>

                <section class="panel">
                    <h2>项目</h2>
                    <div class="field">
                        <label for="projects">标题 | 描述 | 链接 | 标签</label>
                        <textarea id="projects" class="tall" name="projects"><?= e($projectsText) ?></textarea>
                    </div>
                </section>

                <section class="panel">
                    <h2>联系方式</h2>
                    <div class="field">
                        <label for="links">名称 | 链接</label>
                        <textarea id="links" name="links"><?= e($linksText) ?></textarea>
                    </div>
                </section>

                <section class="panel">
                    <h2>安全</h2>
                    <div class="field">
                        <label for="new_password">修改密码，留空则保持不变</label>
                        <input id="new_password" name="new_password" type="password" minlength="10" autocomplete="new-password">
                    </div>
                </section>

                <section class="panel">
                    <div class="admin-top" style="margin:0">
                        <div class="meta">
                            index.php：
                            <span class="file-state"><?= is_writable(__FILE__) ? '可写入' : '不可写入' ?></span>
                        </div>
                        <button class="button primary" type="submit">保存并发布</button>
                    </div>
                </section>
            </form>
        </main>
    <?php endif; ?>

<?php else: ?>
    <header class="site-header">
        <a class="brand" href="#top">
            <span class="brand-mark"></span>
            <?= e($data['name']) ?>
        </a>
        <nav class="nav" aria-label="主页导航">
            <a href="#about">关于</a>
            <a href="#work">项目</a>
            <a href="#contact">联系</a>
        </nav>
    </header>

    <main>
        <section class="hero" id="top">
            <canvas id="terrain" aria-hidden="true"></canvas>

            <div class="hero-inner">
                <div>
                    <div class="coordinate"><?= e($data['location']) ?> / SIGNAL ACTIVE</div>
                    <h1><?= e($data['name']) ?></h1>
                    <p class="lead"><?= e($data['intro']) ?></p>
                </div>

                <div class="avatar-stage">
                    <img
                        class="avatar"
                        src="<?= e($data['avatar']) ?>"
                        alt="<?= e($data['name']) ?>"
                        referrerpolicy="no-referrer"
                    >
                </div>
            </div>

            <span class="scroll-tag">SCROLL TO DESCEND</span>
        </section>

        <section class="section" id="about">
            <div class="section-head">
                <span class="index">01 / PROFILE</span>
                <h2><?= e($data['role']) ?></h2>
            </div>

            <div class="about-grid">
                <p class="about-copy"><?= nl2br(e($data['about'])) ?></p>

                <ul class="facts">
                    <li><span>位置</span><strong><?= e($data['location']) ?></strong></li>
                    <li><span>状态</span><strong><?= e($data['status']) ?></strong></li>
                    <li><span>坐标</span><strong id="live-coordinate">0.000 / 0.000</strong></li>
                </ul>
            </div>

            <div class="skills">
                <?php foreach ($data['skills'] as $skill): ?>
                    <span class="skill"><?= e($skill) ?></span>
                <?php endforeach; ?>
            </div>
        </section>

        <section class="section" id="work">
            <div class="section-head">
                <span class="index">02 / SELECTED WORK</span>
                <h2>在未知坐标中持续生成。</h2>
            </div>

            <div class="project-list">
                <?php foreach ($data['projects'] as $i => $project): ?>
                    <?php
                    $projectUrl = cleanUrl((string)($project['url'] ?? ''));
                    $tag = $projectUrl !== '' ? 'a' : 'article';
                    ?>
                    <<?= $tag ?>
                        class="project"
                        <?php if ($projectUrl !== ''): ?>
                            href="<?= e($projectUrl) ?>"
                            target="_blank"
                            rel="noopener noreferrer"
                        <?php endif; ?>
                    >
                        <span class="project-number"><?= str_pad((string)($i + 1), 2, '0', STR_PAD_LEFT) ?></span>
                        <strong class="project-title"><?= e($project['title'] ?? '') ?></strong>
                        <span class="project-desc"><?= e($project['description'] ?? '') ?></span>
                        <span class="project-tags"><?= e($project['tags'] ?? '') ?></span>
                    </<?= $tag ?>>
                <?php endforeach; ?>
            </div>
        </section>

        <section class="section contact" id="contact">
            <div>
                <span class="index">03 / OPEN CHANNEL</span>
                <h2 class="contact-title">Meet me beyond the map.</h2>
            </div>

            <div class="links">
                <?php foreach ($data['links'] as $link): ?>
                    <?php $linkUrl = cleanUrl((string)($link['url'] ?? ''), true); ?>
                    <?php if ($linkUrl !== ''): ?>
                        <a
                            class="link-button"
                            href="<?= e($linkUrl) ?>"
                            <?= str_starts_with($linkUrl, 'mailto:') ? '' : 'target="_blank" rel="noopener noreferrer"' ?>
                        >
                            <?= e($link['label'] ?? '') ?> ↗
                        </a>
                    <?php endif; ?>
                <?php endforeach; ?>
            </div>
        </section>
    </main>

    <footer class="footer">
        <span>© <?= date('Y') ?> <?= e($data['name']) ?></span>
        <span>BUILT AT <?= e($data['updated_at'] ?: 'AN UNKNOWN COORDINATE') ?></span>
    </footer>

<script>
(() => {
    const canvas = document.getElementById('terrain');
    const ctx = canvas.getContext('2d');
    const coordinate = document.getElementById('live-coordinate');
    const accent = getComputedStyle(document.documentElement)
        .getPropertyValue('--accent').trim();

    let width = 0;
    let height = 0;
    let pointerX = 0.5;
    let pointerY = 0.5;
    let frame = 0;
    const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;

    function resize() {
        const ratio = Math.min(devicePixelRatio || 1, 2);
        width = canvas.clientWidth;
        height = canvas.clientHeight;
        canvas.width = Math.floor(width * ratio);
        canvas.height = Math.floor(height * ratio);
        ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    }

    function draw(time = 0) {
        ctx.clearRect(0, 0, width, height);
        ctx.strokeStyle = accent;
        ctx.lineWidth = 0.7;

        const drift = reduced ? 0 : time * 0.00015;

        for (let line = -4; line < 28; line++) {
            ctx.beginPath();

            for (let x = -20; x <= width + 20; x += 8) {
                const nx = x / Math.max(width, 1);
                const base = height * 0.16 + line * 30;
                const waveA = Math.sin(nx * 8 + line * 0.48 + drift) * 24;
                const waveB = Math.sin(nx * 19 - line * 0.31 - drift * 1.5) * 8;
                const pull = Math.exp(-Math.pow(nx - pointerX, 2) * 18)
                    * (pointerY - 0.5) * 62;
                const y = base + waveA + waveB + pull;

                if (x === -20) ctx.moveTo(x, y);
                else ctx.lineTo(x, y);
            }

            ctx.globalAlpha = Math.max(0.06, 0.34 - line * 0.008);
            ctx.stroke();
        }

        ctx.globalAlpha = 1;

        if (!reduced) {
            frame = requestAnimationFrame(draw);
        }
    }

    addEventListener('resize', () => {
        resize();
        if (reduced) draw();
    });

    addEventListener('pointermove', event => {
        pointerX = event.clientX / innerWidth;
        pointerY = event.clientY / innerHeight;

        coordinate.textContent =
            (pointerY * 180 - 90).toFixed(3) +
            ' / ' +
            (pointerX * 360 - 180).toFixed(3);

        if (reduced) draw();
    }, { passive: true });

    resize();
    draw();

    addEventListener('pagehide', () => cancelAnimationFrame(frame));
})();
</script>
<?php endif; ?>
</body>
</html>
<?php
/*
The JSON block below is rewritten by the administration panel.
Do not remove its start or end markers.
*/
exit;
?>
/*__MOUNTAIN_DATA_START__*/
{
    "admin_hash": "",
    "name": "Your Name",
    "role": "Full-stack Developer · Designer · Explorer",
    "intro": "Exploring the possibilities between code, design, and AI.",
    "about": "Focusing on development, design, and new technologies.",
    "location": "Your Location",
    "status": "Developing and Exploring",
    "avatar": "https://via.placeholder.com/800x1000",
    "accent": "#a8ff3e",
    "skills": [
        "PHP",
        "JavaScript",
        "Design",
        "AI"
    ],
    "projects": [
        {
            "title": "Project One",
            "description": "Description of your first project.",
            "url": "https://example.com",
            "tags": "WEB, DEV"
        }
    ],
    "links": [
        {
            "label": "GitHub",
            "url": "https://github.com/yourusername"
        },
        {
            "label": "Twitter",
            "url": "https://twitter.com/yourusername"
        }
    ],
    "updated_at": ""
}
/*__MOUNTAIN_DATA_END__*/