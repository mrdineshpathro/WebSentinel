<?php
/**
 * viewer.php — simple LOCAL, read-only WebSentinel report viewer.
 *
 * Usage (local dev only, never expose publicly):
 *   php -S 127.0.0.1:8765 -t websentinel/extras viewer.php
 *   # then open http://127.0.0.1:8765/viewer.php
 *
 * Lists *.json / *.html reports from the directory given by ?dir=
 * (default: current directory), restricted to files under the script's
 * own directory tree. Everything is HTML-escaped; no writes are made.
 */
declare(strict_types=1);

function e(?string $s): string
{
    return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
}

$base = realpath(__DIR__) ?: __DIR__;
$dirParam = isset($_GET['dir']) ? (string)$_GET['dir'] : '';
$candidate = $dirParam === '' ? $base : realpath($base . '/' . $dirParam);
$dir = ($candidate && is_dir($candidate) && strpos($candidate, $base) === 0)
    ? $candidate
    : $base;

$reports = glob($dir . '/*.json') ?: [];
$reports = array_merge($reports, glob($dir . '/*.html') ?: []);
sort($reports);

$selected = isset($_GET['file']) ? (string)$_GET['file'] : '';
$selectedPath = $selected === '' ? '' : realpath($dir . '/' . basename($selected));
$report = null;
if ($selectedPath && is_file($selectedPath) && strpos($selectedPath, $base) === 0
    && substr($selectedPath, -5) === '.json') {
    $decoded = json_decode((string)file_get_contents($selectedPath), true);
    if (is_array($decoded)) {
        $report = $decoded;
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>WebSentinel Reports (local viewer)</title>
<style>
  body{font-family:monospace;background:#0B1220;color:#e6f6ff;margin:2rem}
  a{color:#00E5FF} .pass{color:#39FF14}.warn{color:#ffb300}.fail{color:#ff5252}
  table{border-collapse:collapse}td,th{border:1px solid #1e3a52;padding:.3rem .6rem;text-align:left}
</style>
</head>
<body>
<h1>WebSentinel — local read-only viewer</h1>
<p>Directory: <?= e($dir) ?> (read-only; run locally only)</p>
<ul>
<?php foreach ($reports as $path): $name = basename($path); ?>
  <li><a href="?file=<?= e(rawurlencode($name)) ?>"><?= e($name) ?></a></li>
<?php endforeach; ?>
<?php if (!$reports): ?><li>No .json/.html reports here yet. Run a scan first.</li><?php endif; ?>
</ul>
<?php if ($report): ?>
  <h2><?= e($report['url'] ?? '') ?> — score <?= e((string)($report['score'] ?? '')) ?>
      (<?= e((string)($report['grade'] ?? '')) ?>)</h2>
  <table>
    <tr><th>Check</th><th>Status</th><th>Detail</th></tr>
    <?php foreach (($report['checks'] ?? []) as $check): ?>
      <tr>
        <td><?= e((string)($check['name'] ?? $check['id'] ?? '')) ?></td>
        <td class="<?= e((string)($check['status'] ?? '')) ?>"><?= e((string)($check['status'] ?? '')) ?></td>
        <td><?= e((string)($check['detail'] ?? '')) ?></td>
      </tr>
    <?php endforeach; ?>
  </table>
<?php endif; ?>
</body>
</html>
