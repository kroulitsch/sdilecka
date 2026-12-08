<?php
header('Content-Type: application/json; charset=utf-8');

$maxBytes = 20 * 1024 * 1024;
$limitMb = round($maxBytes / 1024 / 1024);
$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
$roomSecret = 'zmen-tento-tajny-klic-pred-nasazenim';

$defaultTtl = 86400; // 1 day
$minTtl = 300;     // 5 minutes
$maxTtl = 604800;  // 1 week

function roomFolder(string $code, string $secret): string {
    return hash_hmac('sha256', $code, $secret);
}

function readMeta(string $sessionPath, int $defaultTtl): array {
    $metaPath = $sessionPath . '/meta.json';
    $now = time();
    $meta = [
        'created_at' => $now,
        'last_activity' => $now,
        'ttl_seconds' => $defaultTtl,
        'expires_at' => $now + $defaultTtl,
        'admin_hash' => null,
    ];

    if (is_file($metaPath)) {
        $decoded = json_decode((string)file_get_contents($metaPath), true);
        if (is_array($decoded)) {
            $meta['created_at'] = isset($decoded['created_at']) ? (int)$decoded['created_at'] : $now;
            $meta['last_activity'] = isset($decoded['last_activity']) ? (int)$decoded['last_activity'] : $now;
            $meta['ttl_seconds'] = isset($decoded['ttl_seconds']) ? (int)$decoded['ttl_seconds'] : $defaultTtl;
            $meta['expires_at'] = isset($decoded['expires_at'])
                ? (int)$decoded['expires_at']
                : ($meta['created_at'] + $meta['ttl_seconds']);
            $meta['admin_hash'] = isset($decoded['admin_hash']) && is_string($decoded['admin_hash']) && $decoded['admin_hash'] !== ''
                ? $decoded['admin_hash']
                : null;
        }
    }

    return $meta;
}

function writeMeta(string $sessionPath, array $meta): bool {
    return @file_put_contents($sessionPath . '/meta.json', json_encode($meta), LOCK_EX) !== false;
}

function touchRoom(string $sessionPath, int $defaultTtl): void {
    $meta = readMeta($sessionPath, $defaultTtl);
    $meta['last_activity'] = time();
    writeMeta($sessionPath, $meta);
}

function deleteRoomDir(string $storageDir, string $roomDir): bool {
    $realStorage = realpath($storageDir);
    $realRoom = realpath($roomDir);

    if (
        $realStorage === false ||
        $realRoom === false ||
        $realRoom === $realStorage ||
        strpos($realRoom, $realStorage . DIRECTORY_SEPARATOR) !== 0
    ) {
        return false;
    }

    $items = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($realRoom, RecursiveDirectoryIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );

    foreach ($items as $item) {
        $target = $item->getRealPath();
        if ($target === false) {
            return false;
        }
        if ($item->isDir()) {
            if (!@rmdir($target)) {
                return false;
            }
        } else {
            if (!@unlink($target)) {
                return false;
            }
        }
    }

    return @rmdir($realRoom);
}

function cleanupExpiredRooms(string $storageDir, int $defaultTtl): int {
    if (!is_dir($storageDir)) {
        return 0;
    }

    $deleted = 0;
    $now = time();

    foreach (scandir($storageDir) as $entry) {
        if ($entry === '.' || $entry === '..') {
            continue;
        }
        $roomPath = $storageDir . DIRECTORY_SEPARATOR . $entry;
        if (!is_dir($roomPath)) {
            continue;
        }

        $meta = readMeta($roomPath, $defaultTtl);
        $expiresAt = (int)$meta['expires_at'];

        if ($expiresAt > 0 && $now >= $expiresAt) {
            if (deleteRoomDir($storageDir, $roomPath)) {
                $deleted++;
            }
        }
    }

    return $deleted;
}

function parseRequestBody(): array {
    $contentType = $_SERVER['CONTENT_TYPE'] ?? '';
    if (stripos($contentType, 'application/json') !== false) {
        $decoded = json_decode((string)file_get_contents('php://input'), true);
        return is_array($decoded) ? $decoded : [];
    }
    return is_array($_POST) ? $_POST : [];
}

function verifyRoomAdminPassword(array $meta, string $plainPassword): bool {
    $hash = $meta['admin_hash'] ?? null;
    if (!is_string($hash) || $hash === '') {
        return true;
    }
    if ($plainPassword === '') {
        return false;
    }
    return password_verify($plainPassword, $hash);
}

$storageDir = __DIR__ . '/storage';
if (!is_dir($storageDir)) {
    mkdir($storageDir, 0755, true);
}

$action = $_GET['action'] ?? '';
$code = preg_replace('/[^A-Z0-9]/', '', strtoupper($_GET['code'] ?? ''));

# GET create - without admin password or TTL
# POST create - admin password and TTL
if ($action === 'create') {
    cleanupExpiredRooms($storageDir, $defaultTtl);

    $body = parseRequestBody();
    $rawSeconds = $body['ttl_seconds'] ?? $_POST['ttl_seconds'] ?? $_GET['ttl_seconds'] ?? null;
    if ($rawSeconds === null) {
        $rawHours = $body['hours'] ?? $_POST['hours'] ?? $_GET['hours'] ?? null;
        if ($rawHours !== null && is_numeric($rawHours)) {
            $rawSeconds = (float)$rawHours * 3600;
        }
    }

    $ttlSeconds = is_numeric($rawSeconds) ? (int)$rawSeconds : $defaultTtl;
    if ($ttlSeconds < $minTtl) {
        $ttlSeconds = $minTtl;
    } elseif ($ttlSeconds > $maxTtl) {
        $ttlSeconds = $maxTtl;
    }

    $rawPassword = (string)($body['admin_password'] ?? $body['password'] ?? $_POST['admin_password'] ?? $_POST['password'] ?? $_GET['admin_password'] ?? $_GET['password'] ?? '');
    $adminHash = $rawPassword !== '' ? password_hash($rawPassword, PASSWORD_DEFAULT) : null;

    do {
        $code = '';
        for ($i = 0; $i < 5; $i++) {
            $code .= $alphabet[random_int(0, strlen($alphabet) - 1)];
        }
        $folder = roomFolder($code, $roomSecret);
        $sessionPath = $storageDir . '/' . $folder;
    } while (is_dir($sessionPath));

    if (!mkdir($sessionPath, 0755, true)) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Could not create a folder']);
        exit;
    }

    $templatePath = __DIR__ . '/room_template.html';
    $targetHtml = $sessionPath . '/index.html';

    if (!is_file($templatePath) || !copy($templatePath, $targetHtml)) {
        @rmdir($sessionPath);
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Could not copy room template']);
        exit;
    }

    $now = time();
    $meta = [
        'created_at' => $now,
        'last_activity' => $now,
        'ttl_seconds' => $ttlSeconds,
        'expires_at' => $now + $ttlSeconds,
        'admin_hash' => $adminHash,
    ];

    if (!writeMeta($sessionPath, $meta)) {
        deleteRoomDir($storageDir, $sessionPath);
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Could not write room metadata']);
        exit;
    }

    echo json_encode([
        'ok' => true,
        'code' => $code,
        'folder' => $folder,
        'expires_at' => $meta['expires_at'],
        'has_admin_password' => $adminHash !== null,
    ]);
    exit;
}

$folder = $code !== '' ? roomFolder($code, $roomSecret) : '';
$sessionPath = $folder !== '' ? $storageDir . '/' . $folder : '';

if ($code === '' || $folder === '' || !is_dir($sessionPath)) {
    http_response_code(404);
    echo json_encode(['ok' => false, 'error' => 'Session does not exist']);
    exit;
}

$currentMeta = readMeta($sessionPath, $defaultTtl);
if ((int)$currentMeta['expires_at'] > 0 && time() >= (int)$currentMeta['expires_at']) {
    deleteRoomDir($storageDir, $sessionPath);
    http_response_code(410);
    echo json_encode(['ok' => false, 'error' => 'Session expired']);
    exit;
}

# GET check
if ($action === 'check') {
    touchRoom($sessionPath, $defaultTtl);
    $now = time();
    echo json_encode([
        'ok' => true,
        'code' => $code,
        'folder' => $folder,
        'expires_at' => $currentMeta['expires_at'],
        'remaining_seconds' => max(0, (int)$currentMeta['expires_at'] - $now),
        'has_admin_password' => $currentMeta['admin_hash'] !== null,
    ]);
    exit;
}

# GET list
if ($action === 'list') {
    if (random_int(1, 20) === 1) {
        cleanupExpiredRooms($storageDir, $defaultTtl);
        if (!is_dir($sessionPath)) {
            http_response_code(410);
            echo json_encode(['ok' => false, 'error' => 'Session expired']);
            exit;
        }
    }

    touchRoom($sessionPath, $defaultTtl);
    $now = time();

    $files = [];
    foreach (scandir($sessionPath) as $item) {
        if ($item === '.' || $item === '..') continue;
        if ($item === 'index.html' || $item === 'meta.json') continue;
        $fullPath = $sessionPath . '/' . $item;
        if (is_file($fullPath)) {
            $files[] = [
                'name' => $item,
                'size' => filesize($fullPath),
                'modified' => filemtime($fullPath),
            ];
        }
    }

    echo json_encode([
        'ok' => true,
        'code' => $code,
        'expires_at' => $currentMeta['expires_at'],
        'remaining_seconds' => max(0, (int)$currentMeta['expires_at'] - $now),
        'has_admin_password' => $currentMeta['admin_hash'] !== null,
        'files' => $files,
    ]);
    exit;
}

# POST upload
if ($action === 'upload') {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST' || empty($_FILES['file'])) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'No file has been uploaded']);
        exit;
    }

    if ($_FILES['file']['error'] !== UPLOAD_ERR_OK) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Upload error: ' . $_FILES['file']['error']]);
        exit;
    }

    $uploadedSize = $_FILES['file']['size'] ?? 0;

    if ($uploadedSize <= 0) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'File is empty']);
        exit;
    }

    if ($uploadedSize > $maxBytes) {
        $sizeMb = round($uploadedSize / 1024 / 1024, 1);
        http_response_code(413);
        echo json_encode(['ok' => false, 'error' => "File is too big ({$sizeMb} MB), limit is {$limitMb} MB"]);
        exit;
    }

    $origName = basename($_FILES['file']['name']);
    $safeName = preg_replace('/[^a-zA-Z0-9._-]/', '_', $origName);
    if ($safeName === '' || $safeName[0] === '.') {
        $safeName = 'file_' . time();
    }

    $pathInfo = pathinfo($safeName);
    $baseName = $pathInfo['filename'];
    $ext = isset($pathInfo['extension']) && $pathInfo['extension'] !== '' ? '.' . $pathInfo['extension'] : '';

    $finalName = $safeName;
    $counter = 1;
    while (file_exists($sessionPath . '/' . $finalName)) {
        $finalName = $baseName . '_' . $counter . $ext;
        $counter++;
    }

    $targetPath = $sessionPath . '/' . $finalName;
    if (!move_uploaded_file($_FILES['file']['tmp_name'], $targetPath)) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Could not upload the file']);
        exit;
    }

    touchRoom($sessionPath, $defaultTtl);

    $renamed = ($finalName !== $safeName);

    $response = [
        'ok' => true,
        'file' => $finalName,
        'renamed' => $renamed,
        'size' => filesize($targetPath),
    ];

    if ($renamed) {
        $response['original_file'] = $safeName;
        $response['notice'] = "File with this name already existed, your file was renamed to {$finalName}";
    }

    echo json_encode($response);
    exit;
}

# GET download
if ($action === 'download') {
    $fileName = basename($_GET['file'] ?? '');
    if ($fileName === '' || $fileName === '.' || $fileName === '..') {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Invalid file name']);
        exit;
    }

    $realBase = realpath($sessionPath);
    $fullPath = realpath($sessionPath . '/' . $fileName);
    if ($realBase === false || $fullPath === false || strpos($fullPath, $realBase . DIRECTORY_SEPARATOR) !== 0 || !is_file($fullPath)) {
        http_response_code(404);
        echo json_encode(['ok' => false, 'error' => 'File not found']);
        exit;
    }

    touchRoom($sessionPath, $defaultTtl);

    header('Content-Type: application/octet-stream');
    header('Content-Disposition: attachment; filename="' . rawurlencode($fileName) . '"');
    header('Content-Length: ' . filesize($fullPath));
    header('X-Content-Type-Options: nosniff');

    readfile($fullPath);
    exit;
}

# POST delete
if ($action === 'delete') {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code(405);
        echo json_encode(['ok' => false, 'error' => 'Method not allowed']);
        exit;
    }

    $input = parseRequestBody();
    $rawFile = isset($input['file']) ? (string)$input['file'] : ($_POST['file'] ?? $_GET['file'] ?? '');
    $fileName = basename($rawFile);

    if ($fileName === '' || $fileName === '.' || $fileName === '..') {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Invalid file name']);
        exit;
    }

    $realBase = realpath($sessionPath);
    $fullPath = realpath($sessionPath . '/' . $fileName);

    if ($realBase === false || $fullPath === false || strpos($fullPath, $realBase . DIRECTORY_SEPARATOR) !== 0 || !is_file($fullPath)) {
        http_response_code(404);
        echo json_encode(['ok' => false, 'error' => 'File not found']);
        exit;
    }

    if (!unlink($fullPath)) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Could not delete the file']);
        exit;
    }

    touchRoom($sessionPath, $defaultTtl);
    echo json_encode(['ok' => true, 'deleted' => $fileName]);
    exit;
}

# POST extend_room
if ($action === 'extend_room') {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code(405);
        echo json_encode(['ok' => false, 'error' => 'Method not allowed']);
        exit;
    }

    $input = parseRequestBody();
    $password = (string)($input['password'] ?? $_POST['password'] ?? '');

    if (!verifyRoomAdminPassword($currentMeta, $password)) {
        http_response_code(403);
        echo json_encode(['ok' => false, 'error' => 'Invalid admin password']);
        exit;
    }

    $addSeconds = isset($input['add_seconds']) && is_numeric($input['add_seconds'])
        ? (int)$input['add_seconds']
        : (isset($input['hours']) && is_numeric($input['hours'])
            ? (int)round((float)$input['hours'] * 3600)
            : $defaultTtl);

    if ($addSeconds < $minTtl) {
        $addSeconds = $minTtl;
    } elseif ($addSeconds > $maxTtl) {
        $addSeconds = $maxTtl;
    }

    $now = time();
    $baseTime = max($now, (int)$currentMeta['expires_at']);
    $newExpiry = $baseTime + $addSeconds;

    $currentMeta['last_activity'] = $now;
    $currentMeta['expires_at'] = $newExpiry;

    if (!writeMeta($sessionPath, $currentMeta)) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Could not update room expiration']);
        exit;
    }

    echo json_encode([
        'ok' => true,
        'code' => $code,
        'expires_at' => $newExpiry,
        'remaining_seconds' => max(0, $newExpiry - $now),
    ]);
    exit;
}

# POST delete_room
if ($action === 'delete_room') {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code(405);
        echo json_encode(['ok' => false, 'error' => 'Method not allowed']);
        exit;
    }

    $input = parseRequestBody();
    $password = (string)($input['password'] ?? $_POST['password'] ?? '');

    if (!verifyRoomAdminPassword($currentMeta, $password)) {
        http_response_code(403);
        echo json_encode(['ok' => false, 'error' => 'Invalid admin password']);
        exit;
    }

    if (!deleteRoomDir($storageDir, $sessionPath)) {
        http_response_code(500);
        echo json_encode(['ok' => false, 'error' => 'Could not delete room']);
        exit;
    }

    echo json_encode(['ok' => true, 'deleted_room' => $code]);
    exit;
}

# unknown action
http_response_code(400);
echo json_encode(['ok' => false, 'error' => 'Unknown action']);