<?php
header('Content-Type: application/json; charset=utf-8');

$maxBytes = 20 * 1024 * 1024;
$limitMb = round($maxBytes / 1024 / 1024);
$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
$roomSecret = 'zmen-tento-tajny-klic-pred-nasazenim';

function roomFolder(string $code, string $secret): string {
    return hash_hmac('sha256', $code, $secret);
}

$storageDir = __DIR__ . '/storage';
if (!is_dir($storageDir)) {
    mkdir($storageDir, 0755, true);
}

$action = $_GET['action'] ?? '';
$code = preg_replace('/[^A-Z0-9]/', '', strtoupper($_GET['code'] ?? ''));

# GET create
if ($action === 'create') {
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

    echo json_encode(['ok' => true, 'code' => $code, 'folder' => $folder]);
    exit;
}

$folder = $code !== '' ? roomFolder($code, $roomSecret) : '';
$sessionPath = $folder !== '' ? $storageDir . '/' . $folder : '';

if ($code === '' || $folder === '' || !is_dir($sessionPath)) {
    http_response_code(404);
    echo json_encode(['ok' => false, 'error' => 'Session does not exist']);
    exit;
}

# GET check
if ($action === 'check') {
    echo json_encode(['ok' => true, 'code' => $code, 'folder' => $folder]);
    exit;
}

# GET list
if ($action === 'list') {
    $files = [];
    foreach (scandir($sessionPath) as $item) {
        if ($item === '.' || $item === '..') continue;
        $fullPath = $sessionPath . '/' . $item;
        if (is_file($fullPath) && $item !== 'index.html') {
            $files[] = [
                'name' => $item,
                'size' => filesize($fullPath),
                'modified' => filemtime($fullPath)
            ];
        }
    }

    echo json_encode(['ok' => true, 'code' => $code, 'files' => $files]);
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

    $renamed = ($finalName !== $safeName);

    $response = [
        'ok' => true,
        'file' => $finalName,
        'renamed' => $renamed,
        'size' => filesize($targetPath)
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
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok' => false, 'error' => 'Invalid file name']);
        exit;
    }

    $realBase = realpath($sessionPath);
    $fullPath = realpath($sessionPath . '/' . $fileName);
    if ($realBase === false || $fullPath === false || strpos($fullPath, $realBase . DIRECTORY_SEPARATOR) !== 0 || !is_file($fullPath)) {
        http_response_code(404);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok' => false, 'error' => 'File not found']);
        exit;
    }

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

    $input = json_decode(file_get_contents('php://input'), true);
    $rawFile = is_array($input) && isset($input['file']) ? (string)$input['file'] : ($_POST['file'] ?? $_GET['file'] ?? '');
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

    echo json_encode(['ok' => true, 'deleted' => $fileName]);
    exit;
}

# POST delete_room
if ($action === 'delete_room') {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code(405);
        echo json_encode(['ok' => false, 'error' => 'Method not allowed']);
        exit;
    }

    $realStorage = realpath($storageDir);
    $realSession = realpath($sessionPath);

    if ($realStorage === false || $realSession === false || $realSession === $realStorage || strpos($realSession, $realStorage . DIRECTORY_SEPARATOR) !== 0) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Invalid room path']);
        exit;
    }

    $items = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($realSession, RecursiveDirectoryIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );

    foreach ($items as $item) {
        $target = $item->getRealPath();
        if ($target === false) continue;

        if ($item->isDir()) {
            if (!@rmdir($target)) {
                http_response_code(500);
                echo json_encode(['ok' => false, 'error' => 'Could not remove subdirectory']);
                exit;
            }
        } else {
            if (!@unlink($target)) {
                http_response_code(500);
                echo json_encode(['ok' => false, 'error' => 'Could not delete file in room']);
                exit;
            }
        }
    }

    if (!@rmdir($realSession)) {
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