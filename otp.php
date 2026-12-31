<?php
header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');

$isAjax = isset($_SERVER['HTTP_X_REQUESTED_WITH'])
    && strtolower($_SERVER['HTTP_X_REQUESTED_WITH']) === 'xmlhttprequest';

$allowHosts = ['simcell.store', 'www.simcell.store'];
$refererHost = parse_url($_SERVER['HTTP_REFERER'] ?? '', PHP_URL_HOST);
$isValidReferer = in_array($refererHost, $allowHosts);

$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
$isValidOrigin = empty($origin) || in_array(parse_url($origin, PHP_URL_HOST), $allowHosts);

if (!$isAjax || !$isValidReferer || !$isValidOrigin) {
    http_response_code(403);
    exit(json_encode(['status' => 'error', 'message' => 'Access denied']));
}

$token = bin2hex(random_bytes(32));

setcookie('form_token', $token, [
    'expires'  => time() + 1800,
    'path'     => '/',
    'secure'   => true,
    'httponly' => true,
    'samesite' => 'Lax',
]);

echo json_encode([
    'status'              => 'success',
    'form_token'          => $token,
    'website_check_field' => '',
]);
exit;
