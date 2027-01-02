<?php
header("Content-Type: application/json");

$secret = getenv("INTERNAL_RELAY_SECRET") ?: "dev-relay-secret";
$rawBody = file_get_contents("php://input") ?: "";
$sigHeader = $_SERVER["HTTP_X_EIMS_SIGNATURE"] ?? "";
$expectedSig = hash_hmac("sha256", $rawBody, $secret);

if (!hash_equals($expectedSig, $sigHeader)) {
    http_response_code(401);
    echo json_encode(["ok" => false, "error" => "Invalid relay signature"]);
    exit;
}

$data = json_decode($rawBody, true);
if (!is_array($data) || empty($data["to_email"])) {
    http_response_code(400);
    echo json_encode(["ok" => false, "error" => "Invalid payload"]);
    exit;
}

$type = $data["type"] ?? "auth_event";
$to = filter_var($data["to_email"], FILTER_SANITIZE_EMAIL);
$from = getenv("MAIL_FROM") ?: "EIMS <onboarding@resend.dev>";

if ($type === "email_verification") {
    $subject = "Verify Your EIMS Email Address";
    $otp = $data["otp_code"] ?? "";
    $body = "Your EIMS email verification code is: {$otp}\n\nThis code expires in 15 minutes.";
} elseif ($type === "password_reset") {
    $subject = "EIMS Password Reset (Valid 30 Minutes)";
    $url = $data["reset_url"] ?? "";
    $body = "Use this single-use link within 30 minutes to reset your EIMS password:\n\n{$url}\n\nYou will still need your authenticator code.";
} elseif ($type === "account_invite") {
    $subject = "Activate Your EIMS Account";
    $url = $data["activate_url"] ?? "";
    $body = "Your EIMS account has been created. Activate it here:\n\n{$url}";
} else {
    $subject = "EIMS Security Notification";
    $body = json_encode($data);
}

$apiKey = getenv("RESEND_API_KEY") ?: "";
if ($apiKey === "") {
    error_log("[EIMS PHP RELAY] RESEND_API_KEY is not set");
    http_response_code(500);
    echo json_encode(["ok" => false, "error" => "Email service not configured"]);
    exit;
}

$payload = json_encode([
    "from" => $from,
    "to" => [$to],
    "subject" => $subject,
    "text" => $body,
]);

$ch = curl_init("https://api.resend.com/emails");
curl_setopt($ch, CURLOPT_POST, true);
curl_setopt($ch, CURLOPT_POSTFIELDS, $payload);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt($ch, CURLOPT_HTTPHEADER, [
    "Authorization: Bearer {$apiKey}",
    "Content-Type: application/json",
]);
curl_setopt($ch, CURLOPT_TIMEOUT, 10);

$response = curl_exec($ch);
$httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
$curlError = curl_error($ch);
curl_close($ch);

$sent = ($httpCode >= 200 && $httpCode < 300);

error_log("[EIMS PHP RELAY] type={$type} to={$to} http={$httpCode} sent=" . ($sent ? "1" : "0") . " resp=" . $response . " err=" . $curlError);

echo json_encode([
    "ok" => $sent,
    "relay" => "resend",
    "type" => $type,
    "mail_sent" => $sent,
    "http_code" => $httpCode,
    "resend_response" => json_decode($response, true),
]);