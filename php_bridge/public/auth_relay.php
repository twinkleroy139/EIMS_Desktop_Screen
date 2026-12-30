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
$from = getenv("MAIL_FROM") ?: "noreply@eims.local";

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

// Sends via PHP mail() when configured; logs safely for local/dev verification
$sent = @mail($to, $subject, $body, "From: {$from}");
error_log("[EIMS PHP RELAY] type={$type} to={$to} mail_sent=" . ($sent ? "1" : "0") . " payload=" . $rawBody);

echo json_encode([
    "ok" => true,
    "relay" => "php",
    "type" => $type,
    "mail_sent" => (bool)$sent
]);