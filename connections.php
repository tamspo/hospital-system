<?php
if (session_status() !== PHP_SESSION_ACTIVE) { session_start(); }
date_default_timezone_set('Asia/Manila');

$is_local = false; // live server ito


$DB_HOST = 'localhost';
$DB_USER = 'core2_user';
$DB_PASS = '^0v0N!KiPGEPliY%';
$DB_NAME = 'core2_app';

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
try {
  $connections = new mysqli($DB_HOST, $DB_USER, $DB_PASS, $DB_NAME);
  $connections->set_charset('utf8mb4');
} catch (mysqli_sql_exception $e) {
  error_log('DB connection failed: ' . $e->getMessage());
  http_response_code(500);
  die('Service temporarily unavailable.');
}
