<?php
require_once __DIR__ . '/../connections.php';
$_SESSION = [];
session_destroy();
header('Location: /core/login/SignUp.php#login');
exit;
