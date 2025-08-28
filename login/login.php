<?php
// /core/login/login.php
require_once __DIR__ . '/../connections.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
  header('Location: SignUp.php#login'); 
  exit;
}

$username = trim($_POST['username'] ?? '');
$password = (string)($_POST['password'] ?? '');

if ($username === '' || $password === '') {
  $_SESSION['flash'] = ['type'=>'error','msg'=>'Username and password are required.'];
  header('Location: SignUp.php#login'); 
  exit;
}

$stmt = $connections->prepare("SELECT id, username, password_hash FROM users WHERE username = ? LIMIT 1");
$stmt->bind_param('s', $username);
$stmt->execute();
$res  = $stmt->get_result();
$user = $res->fetch_assoc();

if ($user && password_verify($password, $user['password_hash'])) {
  $_SESSION['user_id']  = $user['id'];
  $_SESSION['username'] = $user['username'];
  header('Location: ../dashboard.php');   // /core/dashboard.php
  exit;
} else {
  $_SESSION['flash'] = ['type'=>'error','msg'=>'Invalid credentials.'];
  header('Location: SignUp.php#login'); 
  exit;
}
