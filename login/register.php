<?php
require_once __DIR__ . '/../connections.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
  header('Location: SignUp.php#register'); exit;
}

$username = trim($_POST['username'] ?? '');
$email    = trim($_POST['email'] ?? '');
$password = (string)($_POST['password'] ?? '');

if ($username === '' || $email === '' || $password === '') {
  $_SESSION['flash'] = ['type'=>'error','msg'=>'All fields are required.'];
  header('Location: SignUp.php#register'); exit;
}
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
  $_SESSION['flash'] = ['type'=>'error','msg'=>'Invalid email address.'];
  header('Location: SignUp.php#register'); exit;
}

// Check duplicate
$stmt = $connections->prepare("SELECT id FROM users WHERE username = ? OR email = ? LIMIT 1");
$stmt->bind_param('ss', $username, $email);
$stmt->execute();
$stmt->store_result();
if ($stmt->num_rows > 0) {
  $stmt->close();
  $_SESSION['flash'] = ['type'=>'error','msg'=>'Username or email already taken.'];
  header('Location: SignUp.php#register'); exit;
}
$stmt->close();

// Insert
$hash = password_hash($password, PASSWORD_DEFAULT);
$ins = $connections->prepare("INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)");
$ins->bind_param('sss', $username, $email, $hash);
$ins->execute();
$ins->close();

$_SESSION['flash'] = ['type'=>'success','msg'=>'Registration successful. You can log in now.'];
header('Location: SignUp.php#login'); exit;
