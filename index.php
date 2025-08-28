<?php
// light index: send users to the right place without needing DB
session_start();
if (!empty($_SESSION['user_id'])) {
  header('Location: /dashboard.php');
  exit;
}
header('Location: /login/SignUp.php');
exit;
