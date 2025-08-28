<?php
require_once __DIR__ . '/connections.php';
if (empty($_SESSION['user_id'])) { header('Location: /core/login/SignUp.php#login'); exit; }

$userId = (int)$_SESSION['user_id'];
// fetch current user
$stmt = $connections->prepare("SELECT username, email, full_name, avatar_path, password_hash FROM users WHERE id = ? LIMIT 1");
$stmt->bind_param('i', $userId);
$stmt->execute();
$user = $stmt->get_result()->fetch_assoc();
$stmt->close();

$errors = [];
$success = null;

function esc($s){ return htmlspecialchars($s ?? '', ENT_QUOTES, 'UTF-8'); }

// handle POST (update)
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  $full_name = trim($_POST['full_name'] ?? '');
  $username  = trim($_POST['username'] ?? '');
  $email     = trim($_POST['email'] ?? '');
  $current_password = (string)($_POST['current_password'] ?? '');
  $new_password     = (string)($_POST['new_password'] ?? '');
  $confirm_password = (string)($_POST['confirm_password'] ?? '');

  if ($username === '' || $email === '') { $errors[] = 'Username and Email are required.'; }
  if (!filter_var($email, FILTER_VALIDATE_EMAIL)) { $errors[] = 'Invalid email address.'; }

  // check duplicates (exclude self)
  if (!$errors) {
    $du = $connections->prepare("SELECT id FROM users WHERE (username = ? OR email = ?) AND id <> ? LIMIT 1");
    $du->bind_param('ssi', $username, $email, $userId);
    $du->execute(); $du->store_result();
    if ($du->num_rows > 0) { $errors[] = 'Username or email already in use.'; }
    $du->close();
  }

  // change password if provided
  $setPassword = false;
  $newHash = null;
  if ($new_password !== '' || $confirm_password !== '') {
    if ($new_password !== $confirm_password) { $errors[] = 'New password & confirmation do not match.'; }
    // require current password to change
    if (!password_verify($current_password, $user['password_hash'])) { $errors[] = 'Current password is incorrect.'; }
    if (!$errors) {
      $newHash = password_hash($new_password, PASSWORD_DEFAULT);
      $setPassword = true;
    }
  }

  // handle avatar upload (optional)
  $avatarPath = $user['avatar_path'];
  if (isset($_FILES['avatar']) && $_FILES['avatar']['error'] === UPLOAD_ERR_OK) {
    $allowed = ['jpg','jpeg','png','gif','webp'];
    $maxSize = 2 * 1024 * 1024; // 2MB
    $tmp  = $_FILES['avatar']['tmp_name'];
    $name = $_FILES['avatar']['name'];
    $size = $_FILES['avatar']['size'];
    $ext  = strtolower(pathinfo($name, PATHINFO_EXTENSION));

    if (!in_array($ext, $allowed)) { $errors[] = 'Avatar must be an image (jpg, png, gif, webp).'; }
    if ($size > $maxSize) { $errors[] = 'Avatar too large (max 2MB).'; }

    if (!$errors) {
      $uploadDir = __DIR__ . '/uploads/avatars';
      if (!is_dir($uploadDir)) { @mkdir($uploadDir, 0775, true); }
      $fileName  = $userId . '_' . time() . '.' . $ext;
      $destAbs   = $uploadDir . '/' . $fileName;
      $destRel   = '/core/uploads/avatars/' . $fileName; // for src in HTML
      if (!move_uploaded_file($tmp, $destAbs)) {
        $errors[] = 'Failed to save uploaded file.';
      } else {
        $avatarPath = $destRel;
      }
    }
  }

  if (!$errors) {
    if ($setPassword) {
      $up = $connections->prepare("UPDATE users SET full_name=?, username=?, email=?, avatar_path=?, password_hash=? WHERE id=?");
      $up->bind_param('sssssi', $full_name, $username, $email, $avatarPath, $newHash, $userId);
    } else {
      $up = $connections->prepare("UPDATE users SET full_name=?, username=?, email=?, avatar_path=? WHERE id=?");
      $up->bind_param('ssssi', $full_name, $username, $email, $avatarPath, $userId);
    }
    $up->execute(); $up->close();

    // refresh $_SESSION username if changed
    $_SESSION['username'] = $username;
    $success = 'Profile updated successfully.';
    // re-fetch for fresh display
    $stmt = $connections->prepare("SELECT username, email, full_name, avatar_path, password_hash FROM users WHERE id = ? LIMIT 1");
    $stmt->bind_param('i', $userId);
    $stmt->execute();
    $user = $stmt->get_result()->fetch_assoc();
    $stmt->close();
  }
}

$initial = strtoupper(substr($user['username'] ?? 'U', 0, 1));
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Profile</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-50 text-slate-800">
  <div class="max-w-3xl mx-auto p-6">
    <div class="flex items-center justify-between mb-6">
      <h1 class="text-2xl font-bold">My Profile</h1>
      <a href="/core/dashboard.php" class="text-sm text-blue-600 hover:underline">← Back to Dashboard</a>
    </div>

    <?php if ($success): ?>
      <div class="mb-4 p-3 rounded border border-green-300 bg-green-50 text-green-700"><?php echo esc($success); ?></div>
    <?php endif; ?>
    <?php if ($errors): ?>
      <div class="mb-4 p-3 rounded border border-red-300 bg-red-50 text-red-700">
        <?php foreach ($errors as $e) echo '<div>• '.esc($e).'</div>'; ?>
      </div>
    <?php endif; ?>

    <form class="grid grid-cols-1 gap-6 bg-white p-6 rounded-xl border border-slate-200 shadow" method="POST" enctype="multipart/form-data">
      <div class="flex items-center space-x-4">
        <div class="w-16 h-16 rounded-lg bg-orange-500 text-white flex items-center justify-center text-2xl font-bold overflow-hidden">
          <?php if (!empty($user['avatar_path'])): ?>
            <img src="<?php echo esc($user['avatar_path']); ?>" alt="Avatar" class="w-16 h-16 object-cover">
          <?php else: ?>
            <?php echo esc($initial); ?>
          <?php endif; ?>
        </div>
        <div>
          <label class="block text-sm text-slate-600">Change avatar</label>
          <input type="file" name="avatar" accept=".jpg,.jpeg,.png,.gif,.webp" class="mt-1 block text-sm">
          <p class="text-xs text-slate-500 mt-1">Max 2MB. JPG/PNG/GIF/WEBP.</p>
        </div>
      </div>

      <div>
        <label class="block text-sm font-medium mb-1">Full name</label>
        <input type="text" name="full_name" value="<?php echo esc($user['full_name']); ?>" class="w-full border border-slate-300 rounded-lg px-3 py-2" />
      </div>

      <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div>
          <label class="block text-sm font-medium mb-1">Username</label>
          <input type="text" name="username" required value="<?php echo esc($user['username']); ?>" class="w-full border border-slate-300 rounded-lg px-3 py-2" />
        </div>
        <div>
          <label class="block text-sm font-medium mb-1">Email</label>
          <input type="email" name="email" required value="<?php echo esc($user['email']); ?>" class="w-full border border-slate-300 rounded-lg px-3 py-2" />
        </div>
      </div>

      <div class="border-t pt-4">
        <h2 class="text-lg font-semibold mb-2">Change Password</h2>
        <p class="text-xs text-slate-500 mb-3">Leave blank if you don’t want to change your password.</p>
        <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label class="block text-sm font-medium mb-1">Current password</label>
            <input type="password" name="current_password" class="w-full border border-slate-300 rounded-lg px-3 py-2" />
          </div>
          <div>
            <label class="block text-sm font-medium mb-1">New password</label>
            <input type="password" name="new_password" class="w-full border border-slate-300 rounded-lg px-3 py-2" />
          </div>
          <div>
            <label class="block text-sm font-medium mb-1">Confirm new password</label>
            <input type="password" name="confirm_password" class="w-full border border-slate-300 rounded-lg px-3 py-2" />
          </div>
        </div>
      </div>

      <div class="flex justify-end">
        <button type="submit" class="px-5 py-2 rounded-lg bg-slate-900 text-white font-semibold">Save changes</button>
      </div>
    </form>
  </div>
</body>
</html>
