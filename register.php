<?php
include 'config.php'; // มี $db_host, $db_user, $db_pass, $db_name

session_start();

// สร้าง CSRF token ครั้งแรก
if (empty($_SESSION['csrf_token'])) {
  $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$errors = [];
$success = "";

// เชื่อมต่อฐานข้อมูล
$mysqli = @new mysqli($db_host, $db_user, $db_pass, $db_name);
if ($mysqli->connect_errno) {
  die("Database connection failed: " . $mysqli->connect_error);
}
$mysqli->set_charset("utf8mb4");

// ฟังก์ชันป้องกัน XSS
function e($s) { return htmlspecialchars($s ?? "", ENT_QUOTES, "UTF-8"); }

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  // ตรวจสอบ token
  if (empty($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
    $errors[] = "CSRF token ไม่ถูกต้อง";
  }

  $username  = trim($_POST['username'] ?? "");
  $password  = $_POST['password'] ?? "";
  $email     = trim($_POST['email'] ?? "");
  $fullname  = trim($_POST['fullname'] ?? "");

  // ตรวจสอบข้อมูล
  if ($username === "" || !preg_match('/^[A-Za-z0-9_\.]{3,30}$/', $username)) {
    $errors[] = "Username ต้องมี 3–30 ตัว (a-z, A-Z, 0-9, _, .)";
  }
  if (strlen($password) < 8) {
    $errors[] = "รหัสผ่านต้องยาวอย่างน้อย 8 ตัวอักษร";
  }
  if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    $errors[] = "อีเมลไม่ถูกต้อง";
  }
  if ($fullname === "") {
    $errors[] = "กรุณากรอกชื่อ–นามสกุล";
  }

  // ตรวจ username/email ซ้ำ
  if (!$errors) {
    $check = $mysqli->prepare("SELECT id FROM users WHERE username=? OR email=? LIMIT 1");
    $check->bind_param("ss", $username, $email);
    $check->execute();
    $check->store_result();
    if ($check->num_rows > 0) $errors[] = "Username หรือ Email นี้ถูกใช้แล้ว";
    $check->close();
  }

  // ถ้าไม่มี error → บันทึกข้อมูล
  if (!$errors) {
    $hash = password_hash($password, PASSWORD_DEFAULT);
    $stmt = $mysqli->prepare("INSERT INTO users (username,email,password_hash,full_name) VALUES (?,?,?,?)");
    $stmt->bind_param("ssss", $username, $email, $hash, $fullname);
    if ($stmt->execute()) {
      $success = "สมัครสมาชิกสำเร็จ! 🎉";
      $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
      $username = $email = $fullname = "";
    } else {
      $errors[] = "ไม่สามารถบันทึกข้อมูลได้: " . e($mysqli->error);
    }
    $stmt->close();
  }
}
?>
<!doctype html>
<html lang="th">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>สมัครสมาชิก</title>
<style>
body{font-family:sans-serif;background:#f7f8fc;margin:0;}
.container{
  max-width:480px;margin:50px auto;background:#fff;border-radius:14px;
  padding:28px;box-shadow:0 8px 25px rgba(0,0,0,.08);
}
h1{text-align:center;color:#2563eb;margin-bottom:18px;}
.alert{padding:10px 12px;border-radius:10px;margin-bottom:10px;font-size:14px;}
.error{background:#fee2e2;color:#b91c1c;border:1px solid #fecaca;}
.success{background:#dcfce7;color:#166534;border:1px solid #bbf7d0;}
label{display:block;margin:8px 0 5px;}
input{
  width:100%;padding:10px;border-radius:10px;border:1px solid #ccc;font-size:14px;
}
button{
  width:100%;padding:12px;margin-top:14px;border:none;border-radius:10px;
  background:#3b82f6;color:#fff;font-weight:bold;cursor:pointer;
}
button:hover{background:#2563eb;}
</style>
</head>
<body>
<div class="container">
  <h1>สมัครสมาชิก</h1>

  <?php if ($errors): ?>
    <div class="alert error"><?php foreach($errors as $e) echo "<div>".e($e)."</div>"; ?></div>
  <?php endif; ?>

  <?php if ($success): ?>
    <div class="alert success"><?= e($success) ?></div>
  <?php endif; ?>

  <form method="post">
    <input type="hidden" name="csrf_token" value="<?= e($_SESSION['csrf_token']) ?>">

    <label>Username</label>
    <input type="text" name="username" value="<?= e($username ?? '') ?>" required>

    <label>Password</label>
    <input type="password" name="password" required>

    <label>Email</label>
    <input type="email" name="email" value="<?= e($email ?? '') ?>" required>

    <label>ชื่อ–นามสกุล</label>
    <input type="text" name="fullname" value="<?= e($fullname ?? '') ?>" required>

    <button type="submit">สมัครสมาชิก</button>
  </form>
</div>
</body>
</html>

