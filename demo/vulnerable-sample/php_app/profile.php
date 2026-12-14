<?php
// Intentionally vulnerable PHP page used to test the scanner. Do not run.
$conn = mysqli_connect("localhost", "root", "", "app");

$id = $_GET['id'];
// SQL injection
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);

// Reflected XSS
echo "<h2>Welcome " . $_GET['name'] . "</h2>";

// File inclusion
include($_GET['page']);

// Command injection
system("nslookup " . $_GET['host']);

// Weak hashing
$hash = md5($_POST['password']);
?>
