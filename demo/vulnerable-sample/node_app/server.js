// Intentionally vulnerable Express app used to test the scanner. Do not run.
const express = require('express');
const mysql = require('mysql');
const { exec } = require('child_process');

const app = express();
const db = mysql.createConnection({ host: 'localhost', user: 'root', password: 'root', database: 'shop' });

app.get('/search', (req, res) => {
  const q = req.query.q;
  // Reflected XSS
  res.send('<p>Results for ' + q + '</p>');
});

app.get('/product', (req, res) => {
  // SQL injection
  db.query("SELECT * FROM products WHERE id = " + req.query.id, (err, rows) => {
    res.json(rows);
  });
});

app.get('/calc', (req, res) => {
  // Code injection
  res.send(String(eval(req.query.expr)));
});

app.get('/go', (req, res) => {
  // Open redirect
  res.redirect(req.query.url);
});

app.get('/files', (req, res) => {
  // Command injection
  exec('ls ' + req.query.dir, (err, out) => res.send(out));
});

app.listen(3000);
