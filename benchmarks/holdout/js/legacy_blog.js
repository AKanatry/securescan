// Holdout (JavaScript): a 2015-style CommonJS Express blog: var, callbacks, mysql, string concatenation.
var express = require('express');
var mysql = require('mysql');
var fs = require('fs');
var cp = require('child_process');
var path = require('path');
var crypto = require('crypto');
var request = require('request');

var app = express();
var pool = mysql.createPool({ host: 'localhost', user: 'blog', password: process.env.DB_PASSWORD, database: 'blog' });
var PAGES = { home: '/', docs: '/docs', about: '/about' };
var SORTABLE = ['created', 'title', 'author'];

app.get('/post/:id', function (req, res) {
  pool.query('SELECT * FROM posts WHERE id = ' + req.params.id, function (err, rows) { // VULN: SS001
    if (err) return res.status(500).end();
    res.json(rows[0]);
  });
});

app.get('/post/:id/safe', function (req, res) {
  pool.query('SELECT * FROM posts WHERE id = ?', [req.params.id], function (err, rows) {
    res.json(rows[0]);
  });
});

app.get('/search', function (req, res) {
  var term = req.query.q;
  var sql = "SELECT * FROM posts WHERE title LIKE '%" + term + "%'";
  pool.query(sql, function (err, rows) { // VULN: SS001
    res.json(rows);
  });
});

app.get('/list', function (req, res) {
  var order = SORTABLE.indexOf(req.query.sort) >= 0 ? req.query.sort : 'created';
  pool.query('SELECT * FROM posts ORDER BY ' + order, function (err, rows) {
    res.json(rows);
  });
});

app.get('/escaped', function (req, res) {
  pool.query('SELECT * FROM posts WHERE author = ' + pool.escape(req.query.author), function (err, rows) {
    res.json(rows);
  });
});

app.get('/attachment', function (req, res) {
  var file = path.join(__dirname, 'files', req.query.name);
  res.sendFile(file); // VULN: SS004
});

app.get('/attachment-safe', function (req, res) {
  var name = path.basename(req.query.name);
  res.sendFile(path.join(__dirname, 'files', name));
});

app.get('/export', function (req, res) {
  fs.readFile('./exports/' + req.query.file, 'utf8', function (err, text) { // VULN: SS004
    res.send(text);
  });
});

app.post('/thumbnail', function (req, res) {
  cp.exec('convert ' + req.body.src + ' -resize 64x64 out.png', function () { // VULN: SS002
    res.sendStatus(200);
  });
});

app.post('/thumbnail-args', function (req, res) {
  cp.execFile('convert', [req.body.src, '-resize', '64x64', 'out.png'], function () {
    res.sendStatus(200);
  });
});

app.get('/calc', function (req, res) {
  var result = eval('(' + req.query.expr + ')'); // VULN: SS003
  res.json({ result: result });
});

app.get('/go', function (req, res) {
  res.redirect(PAGES[req.query.page] || '/');
});

app.get('/out', function (req, res) {
  res.redirect(req.query.url); // VULN: SS009
});

app.get('/proxy', function (req, res) {
  request(req.query.target, function (err, response, body) { // VULN: SS005
    res.send(body);
  });
});

app.get('/hello', function (req, res) {
  res.send('<h1>Hello ' + req.query.name + '</h1>'); // VULN: SS006
});

app.get('/hello-json', function (req, res) {
  res.json({ greeting: 'Hello ' + req.query.name });
});

app.post('/login', function (req, res) {
  var digest = crypto.createHash('md5').update(req.body.password).digest('hex'); // VULN: SS020
  pool.query('SELECT id FROM users WHERE name = ? AND pw = ?', [req.body.user, digest], function (err, rows) {
    res.json({ ok: rows.length === 1 });
  });
});

module.exports = app;
