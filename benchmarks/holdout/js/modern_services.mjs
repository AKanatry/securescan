// Holdout (JavaScript): ES modules, Fastify and Koa, async/await, destructuring, optional chaining.
import Fastify from 'fastify';
import Koa from 'koa';
import Router from '@koa/router';
import { promises as fs } from 'node:fs';
import { execSync, spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import axios from 'axios';
import pg from 'pg';
import yaml from 'js-yaml';

const pool = new pg.Pool();
const fastify = Fastify({ logger: true });
const allowedHosts = new Set(['api.internal', 'cdn.internal']);

fastify.get('/users/:id', async (request, reply) => {
  const { id } = request.params;
  const { rows } = await pool.query(`SELECT * FROM users WHERE id = ${id}`); // VULN: SS001
  return rows[0];
});

fastify.get('/users', async (request) => {
  const { rows } = await pool.query('SELECT * FROM users WHERE team = $1', [request.query.team]);
  return rows;
});

fastify.post('/render', async (request, reply) => {
  const { name } = request.body;
  reply.type('text/html').send(`<p>Welcome, ${name}</p>`); // VULN: SS006
});

fastify.get('/fetch', async (request) => {
  const { url } = request.query;
  const response = await axios.get(url); // VULN: SS005
  return response.data;
});

fastify.get('/fetch-allowed', async (request, reply) => {
  const target = new URL(request.query.url);
  if (!allowedHosts.has(target.hostname)) {
    return reply.code(400).send({ error: 'host not allowed' });
  }
  const response = await axios.get(target.toString());
  return response.data;
});

fastify.post('/import', async (request) => {
  const doc = yaml.load(request.body.yaml);
  return { keys: Object.keys(doc ?? {}) };
});

fastify.get('/log', async (request) => {
  const text = await fs.readFile(`/var/log/app/${request.query.name}.log`, 'utf8'); // VULN: SS004
  return { text };
});

const app = new Koa();
const router = new Router();

router.get('/ping', async (ctx) => {
  const out = execSync(`ping -c1 ${ctx.query.host}`); // VULN: SS002
  ctx.body = out.toString();
});

router.get('/ping-safe', async (ctx) => {
  const host = ctx.query.host;
  if (!/^[a-z0-9.-]+$/i.test(host)) {
    ctx.status = 400;
    return;
  }
  ctx.body = execSync(`ping -c1 ${host}`).toString();
});

router.post('/convert', async (ctx) => {
  const child = spawn('sh', ['-c', `convert ${ctx.request.body.file} out.png`]); // VULN: SS002
  ctx.body = { pid: child.pid };
});

router.get('/token', async (ctx) => {
  const token = createHash('sha1').update(String(Date.now())).digest('hex'); // VULN: SS020
  ctx.body = { token, nonce: randomBytes(16).toString('hex') };
});

router.get('/next', async (ctx) => {
  ctx.redirect(ctx.query.next); // VULN: SS009
});

app.use(router.routes());
export { fastify, app };
