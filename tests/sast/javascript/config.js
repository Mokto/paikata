const { Client } = require('pg');
const mongoose = require('mongoose');
const nodemailer = require('nodemailer');
const https = require('https');
const libxmljs = require('libxmljs');
const serialize = require('node-serialize');
const { BrowserWindow } = require('electron');

// ruleid: node-tls-options-unverified
const pg = new Client({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
// ok: node-tls-options-unverified
const pg2 = new Client({ ssl: { ca: process.env.DB_CA } });
// ruleid: node-tls-options-unverified
mongoose.connect(process.env.MONGO_URL, { tlsAllowInvalidCertificates: true });
// ruleid: node-tls-options-unverified
nodemailer.createTransport({ host: 'smtp.example.invalid', tls: { rejectUnauthorized: false } });
// ruleid: node-https-agent-tls
const agent = new https.Agent({ rejectUnauthorized: false });

function parse(xml) {
  // ruleid: node-xml-external-entities
  const doc = libxmljs.parseXml(xml, { noent: true });
  // ok: node-xml-external-entities
  const safe = libxmljs.parseXml(xml, { noent: false, nonet: true });
  return [doc, safe];
}

function restore(cookie) {
  // ruleid: node-unsafe-deserialization
  return serialize.unserialize(Buffer.from(cookie, 'base64').toString());
}

function restoreJson(cookie) {
  // ok: node-unsafe-deserialization
  return JSON.parse(Buffer.from(cookie, 'base64').toString());
}

function createWindow() {
  // ruleid: electron-insecure-webpreferences
  const unsafe = new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });
  // ok: electron-insecure-webpreferences
  const safe = new BrowserWindow({ webPreferences: { preload: 'preload.js', contextIsolation: true, sandbox: true } });
  return [unsafe, safe];
}

function login(user, password, token) {
  // ruleid: node-sensitive-logging
  console.log('login attempt', user.name, password);
  // ruleid: node-sensitive-logging
  logger.info(`issued token ${token}`);
  // ruleid: node-sensitive-logging
  console.debug('user', user.password);
  // ok: node-sensitive-logging
  console.log('password reset requested for', user.name);
  // ok: node-sensitive-logging
  logger.info('token issued', { userId: user.id });
}

module.exports = { pg, pg2, agent, parse, restore, restoreJson, createWindow, login };
