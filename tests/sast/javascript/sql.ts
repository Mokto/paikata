import { Request, Response } from 'express';
import { PrismaClient } from '@prisma/client';
import knex from 'knex';

const prisma = new PrismaClient();
const db = knex({ client: 'pg' });

export async function show(req: Request, res: Response) {
  const id = req.params.id;
  // ruleid: node-sql-injection
  const rows = await pool.query(`SELECT * FROM users WHERE id = ${id}`);
  // ok: node-sql-injection
  const safe = await pool.query('SELECT * FROM users WHERE id = $1', [id]);
  const sql = 'SELECT * FROM orders WHERE owner = \'' + req.query.owner + '\'';
  // ruleid: node-sql-injection
  await this.connection.query(sql);
  // ruleid: node-sql-injection
  await prisma.$queryRawUnsafe(`SELECT * FROM t WHERE name = '${req.body.name}'`);
  // ok: node-sql-injection
  await prisma.$queryRaw`SELECT * FROM t WHERE name = ${req.body.name}`;
  // ruleid: node-sql-injection
  await db('users').whereRaw(`name = '${req.query.name}'`);
  // ok: node-sql-injection
  await db('users').whereRaw('name = ?', [req.query.name]);
  // ruleid: node-sql-injection
  await dataSource.createQueryBuilder('u').where('u.email = \'' + req.body.email + '\'').getOne();
  // ok: node-sql-injection
  await dataSource.createQueryBuilder('u').where('u.email = :email', { email: req.body.email }).getOne();
  // ok: node-sql-injection
  await pool.query(`SELECT * FROM users LIMIT ${parseInt(req.query.limit as string, 10)}`);
  // ok: node-sql-injection
  await searchIndex.query(req.query.q);
  res.json({ rows, safe });
}

export function report(table: string) {
  // ok: node-sql-injection
  return pool.query(`SELECT count(*) FROM ${table}`);
}
