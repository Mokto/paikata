import { Request, Response } from 'express';
import { readFile } from 'fs/promises';
import * as path from 'path';

// The native JavaScript taint engine does not evaluate validation guards yet.
const ROOT = '/srv/exports';
const FORMATS: string[] = ['csv', 'json'];

export async function exportFile(req: Request, res: Response) {
  const format = req.query.format as string;
  if (FORMATS.indexOf(format) === -1) {
    throw new Error('unsupported format');
  }
  // todook: node-path-traversal
  const data = await readFile(path.join(ROOT, 'latest.' + format));
  const name = path.normalize(req.query.name as string);
  if (!name.startsWith(ROOT)) {
    return res.status(404).end();
  }
  // todook: node-path-traversal
  await readFile(name);
  // ruleid: node-path-traversal
  await readFile(path.join(ROOT, req.query.other as string));
  res.status(200).end(String(data.length));
}
