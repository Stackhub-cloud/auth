import { createHash, randomBytes } from 'node:crypto';
import { mkdir, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

export async function sessionFiles(directory) {
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const generation = randomBytes(32).toString('hex');
  const file = name => join(directory, name);
  async function atomic(name, value) {
    const temporary = file('.' + randomBytes(16).toString('hex'));
    await writeFile(temporary, value, { mode: 0o600, flag: 'wx' });
    await rename(temporary, file(name));
  }
  await atomic('generation', generation);
  const id = token => createHash('sha256').update(token).digest('hex');
  return {
    save(token, { identity: { issuer, subject }, expires }) {
      return atomic(id(token) + '.json', JSON.stringify({ generation, issuer, subject, expires }));
    },
    remove: hash => rm(file(hash + '.json'), { force: true }),
  };
}
