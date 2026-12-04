import { cp, mkdir } from 'node:fs/promises';

const output = new URL('../dist/', import.meta.url);
await mkdir(output, { recursive: true });
for (const path of ['index.html', 'styles.css', 'main.js', 'crypto.js', 'admin-entry.js', 'admin.css', 'assets']) {
  await cp(new URL(`../${path}`, import.meta.url), new URL(path, output), { recursive: true });
}
