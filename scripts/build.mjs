import { cp, mkdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const output = new URL('../dist/', import.meta.url);
await mkdir(output, { recursive: true });
for (const path of ['index.html', 'course.html', 'course.css', 'styles.css', 'main.js', 'crypto.js', 'admin-entry.js', 'admin.css', 'assets']) {
  await cp(new URL(`../${path}`, import.meta.url), new URL(path, output), { recursive: true });
}
await build({
  entryPoints: [fileURLToPath(new URL('../curriculum/app.js', import.meta.url))],
  outfile: fileURLToPath(new URL('course.js', output)),
  bundle: true, minify: true, format: 'esm', platform: 'browser', target: 'es2022', legalComments: 'inline',
});
