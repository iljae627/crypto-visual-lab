import { cp, mkdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const output = new URL('../dist/', import.meta.url);
await mkdir(output, { recursive: true });
for (const path of ['index.html', 'course.css', 'admin-entry.js', 'admin.css']) {
  await cp(new URL(`../${path}`, import.meta.url), new URL(path, output), { recursive: true });
}
await cp(new URL('../index.html', import.meta.url), new URL('course.html', output));
await build({
  entryPoints: [fileURLToPath(new URL('../curriculum/app.js', import.meta.url))],
  outfile: fileURLToPath(new URL('course.js', output)),
  bundle: true, minify: true, format: 'esm', platform: 'browser', target: 'es2022', legalComments: 'inline',
});
