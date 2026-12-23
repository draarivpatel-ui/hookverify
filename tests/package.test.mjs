import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { existsSync, readFileSync, readdirSync } from 'node:fs';

const require = createRequire(import.meta.url);
const root = new URL('../', import.meta.url);
const read = (path) => readFileSync(new URL(path, root), 'utf8');
const pkg = JSON.parse(read('package.json'));
const providers = readdirSync(new URL('src/providers/', root)).map((file) => file.replace('.mjs', ''));

test('package: every provider loads by its package name with import and require', async () => {
  assert.equal(providers.length, 8);
  for (const name of providers) {
    const imported = await import(`${pkg.name}/providers/${name}`);
    const required = require(`${pkg.name}/providers/${name}`);
    assert.equal(typeof imported.default.verify, 'function');
    assert.equal(required.default, imported.default);
    assert.deepEqual(Object.keys(required).sort(), Object.keys(imported).sort());
  }
});

test('package: import and require each get types in their own module format', () => {
  for (const [subpath, entry] of Object.entries(pkg.exports)) {
    if (typeof entry === 'string') continue;
    for (const name of subpath.includes('*') ? providers : ['']) {
      for (const [condition, extension] of [['import', '.d.ts'], ['require', '.d.cts']]) {
        const types = entry[condition].types.replace('*', name);
        assert.ok(types.endsWith(extension), types);
        assert.ok(existsSync(new URL(types, root)), types);
        assert.ok(existsSync(new URL(entry[condition].default.replace('*', name), root)));
      }
    }
  }
});

test('package: the CommonJS types are the ESM types without the default export', () => {
  const [named] = read('types/index.d.ts').split('declare const hookverify: {');
  assert.ok(read('types/index.d.cts') === named.trimEnd() + '\n', 'types/index.d.cts differs from types/index.d.ts');
});

test('package: README imports use the name that is published', () => {
  const names = [...read('README.md').matchAll(/(?:from |require\()'([^']+)'/g)].map((match) => match[1]);
  assert.ok(names.length > 0);
  for (const name of names) assert.ok(name.startsWith('node:') || name === pkg.name || name.startsWith(`${pkg.name}/`), name);
});

test('package: version, lockfile and changelog agree', () => {
  assert.equal(JSON.parse(read('package-lock.json')).version, pkg.version);
  assert.match(read('CHANGELOG.md'), new RegExp(`^## ${pkg.version.replaceAll('.', '\\.')}\\b`, 'm'));
});
