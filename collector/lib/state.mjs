import { mkdirSync, readFileSync, writeFileSync, existsSync, renameSync } from 'node:fs';
import { join, dirname } from 'node:path';

/**
 * Small JSON-file store used to carry data between runs: feed items that have
 * already scrolled out of their source feed, fetched CVE records, ETags.
 */
export class State {
  constructor(dir) {
    this.dir = dir;
    mkdirSync(dir, { recursive: true });
    this.mem = new Map();
    this.dirty = new Set();
  }

  load(name, fallback) {
    if (this.mem.has(name)) return this.mem.get(name);
    const file = join(this.dir, `${name}.json`);
    let value = fallback;
    if (existsSync(file)) {
      try {
        value = JSON.parse(readFileSync(file, 'utf8'));
      } catch (err) {
        console.warn(`[state] ${name}.json is unreadable (${err.message}); starting fresh`);
      }
    }
    this.mem.set(name, value);
    return value;
  }

  save(name, value) {
    this.mem.set(name, value);
    this.dirty.add(name);
  }

  flush() {
    for (const name of this.dirty) {
      const file = join(this.dir, `${name}.json`);
      mkdirSync(dirname(file), { recursive: true });
      const tmp = `${file}.tmp`;
      writeFileSync(tmp, JSON.stringify(this.mem.get(name)));
      renameSync(tmp, file);
    }
    this.dirty.clear();
  }
}
