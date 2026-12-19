// Interface language. English strings are the keys; a missing translation
// falls back to English, so a new string never breaks the page.
import CORE from './i18n/de-core.js';
import VIEWS from './i18n/de-views.js';
import GUIDE from './i18n/de-guide.js';

const KEY = 'pwnorama:lang';
const DICTS = { de: { ...CORE, ...VIEWS, ...GUIDE } };

let current = 'en';
try {
  if (localStorage.getItem(KEY) === 'de') current = 'de';
} catch {
  // storage is unavailable in some embedded frames; English it is
}

export const lang = () => current;
export const locale = () => (current === 'de' ? 'de-DE' : 'en-GB');

/**
 * Translate an interface string. Placeholders look like {name}.
 * Call this while rendering, never at module load, so a language switch takes effect.
 */
export function t(text, vars) {
  let out = DICTS[current]?.[text] ?? text;
  if (vars) out = out.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? vars[k] : m));
  return out;
}

export function setLang(next) {
  current = next === 'de' ? 'de' : 'en';
  try {
    localStorage.setItem(KEY, current);
  } catch {
    // not persisted; the choice still holds for this page view
  }
  document.documentElement.lang = current;
}
