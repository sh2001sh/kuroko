import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export interface BundledNativePluginMeta {
  id: string;
  filename: string;
  name: string;
  category: string;
  color: string;
  monogram: string;
  vaultKey: string;
  titleZh: string;
  titleEn: string;
  summaryZh: string;
  summaryEn: string;
}

export interface BundledSiteRecipeMeta {
  name: string;
  file: string;
  category: string;
  url: string;
  summary: string;
}

function findRecipesDir(): string | null {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, '../recipes'),
    path.resolve(here, '../../../recipes'),
    path.resolve(here, '../../recipes'),
    path.resolve(process.cwd(), 'recipes'),
  ];
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'index.json'))) {
      return dir;
    }
  }
  return null;
}

export function listBundledNativePlugins(): BundledNativePluginMeta[] {
  const dir = findRecipesDir();
  if (!dir) return [];
  const catalogPath = path.join(dir, 'plugins', 'catalog.json');
  if (!fs.existsSync(catalogPath)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(catalogPath, 'utf8')) as {
      plugins?: BundledNativePluginMeta[];
    };
    return Array.isArray(parsed.plugins) ? parsed.plugins : [];
  } catch {
    return [];
  }
}

export function readBundledNativePluginYaml(id: string): {
  meta: BundledNativePluginMeta;
  content: string;
} {
  const dir = findRecipesDir();
  if (!dir) throw new Error('Bundled recipes/plugins directory not found.');
  const list = listBundledNativePlugins();
  const meta = list.find((p) => p.id === id || p.name === id);
  if (!meta) {
    throw new Error(`Bundled native plugin "${id}" not found in catalog.`);
  }
  const srcPath = path.join(dir, 'plugins', meta.filename);
  if (!fs.existsSync(srcPath)) {
    throw new Error(`Bundled plugin manifest missing on disk: ${meta.filename}`);
  }
  return { meta, content: fs.readFileSync(srcPath, 'utf8') };
}

export function listBundledSiteRecipes(): BundledSiteRecipeMeta[] {
  const dir = findRecipesDir();
  if (!dir) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(path.join(dir, 'index.json'), 'utf8')) as {
      recipes?: BundledSiteRecipeMeta[];
    };
    return Array.isArray(parsed.recipes) ? parsed.recipes : [];
  } catch {
    return [];
  }
}

export function readBundledSiteRecipeMarkdown(name: string): {
  meta: BundledSiteRecipeMeta;
  content: string;
} {
  const dir = findRecipesDir();
  if (!dir) throw new Error('Bundled recipes directory not found.');
  const list = listBundledSiteRecipes();
  const meta = list.find((r) => r.name.toLowerCase() === name.trim().toLowerCase());
  if (!meta) {
    throw new Error(`Bundled site recipe "${name}" not found.`);
  }
  const srcPath = path.join(dir, meta.file);
  if (!fs.existsSync(srcPath)) {
    throw new Error(`Bundled site recipe file missing: ${meta.file}`);
  }
  return { meta, content: fs.readFileSync(srcPath, 'utf8') };
}
