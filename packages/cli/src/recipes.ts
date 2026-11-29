import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ContextManager, type KurokoPaths } from '@kuroko/core';

export interface RecipeCatalogItem {
  name: string;
  file: string;
  category: string;
  url: string;
  summary: string;
}

export function findBundledRecipesDir(): string | null {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(currentDir, '../recipes'),
    path.resolve(currentDir, '../../../recipes'),
    path.resolve(currentDir, '../../recipes'),
  ];
  for (const dir of candidates) {
    if (fs.existsSync(dir) && fs.statSync(dir).isDirectory()) {
      return dir;
    }
  }
  return null;
}

export function listBundledRecipes(): RecipeCatalogItem[] {
  const dir = findBundledRecipesDir();
  if (!dir) return [];

  const indexPath = path.join(dir, 'index.json');
  if (fs.existsSync(indexPath)) {
    const parsed = JSON.parse(fs.readFileSync(indexPath, 'utf8')) as {
      recipes?: RecipeCatalogItem[];
    };
    if (Array.isArray(parsed.recipes)) {
      return parsed.recipes;
    }
  }

  return fs
    .readdirSync(dir)
    .filter((f) => f.endsWith('.md'))
    .map((file) => ({
      name: file.replace(/\.md$/, ''),
      file,
      category: 'general',
      url: '',
      summary: `Bundled site recipe (${file})`,
    }));
}

export function installBundledRecipe(
  paths: KurokoPaths,
  name: string,
): { installedAs: string; sourceFile: string; mounted: boolean } {
  const dir = findBundledRecipesDir();
  if (!dir) {
    throw new Error('Bundled recipes directory not found.');
  }
  const cleanName = name.trim().toLowerCase().replace(/^sites\//, '').replace(/\.md$/, '');
  const recipes = listBundledRecipes();
  const match = recipes.find((r) => r.name.toLowerCase() === cleanName);
  if (!match) {
    throw new Error(
      `Unknown bundled recipe "${name}". Available: ${recipes.map((r) => r.name).join(', ') || '(none)'}`,
    );
  }

  const sourceFile = path.join(dir, match.file);
  if (!fs.existsSync(sourceFile)) {
    throw new Error(`Recipe source file missing: ${sourceFile}`);
  }

  const content = fs.readFileSync(sourceFile, 'utf8');
  const ctxMgr = new ContextManager(paths);
  const savedName = ctxMgr.saveSiteRecipe(`sites/${match.name}.md`, content);
  ctxMgr.mount(savedName);

  return {
    installedAs: savedName,
    sourceFile,
    mounted: true,
  };
}
