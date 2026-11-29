import fs from 'node:fs';
import path from 'node:path';
import {
  evaluateUrlPolicy,
  redactUrl,
  SecretRedactor,
  type KurokoConfig,
  type KurokoPolicy,
} from '@kuroko/core';
import { resolveHostChromeProfile } from './chrome-paths.js';

export interface BookmarkItem {
  name: string;
  url: string;
  folder: string;
}

interface RawBookmarkNode {
  type?: 'url' | 'folder';
  name?: string;
  url?: string;
  children?: RawBookmarkNode[];
}

export interface BookmarkQueryOptions {
  query?: string;
  limit?: number;
  profileDirOverride?: string;
}

export function queryHostChromeBookmarks(
  config: KurokoConfig,
  policy: KurokoPolicy,
  options: BookmarkQueryOptions = {},
): { profile: string; items: BookmarkItem[]; filteredByPolicy: number } {
  const profileDir =
    options.profileDirOverride ?? resolveHostChromeProfile(config)?.profilePath ?? null;
  if (!profileDir) {
    throw new Error(
      'Could not locate host Chrome/Edge/Brave profile directory. Configure host_bridge.chrome_profile_path in config.yaml.',
    );
  }

  const bookmarksPath = path.join(profileDir, 'Bookmarks');
  if (!fs.existsSync(bookmarksPath)) {
    throw new Error(`Host browser Bookmarks file not found at: ${bookmarksPath}`);
  }

  const parsed = JSON.parse(fs.readFileSync(bookmarksPath, 'utf8')) as {
    roots?: Record<string, RawBookmarkNode>;
  };

  const limit = Math.max(1, Math.min(500, options.limit ?? 50));
  const queryLower = options.query?.trim().toLowerCase() ?? '';
  const redactor = new SecretRedactor(policy);

  const items: BookmarkItem[] = [];
  let filteredByPolicy = 0;

  const visit = (node: RawBookmarkNode | undefined, folderPath: string): void => {
    if (!node || items.length >= limit) return;
    if (node.type === 'url' && node.url) {
      const name = node.name ?? '';
      if (
        queryLower &&
        !name.toLowerCase().includes(queryLower) &&
        !node.url.toLowerCase().includes(queryLower) &&
        !folderPath.toLowerCase().includes(queryLower)
      ) {
        return;
      }

      const decision = evaluateUrlPolicy(node.url, policy);
      if (!decision.allowed) {
        filteredByPolicy++;
        return;
      }

      const safeUrl = redactUrl(node.url, config.host_bridge.strip_query_params);
      const safeName = redactor.redactText(name, { placeholderMode: 'simple' }).text;
      items.push({
        name: safeName,
        url: safeUrl,
        folder: folderPath,
      });
      return;
    }

    if (Array.isArray(node.children)) {
      const nextFolder = node.name ? (folderPath ? `${folderPath}/${node.name}` : node.name) : folderPath;
      for (const child of node.children) {
        visit(child, nextFolder);
        if (items.length >= limit) break;
      }
    }
  };

  for (const root of Object.values(parsed.roots ?? {})) {
    visit(root, '');
  }

  return { profile: profileDir, items, filteredByPolicy };
}
