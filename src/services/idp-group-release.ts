/**
 * Load identity group membership for SAML / OIDC release to relying parties.
 */
import { query } from '../db/connection.js';

export type GroupsValueFormat = 'NAME' | 'EXTERNAL_ID';

export interface GroupReleaseSettings {
  releaseGroups: boolean;
  attributeOrClaimName: string;
  valueFormat: GroupsValueFormat;
}

export function parseGroupsValueFormat(raw: unknown): GroupsValueFormat {
  const s = String(raw ?? 'NAME').toUpperCase();
  return s === 'EXTERNAL_ID' ? 'EXTERNAL_ID' : 'NAME';
}

export function normalizeGroupReleaseName(raw: unknown, fallback: string): string {
  const s = typeof raw === 'string' ? raw.trim() : '';
  if (!s) return fallback;
  if (s.length > 120) return s.slice(0, 120);
  return s;
}

/** Active identity groups only (`groups` table — not tag_groups). */
export async function loadIdentityGroupValuesForEmployee(
  empId: string,
  format: GroupsValueFormat,
): Promise<string[]> {
  const rows = await query<{ name: string; external_id: string | null }>(
    `SELECT g.name, g.external_id
       FROM group_members gm
       JOIN \`groups\` g ON g.id = gm.group_id
      WHERE gm.emp_id = ?
        AND g.active = 1
      ORDER BY g.name ASC`,
    [empId],
  );

  const values: string[] = [];
  for (const row of rows) {
    if (format === 'EXTERNAL_ID') {
      const ext = row.external_id?.trim();
      values.push(ext || row.name);
    } else {
      values.push(row.name);
    }
  }
  return values;
}

export function shouldReleaseGroupsInOidc(
  settings: GroupReleaseSettings | null | undefined,
  scopes: string[],
): boolean {
  if (!settings?.releaseGroups) return false;
  const scopeSet = new Set(scopes);
  return scopeSet.has('openid');
}