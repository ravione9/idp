/**
 * Config — OIDC Clients API (RP registry for the IdP as OP)
 * Mounted at /api/admin/oidc-clients
 */
import { Router, Request, Response } from 'express';
import { v4 as uuidv4 } from 'uuid';
import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { requireAuth } from '../auth/middleware.js';
import { requireRole, requireAnyPortalModule } from '../auth/rbac.js';
import { asyncHandler } from '../utils/async-handler.js';
import { query, queryOne, execute } from '../db/connection.js';
import logger from '../utils/logger.js';
import { resolveOrCreateOidcCatalogApp, ensureOidcAppMirrored, syncOidcAppsToCatalog } from '../oidc/portal-apps.js';
import { ensureOidcProtocolLaunchConfig } from '../oidc/portal-launch.js';
import { expandOidcRedirectUris } from '../oidc/redirect-uris.js';
import {
  clearApplicationIcon,
  parseUploadedIconBuffer,
  resolveAppIdFromOidcClientId,
  storeApplicationIcon,
} from '../services/app-icons.js';
import {
  configureAppScimProvisioningByAppId,
  disableAppScimProvisioningByAppId,
} from '../services/app-protocol-config.js';
import { openSecret } from '../utils/secret-box.js';

const router = Router();
router.use(requireAuth);
// Lives under Admin → Applications → OIDC / OAuth (also allow Authentication module)
router.use(requireRole('ADMIN', 'SUPER_ADMIN'), requireAnyPortalModule('applications', 'authentication'));

function genSecret(len = 32): string {
  return crypto.randomBytes(len).toString('base64url');
}

async function ensureAppIdForOidcClient(oidcClientId: string): Promise<string | null> {
  await ensureOidcAppMirrored(oidcClientId);
  return resolveAppIdFromOidcClientId(oidcClientId);
}

async function enrichOidcRowWithScim(row: Record<string, unknown>): Promise<Record<string, unknown>> {
  const appId = typeof row['app_id'] === 'string' ? row['app_id'] : null;
  if (!appId) {
    return {
      ...row,
      provisioning: 0,
      scim_configured: 0,
      scim_token_stored: 0,
      scim_base_url: null,
      portal_launch_url: null,
    };
  }
  const scim = await queryOne<{
    provisioning: number;
    scim_configured: number;
    scim_token_stored: number;
    scim_base_url: string | null;
    portal_launch_url: string | null;
  }>(
    `SELECT
       COALESCE(a.provisioning, 0) AS provisioning,
       EXISTS (
         SELECT 1 FROM app_protocol_configs c
          WHERE c.app_id = a.id AND c.protocol = 'SCIM' AND c.active = 1
       ) AS scim_configured,
       EXISTS (
         SELECT 1 FROM app_protocol_configs c
          WHERE c.app_id = a.id AND c.protocol = 'SCIM'
       ) AS scim_token_stored,
       (
         SELECT JSON_UNQUOTE(JSON_EXTRACT(c.config, '$.baseUrl'))
           FROM app_protocol_configs c
          WHERE c.app_id = a.id AND c.protocol = 'SCIM'
          ORDER BY c.active DESC
          LIMIT 1
       ) AS scim_base_url,
       (
         SELECT COALESCE(
           NULLIF(JSON_UNQUOTE(JSON_EXTRACT(c.config, '$.portalLaunchUrl')), ''),
           NULLIF(JSON_UNQUOTE(JSON_EXTRACT(c.config, '$.portal_launch_url')), '')
         )
           FROM app_protocol_configs c
          WHERE c.app_id = a.id AND c.protocol = 'OIDC' AND c.active = 1
          LIMIT 1
       ) AS portal_launch_url
       FROM applications a
      WHERE a.id = ?
      LIMIT 1`,
    [appId],
  );
  return {
    ...row,
    provisioning: Number(scim?.provisioning ?? 0),
    scim_configured: Number(scim?.scim_configured ?? 0),
    scim_token_stored: Number(scim?.scim_token_stored ?? 0),
    scim_base_url: scim?.scim_base_url ?? null,
    portal_launch_url: scim?.portal_launch_url ?? null,
  };
}

const scimConfigSchema = z.object({
  baseUrl: z.string().url(),
  bearerToken: z.string().min(1).max(4096).optional(),
  deprovisionMode: z.enum(['DEACTIVATE', 'DELETE']).optional(),
  provisionPath: z.string().min(1).max(120).optional(),
});

async function oidcColumns(): Promise<Set<string>> {
  const colRows = await query<{ COLUMN_NAME: string }>(
    `SELECT COLUMN_NAME FROM information_schema.COLUMNS
     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'oidc_clients'`,
    [],
  );
  return new Set(colRows.map((r) => r.COLUMN_NAME));
}

const createSchema = z.object({
  name: z.string().min(1).max(150),
  redirect_uris: z.array(z.string().url()).min(1),
  scopes: z.array(z.string().min(1)).default(['openid', 'email', 'profile']),
  grant_types: z.array(z.string().min(1)).default(['authorization_code', 'refresh_token']),
  response_types: z.array(z.string().min(1)).default(['code']),
  token_endpoint_auth_method: z.enum([
    'client_secret_basic', 'client_secret_post', 'none', 'private_key_jwt',
  ]).default('client_secret_basic'),
  client_type: z.enum(['CONFIDENTIAL', 'PUBLIC']).default('CONFIDENTIAL'),
  require_pkce: z.boolean().default(true),
  catalog_slug: z.string().max(80).optional(),
  category: z.string().max(50).optional(),
  portal_launch_url: z.string().url().optional(),
  releaseGroups: z.boolean().optional(),
  groupsClaimName: z.string().min(1).max(120).optional(),
  groupsValueFormat: z.enum(['NAME', 'EXTERNAL_ID']).optional(),
});

const updateSchema = z.object({
  name: z.string().min(1).max(150).optional(),
  redirect_uris: z.array(z.string().url()).min(1).optional(),
  scopes: z.array(z.string().min(1)).optional(),
  grant_types: z.array(z.string().min(1)).optional(),
  response_types: z.array(z.string().min(1)).optional(),
  token_endpoint_auth_method: z.enum([
    'client_secret_basic', 'client_secret_post', 'none', 'private_key_jwt',
  ]).optional(),
  client_type: z.enum(['CONFIDENTIAL', 'PUBLIC']).optional(),
  require_pkce: z.boolean().optional(),
  active: z.union([z.boolean(), z.number().int().min(0).max(1)]).optional(),
  portal_launch_url: z.string().url().optional(),
  releaseGroups: z.boolean().optional(),
  groupsClaimName: z.string().min(1).max(120).optional(),
  groupsValueFormat: z.enum(['NAME', 'EXTERNAL_ID']).optional(),
});

function ensureGroupsScope(scopes: string[], releaseGroups: boolean | undefined): string[] {
  if (!releaseGroups) return scopes;
  if (scopes.includes('groups')) return scopes;
  return [...scopes, 'groups'];
}

function mapOidcGroupReleaseFields(row: Record<string, unknown>): Record<string, unknown> {
  return {
    release_groups: Number(row['release_groups'] ?? 0) === 1,
    groups_claim_name: (row['groups_claim_name'] as string | undefined) ?? 'groups',
    groups_value_format: (row['groups_value_format'] as string | undefined) ?? 'NAME',
  };
}

// GET /
router.get('/', asyncHandler(async (_req: Request, res: Response) => {
  await syncOidcAppsToCatalog();
  const cols = await oidcColumns();
  const nameCol = cols.has('name') ? 'name' : 'client_id AS name';
  const authCol = cols.has('token_endpoint_auth_method')
    ? 'token_endpoint_auth_method'
    : cols.has('token_endpoint_auth')
      ? 'token_endpoint_auth AS token_endpoint_auth_method'
      : "'client_secret_basic' AS token_endpoint_auth_method";
  const typeCol = cols.has('client_type') ? 'client_type' : "'CONFIDENTIAL' AS client_type";
  const pkceCol = cols.has('require_pkce') ? 'require_pkce' : '1 AS require_pkce';

  const appCol = cols.has('app_id') ? ', app_id' : '';
  const releaseCol = cols.has('release_groups')
    ? ', release_groups, groups_claim_name, groups_value_format'
    : '';
  const rows = await query<Record<string, unknown>>(
    `SELECT id, client_id, ${nameCol}, redirect_uris, scopes, grant_types, response_types,
            ${authCol}, ${typeCol}, ${pkceCol}, active, created_at${appCol}${releaseCol}
     FROM oidc_clients ORDER BY ${cols.has('name') ? 'name' : 'client_id'}`,
    [],
  );
  const enriched = await Promise.all(rows.map(async (row) => {
    const appId = cols.has('app_id') ? (row['app_id'] as string | null) : null;
    let next: Record<string, unknown> = { ...row, ...mapOidcGroupReleaseFields(row), icon_url: null, has_icon_upload: 0 };
    if (appId) {
      const icon = await queryOne<{ icon_url: string | null; has_icon_upload: number }>(
        `SELECT icon_url, CASE WHEN icon_data IS NOT NULL THEN 1 ELSE 0 END AS has_icon_upload
           FROM applications WHERE id = ? LIMIT 1`,
        [appId],
      );
      next = {
        ...next,
        icon_url: icon?.icon_url ?? null,
        has_icon_upload: Number(icon?.has_icon_upload ?? 0),
      };
    }
    return enrichOidcRowWithScim(next);
  }));
  res.json({ data: enriched });
}));

// GET /:id
router.get('/:id', asyncHandler(async (req: Request, res: Response) => {
  const cols = await oidcColumns();
  const nameCol = cols.has('name') ? 'name' : 'client_id AS name';
  const authCol = cols.has('token_endpoint_auth_method')
    ? 'token_endpoint_auth_method'
    : cols.has('token_endpoint_auth')
      ? 'token_endpoint_auth AS token_endpoint_auth_method'
      : "'client_secret_basic' AS token_endpoint_auth_method";
  const typeCol = cols.has('client_type') ? 'client_type' : "'CONFIDENTIAL' AS client_type";
  const pkceCol = cols.has('require_pkce') ? 'require_pkce' : '1 AS require_pkce';

  const appCol = cols.has('app_id') ? ', app_id' : '';
  const releaseCol = cols.has('release_groups')
    ? ', release_groups, groups_claim_name, groups_value_format'
    : '';
  const row = await queryOne<Record<string, unknown>>(
    `SELECT id, client_id, ${nameCol}, redirect_uris, scopes, grant_types, response_types,
            ${authCol}, ${typeCol}, ${pkceCol}, active, created_at${appCol}${releaseCol}
     FROM oidc_clients WHERE id = ?`,
    [req.params['id']],
  );
  if (!row) {
    res.status(404).json({ error: 'OIDC client not found' });
    return;
  }
  const appId = cols.has('app_id') ? (row['app_id'] as string | null) : null;
  if (appId) {
    const icon = await queryOne<{ icon_url: string | null; has_icon_upload: number }>(
      `SELECT icon_url, CASE WHEN icon_data IS NOT NULL THEN 1 ELSE 0 END AS has_icon_upload
         FROM applications WHERE id = ? LIMIT 1`,
      [appId],
    );
    row['icon_url'] = icon?.icon_url ?? null;
    row['has_icon_upload'] = Number(icon?.has_icon_upload ?? 0);
  } else {
    row['icon_url'] = null;
    row['has_icon_upload'] = 0;
  }
  Object.assign(row, mapOidcGroupReleaseFields(row));
  res.json(await enrichOidcRowWithScim(row));
}));

// POST /
router.post('/', asyncHandler(async (req: Request, res: Response) => {
  const parsed = createSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
    return;
  }
  const d = { ...parsed.data };
  d.redirect_uris = expandOidcRedirectUris(d.redirect_uris);
  if (!d.scopes.includes('openid')) {
    res.status(400).json({ error: 'scopes must include openid' });
    return;
  }
  if (d.client_type === 'PUBLIC') {
    d.token_endpoint_auth_method = 'none';
    d.require_pkce = true;
  }

  const id = uuidv4();
  const clientId = `client_${uuidv4().replace(/-/g, '').slice(0, 16)}`;
  const secret = genSecret();
  const hash = await bcrypt.hash(secret, 10);

  const redirectJson = JSON.stringify(d.redirect_uris);
  d.scopes = ensureGroupsScope(d.scopes, d.releaseGroups);
  const scopesJson = JSON.stringify(d.scopes);
  const grantsJson = JSON.stringify(d.grant_types);
  const responseJson = JSON.stringify(d.response_types);

  let appId: string | null = null;
  try {
    appId = await resolveOrCreateOidcCatalogApp({
      name: d.name,
      ...(d.catalog_slug ? { catalogSlug: d.catalog_slug } : {}),
      category: d.category ?? 'OIDC',
    });
  } catch (err) {
    logger.warn({ err, name: d.name }, 'OIDC catalog row create failed');
  }

  const existCols = await oidcColumns();
  const appCol = appId && existCols.has('app_id') ? ', app_id' : '';
  const appVal = appId && existCols.has('app_id') ? ', ?' : '';
  const appParam = appId && existCols.has('app_id') ? [appId] : [];

  if (existCols.has('name') && existCols.has('token_endpoint_auth_method') && existCols.has('response_types')) {
    const typeCol = existCols.has('client_type') ? ', client_type' : '';
    const typeVal = existCols.has('client_type') ? ', ?' : '';
    const pkceCol = existCols.has('require_pkce') ? ', require_pkce' : '';
    const pkceVal = existCols.has('require_pkce') ? ', ?' : '';
    const extraParams: unknown[] = [];
    if (existCols.has('client_type')) extraParams.push(d.client_type);
    if (existCols.has('require_pkce')) extraParams.push(d.require_pkce ? 1 : 0);
    const releaseCol = existCols.has('release_groups')
      ? ', release_groups, groups_claim_name, groups_value_format'
      : '';
    const releaseVal = existCols.has('release_groups') ? ', ?, ?, ?' : '';
    const releaseParams: unknown[] = existCols.has('release_groups')
      ? [d.releaseGroups ? 1 : 0, d.groupsClaimName?.trim() || 'groups', d.groupsValueFormat ?? 'NAME']
      : [];

    await execute(
      `INSERT INTO oidc_clients
         (id, client_id, client_secret_hash, name, redirect_uris, scopes,
          grant_types, response_types, token_endpoint_auth_method, active${typeCol}${pkceCol}${releaseCol}${appCol})
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1${typeVal}${pkceVal}${releaseVal}${appVal})`,
      [id, clientId, hash, d.name, redirectJson, scopesJson, grantsJson, responseJson,
       d.token_endpoint_auth_method, ...extraParams, ...releaseParams, ...appParam],
    );
  } else if (existCols.has('token_endpoint_auth') && existCols.has('response_types')) {
    await execute(
      `INSERT INTO oidc_clients
         (id, client_id, client_secret_hash, redirect_uris, scopes,
          grant_types, response_types, token_endpoint_auth, active${appCol})
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1${appVal})`,
      [id, clientId, hash, redirectJson, scopesJson, grantsJson, responseJson,
       d.token_endpoint_auth_method, ...appParam],
    );
  } else if (existCols.has('response_types')) {
    await execute(
      `INSERT INTO oidc_clients
         (id, client_id, client_secret_hash, redirect_uris, scopes, grant_types, response_types, active${appCol})
       VALUES (?, ?, ?, ?, ?, ?, ?, 1${appVal})`,
      [id, clientId, hash, redirectJson, scopesJson, grantsJson, responseJson, ...appParam],
    );
  } else {
    res.status(500).json({ error: 'oidc_clients table is missing required columns — run migrations 010+' });
    return;
  }

  await ensureOidcAppMirrored(id);
  if (!appId) {
    const mirrored = await queryOne<{ app_id: string | null }>(
      `SELECT app_id FROM oidc_clients WHERE id = ?`,
      [id],
    );
    appId = mirrored?.app_id ?? null;
  }
  if (appId) {
    await ensureOidcProtocolLaunchConfig({
      appId,
      clientId,
      redirectUris: d.redirect_uris,
      portalLaunchUrl: d.portal_launch_url ?? null,
    }).catch((err) => logger.warn({ err, appId }, 'OIDC portal launch config save failed'));
  }

  res.status(201).json({
    id,
    client_id: clientId,
    client_secret: secret,
    app_id: appId,
    require_pkce: d.require_pkce,
    client_type: d.client_type,
  });
}));

// PUT /:id
router.put('/:id', asyncHandler(async (req: Request, res: Response) => {
  const parsed = updateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
    return;
  }
  const d = parsed.data;
  const cols = await oidcColumns();

  const sets: string[] = [];
  const vals: unknown[] = [];

  if (d.name !== undefined && cols.has('name')) {
    sets.push('name = ?');
    vals.push(d.name);
  }
  if (d.redirect_uris !== undefined) {
    d.redirect_uris = expandOidcRedirectUris(d.redirect_uris);
    sets.push('redirect_uris = ?');
    vals.push(JSON.stringify(d.redirect_uris));
  }
  if (d.scopes !== undefined) {
    const scopes = ensureGroupsScope(d.scopes, d.releaseGroups);
    if (!scopes.includes('openid')) {
      res.status(400).json({ error: 'scopes must include openid' });
      return;
    }
    sets.push('scopes = ?');
    vals.push(JSON.stringify(scopes));
  } else if (d.releaseGroups === true && cols.has('release_groups')) {
    const row = await queryOne<{ scopes: unknown }>(
      `SELECT scopes FROM oidc_clients WHERE id = ?`,
      [req.params['id']],
    );
    const current = typeof row?.scopes === 'string'
      ? (JSON.parse(row.scopes) as string[])
      : Array.isArray(row?.scopes)
        ? row.scopes.map(String)
        : ['openid', 'email', 'profile'];
    const scopes = ensureGroupsScope(current, true);
    sets.push('scopes = ?');
    vals.push(JSON.stringify(scopes));
  }
  if (d.releaseGroups !== undefined && cols.has('release_groups')) {
    sets.push('release_groups = ?');
    vals.push(d.releaseGroups ? 1 : 0);
  }
  if (d.groupsClaimName !== undefined && cols.has('groups_claim_name')) {
    sets.push('groups_claim_name = ?');
    vals.push(d.groupsClaimName.trim() || 'groups');
  }
  if (d.groupsValueFormat !== undefined && cols.has('groups_value_format')) {
    sets.push('groups_value_format = ?');
    vals.push(d.groupsValueFormat);
  }
  if (d.grant_types !== undefined) {
    sets.push('grant_types = ?');
    vals.push(JSON.stringify(d.grant_types));
  }
  if (d.response_types !== undefined && cols.has('response_types')) {
    sets.push('response_types = ?');
    vals.push(JSON.stringify(d.response_types));
  }
  if (d.token_endpoint_auth_method !== undefined) {
    if (cols.has('token_endpoint_auth_method')) {
      sets.push('token_endpoint_auth_method = ?');
      vals.push(d.token_endpoint_auth_method);
    } else if (cols.has('token_endpoint_auth')) {
      sets.push('token_endpoint_auth = ?');
      vals.push(d.token_endpoint_auth_method);
    }
  }
  if (d.client_type !== undefined && cols.has('client_type')) {
    sets.push('client_type = ?');
    vals.push(d.client_type);
  }
  if (d.require_pkce !== undefined && cols.has('require_pkce')) {
    sets.push('require_pkce = ?');
    vals.push(d.require_pkce ? 1 : 0);
  }
  if (d.active !== undefined) {
    sets.push('active = ?');
    vals.push(typeof d.active === 'boolean' ? (d.active ? 1 : 0) : d.active);
  }

  if (!sets.length) {
    res.json({ success: true, updated: false });
    return;
  }

  vals.push(req.params['id']);
  const result = await execute(
    `UPDATE oidc_clients SET ${sets.join(', ')} WHERE id = ?`,
    vals,
  );
  if (result.affectedRows === 0) {
    res.status(404).json({ error: 'OIDC client not found' });
    return;
  }

  if (d.redirect_uris !== undefined || d.portal_launch_url !== undefined) {
    const row = await queryOne<{
      app_id: string | null;
      client_id: string;
      redirect_uris: unknown;
    }>(
      `SELECT app_id, client_id, redirect_uris FROM oidc_clients WHERE id = ?`,
      [req.params['id']],
    );
    if (row?.app_id) {
      const redirectUris = d.redirect_uris ?? (
        typeof row.redirect_uris === 'string'
          ? (JSON.parse(row.redirect_uris) as string[])
          : Array.isArray(row.redirect_uris)
            ? row.redirect_uris.map(String)
            : []
      );
      await ensureOidcProtocolLaunchConfig({
        appId: row.app_id,
        clientId: row.client_id,
        redirectUris,
        portalLaunchUrl: d.portal_launch_url ?? null,
        // Saving new redirect URIs without an explicit launch URL re-derives the portal tile target.
        refreshFromRedirects: d.redirect_uris !== undefined && d.portal_launch_url === undefined,
      }).catch((err) => logger.warn({ err, clientId: row.client_id }, 'OIDC portal launch config update failed'));
    }
  }

  await ensureOidcAppMirrored(req.params['id']!);
  res.json({ success: true });
}));

// DELETE /:id
router.delete('/:id', asyncHandler(async (req: Request, res: Response) => {
  const id = req.params['id'];
  if (!id) {
    res.status(400).json({ error: 'Missing client id' });
    return;
  }

  const existing = await queryOne<{ id: string; client_id: string }>(
    `SELECT id, client_id FROM oidc_clients WHERE id = ?`,
    [id],
  );
  if (!existing) {
    res.status(404).json({ error: 'OIDC client not found' });
    return;
  }

  await execute(`DELETE FROM oauth_tokens WHERE client_id = ?`, [existing.client_id]);
  const result = await execute(`DELETE FROM oidc_clients WHERE id = ?`, [id]);
  if (result.affectedRows === 0) {
    res.status(404).json({ error: 'OIDC client not found' });
    return;
  }

  res.json({ success: true });
}));

// PUT /:id/scim-config — outbound SCIM create/disable on access grant/revoke (same engine as SAML)
router.put('/:id/scim-config', asyncHandler(async (req: Request, res: Response) => {
  const id = req.params['id'];
  if (!id) {
    res.status(400).json({ error: 'Missing client id' });
    return;
  }

  const parsed = scimConfigSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
    return;
  }

  const appId = await ensureAppIdForOidcClient(id);
  if (!appId) {
    res.status(404).json({ error: 'OIDC client or catalog application not found' });
    return;
  }

  const existing = await queryOne<{ config: unknown }>(
    `SELECT config FROM app_protocol_configs
      WHERE app_id = ? AND protocol = 'SCIM'
      ORDER BY active DESC
      LIMIT 1`,
    [appId],
  );

  let bearerToken = parsed.data.bearerToken?.trim();
  if (!bearerToken && existing?.config) {
    const cfg = typeof existing.config === 'string'
      ? JSON.parse(existing.config) as Record<string, unknown>
      : existing.config as Record<string, unknown>;
    const stored = String(cfg['bearerToken'] ?? '').trim();
    if (stored) {
      try {
        bearerToken = openSecret(stored);
      } catch {
        bearerToken = stored;
      }
    }
  }
  if (!bearerToken) {
    res.status(400).json({ error: 'bearerToken is required when SCIM is not yet configured' });
    return;
  }

  try {
    const scimInput: {
      baseUrl: string;
      bearerToken: string;
      deprovisionMode?: 'DEACTIVATE' | 'DELETE';
      provisionPath?: string;
    } = {
      baseUrl: parsed.data.baseUrl,
      bearerToken,
    };
    if (parsed.data.deprovisionMode) scimInput.deprovisionMode = parsed.data.deprovisionMode;
    if (parsed.data.provisionPath) scimInput.provisionPath = parsed.data.provisionPath;

    await configureAppScimProvisioningByAppId(appId, scimInput);
    logger.info({ id, appId }, 'SCIM config updated for OIDC client');
    res.json({ success: true, app_id: appId, provisioning: true });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Failed to save SCIM config';
    res.status(400).json({ error: msg });
  }
}));

// DELETE /:id/scim-config — disable outbound SCIM (keeps sealed token for re-enable)
router.delete('/:id/scim-config', asyncHandler(async (req: Request, res: Response) => {
  const id = req.params['id'];
  if (!id) {
    res.status(400).json({ error: 'Missing client id' });
    return;
  }

  const appId = await ensureAppIdForOidcClient(id);
  if (!appId) {
    res.status(404).json({ error: 'OIDC client or catalog application not found' });
    return;
  }

  try {
    await disableAppScimProvisioningByAppId(appId);
    logger.info({ id, appId }, 'SCIM provisioning disabled for OIDC client');
    res.json({ success: true, app_id: appId, provisioning: false });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Failed to disable SCIM';
    res.status(400).json({ error: msg });
  }
}));

// POST /:id/icon — upload portal tile icon (stored on linked applications row)
router.post('/:id/icon', asyncHandler(async (req: Request, res: Response) => {
  const id = req.params['id'];
  if (!id) {
    res.status(400).json({ error: 'Missing client id' });
    return;
  }
  let parsed;
  try {
    parsed = parseUploadedIconBuffer(req.body);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid icon upload' });
    return;
  }
  try {
    const appId = await ensureAppIdForOidcClient(id);
    if (!appId) {
      res.status(404).json({ error: 'OIDC client or catalog application not found' });
      return;
    }
    const result = await storeApplicationIcon({
      appId,
      buf: parsed.buf,
      mime: parsed.mime,
      updatedBy: req.user?.empId ?? null,
    });
    res.json({ success: true, ...result, has_icon_upload: true });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Icon upload failed';
    logger.error({ err, id }, 'OIDC client icon upload failed');
    if (/Unknown column|ER_BAD_FIELD_ERROR/i.test(msg)) {
      res.status(503).json({
        error: 'App icon storage is not ready (missing icon_data columns). Restart the API so migration 067 / schema repair can run, then retry.',
      });
      return;
    }
    res.status(500).json({ error: msg });
  }
}));

// DELETE /:id/icon
router.delete('/:id/icon', asyncHandler(async (req: Request, res: Response) => {
  const id = req.params['id'];
  if (!id) {
    res.status(400).json({ error: 'Missing client id' });
    return;
  }
  try {
    const appId = await ensureAppIdForOidcClient(id);
    if (!appId) {
      res.status(404).json({ error: 'OIDC client or catalog application not found' });
      return;
    }
    const result = await clearApplicationIcon({ appId, updatedBy: req.user?.empId ?? null });
    res.json({ success: true, ...result });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Icon delete failed';
    logger.error({ err, id }, 'OIDC client icon delete failed');
    res.status(500).json({ error: msg });
  }
}));

// POST /:id/rotate-secret
router.post('/:id/rotate-secret', asyncHandler(async (req: Request, res: Response) => {
  const existing = await queryOne<{ id: string }>(`SELECT id FROM oidc_clients WHERE id = ?`, [req.params['id']]);
  if (!existing) { res.status(404).json({ error: 'Not found' }); return; }
  const secret = genSecret();
  const hash = await bcrypt.hash(secret, 10);
  await execute(`UPDATE oidc_clients SET client_secret_hash = ? WHERE id = ?`, [hash, req.params['id']]);
  res.json({ client_secret: secret });
}));

export default router;
