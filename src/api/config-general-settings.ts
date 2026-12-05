/**
 * Config — General Settings API
 * Mounted at /api/admin/general-settings
 */
import { Router, Request, Response } from 'express';
import { requireAuth } from '../auth/middleware.js';
import { requireRole, requirePortalModule, requireAnyPortalModule } from '../auth/rbac.js';
import { asyncHandler } from '../utils/async-handler.js';
import { queryOne, execute } from '../db/connection.js';
import { getGoogleOidcConfig, googleOidcCredentialPairMismatch, isGoogleOidcConfigured } from '../auth/google-oidc-config.js';
import { parseGoogleHostedDomains } from '../auth/google-domains.js';
import { invalidateSessionPolicyCache } from '../services/session-policy.js';
import { invalidateDeprovisionGraceCache } from '../services/deprovision-scheduler.js';
import { z } from 'zod';

const router = Router();
router.use(requireAuth);

function readString(body: Record<string, unknown>, key: string): string | undefined {
  const raw = body[key];
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  return trimmed ? trimmed : undefined;
}

function parseGoogleOauthClientJson(rawJson: string): { clientId: string; clientSecret: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error('Invalid JSON. Paste the OAuth client JSON downloaded from Google Cloud Console.');
  }

  if (!parsed || typeof parsed !== 'object') {
    throw new Error('OAuth JSON is invalid. Expected an object with a "web" section.');
  }

  const root = parsed as Record<string, unknown>;
  const web = (root['web'] && typeof root['web'] === 'object')
    ? (root['web'] as Record<string, unknown>)
    : root;

  const clientId = typeof web['client_id'] === 'string' ? web['client_id'].trim() : '';
  const clientSecret = typeof web['client_secret'] === 'string' ? web['client_secret'].trim() : '';

  if (!clientId || !clientSecret) {
    throw new Error('OAuth JSON must include web.client_id and web.client_secret.');
  }

  return { clientId, clientSecret };
}

// Also allow operators who manage Directory Sync (connections) to read/write portal OAuth
router.get('/google-oidc', requireRole('ADMIN', 'SUPER_ADMIN'), requireAnyPortalModule('settings', 'connections'), asyncHandler(async (_req: Request, res: Response) => {
  const cfg = await getGoogleOidcConfig();
  let redirectUri: string | null = null;
  try {
    const { getGoogleOAuthRedirectUri } = await import('../auth/google-oauth-redirect.js');
    redirectUri = getGoogleOAuthRedirectUri();
  } catch {
    redirectUri = null;
  }
  res.json({
    clientId: cfg.clientId,
    hostedDomain: cfg.hostedDomain,
    hostedDomains: cfg.hostedDomains,
    hasClientSecret: Boolean(cfg.clientSecret),
    source: cfg.source,
    configured: isGoogleOidcConfigured(cfg),
    credentialPairMismatch: googleOidcCredentialPairMismatch(cfg),
    redirectUri,
  });
}));

// Google OIDC credentials for portal SSO (ADMIN+ — same as Directory Sync Portal sign-in tab)
router.put('/google-oidc', requireRole('ADMIN', 'SUPER_ADMIN'), requireAnyPortalModule('settings', 'connections'), asyncHandler(async (req: Request, res: Response) => {
  const body = req.body as Record<string, unknown>;
  const oauthJson = readString(body, 'oauthClientJson');
  let jsonCreds: { clientId: string; clientSecret: string } | null = null;
  if (oauthJson) {
    jsonCreds = parseGoogleOauthClientJson(oauthJson);
  }

  const existing = await getGoogleOidcConfig();
  const clientId = readString(body, 'clientId') ?? jsonCreds?.clientId ?? existing.clientId;
  const clientSecretInput = readString(body, 'clientSecret') ?? jsonCreds?.clientSecret;
  const clientSecret = clientSecretInput ?? existing.clientSecret;
  const hostedDomainRaw = readString(body, 'hostedDomain')
    ?? (existing.hostedDomains.length ? existing.hostedDomains.join('\n') : existing.hostedDomain);
  const hostedDomains = parseGoogleHostedDomains(hostedDomainRaw);
  const hostedDomainStored = hostedDomains.join('\n');

  if (!hostedDomains.length) {
    res.status(400).json({ error: 'At least one Workspace domain is required.' });
    return;
  }
  if (!clientId || !clientSecret) {
    res.status(400).json({
      error: 'OAuth Client ID and Client Secret are required for portal Google sign-in.',
    });
    return;
  }
  if (clientId !== existing.clientId && !clientSecretInput && !jsonCreds?.clientSecret) {
    res.status(400).json({
      error: 'OAuth Client ID changed — re-paste the matching Client Secret (or paste OAuth JSON).',
    });
    return;
  }

  const empId = (req as unknown as { user?: { empId?: string } }).user?.empId ?? null;
  await execute(
    `INSERT INTO general_settings
       (id, google_oidc_client_id, google_oidc_client_secret, google_oidc_hosted_domain, updated_by, updated_at)
     VALUES (1, ?, ?, ?, ?, UTC_TIMESTAMP())
     ON DUPLICATE KEY UPDATE
       google_oidc_client_id = VALUES(google_oidc_client_id),
       google_oidc_client_secret = VALUES(google_oidc_client_secret),
       google_oidc_hosted_domain = VALUES(google_oidc_hosted_domain),
       updated_by = VALUES(updated_by),
       updated_at = UTC_TIMESTAMP()`,
    [clientId, clientSecret, hostedDomainStored, empId],
  );

  res.json({
    success: true,
    configured: isGoogleOidcConfigured({ clientId, clientSecret, hostedDomains }),
  });
}));

router.use(requireRole('ADMIN', 'SUPER_ADMIN'), requirePortalModule('settings'));

// GET / — never return OAuth client secret (use /google-oidc for credential status)
router.get('/', asyncHandler(async (_req: Request, res: Response) => {
  const row = await queryOne<Record<string, unknown>>(`SELECT * FROM general_settings WHERE id = 1`, []);
  if (!row) {
    res.json({ id: 1 });
    return;
  }
  const {
    google_oidc_client_secret: _secret,
    smtp_pass: _smtpPass,
    sms_api_key: _smsKey,
    email_api_key: _emailKey,
    ...safe
  } = row;
  res.json({
    ...safe,
    has_google_oidc_client_secret: Boolean(_secret),
    has_smtp_pass: Boolean(_smtpPass),
    has_sms_api_key: Boolean(_smsKey),
    has_email_api_key: Boolean(_emailKey),
  });
}));

const deprovisionMinutesField = z.coerce.number().int().min(1).max(10_080).optional();

// PUT /
router.put('/', asyncHandler(async (req: Request, res: Response) => {
  const {
    display_name, support_email, default_session_hours,
    session_absolute_hours, password_min_length, mfa_grace_period_days,
    audit_retention_days, allow_google_login, allow_local_login,
    skip_suspend_if_active_elsewhere,
    deprovision_after_minutes,
    maintenance_mode, maintenance_msg,
  } = req.body as Record<string, unknown>;
  const empId = (req as unknown as { user?: { empId?: string } }).user?.empId ?? null;

  let skipSuspendFlag = 0;
  if (skip_suspend_if_active_elsewhere !== undefined) {
    skipSuspendFlag = skip_suspend_if_active_elsewhere ? 1 : 0;
  } else {
    try {
      const cur = await queryOne<{ skip_suspend_if_active_elsewhere: number }>(
        `SELECT skip_suspend_if_active_elsewhere FROM general_settings WHERE id = 1`,
        [],
      );
      skipSuspendFlag = Number(cur?.skip_suspend_if_active_elsewhere ?? 0) ? 1 : 0;
    } catch {
      skipSuspendFlag = 0;
    }
  }

  let deprovisionMinutes = 30;
  if (deprovision_after_minutes !== undefined && deprovision_after_minutes !== null && deprovision_after_minutes !== '') {
    const parsed = deprovisionMinutesField.safeParse(deprovision_after_minutes);
    if (!parsed.success) {
      res.status(400).json({ error: 'Auto-deprovision delay must be between 1 and 10080 minutes (7 days).' });
      return;
    }
    deprovisionMinutes = parsed.data ?? 30;
  } else {
    try {
      const cur = await queryOne<{ deprovision_after_minutes: number }>(
        `SELECT deprovision_after_minutes FROM general_settings WHERE id = 1`,
        [],
      );
      deprovisionMinutes = Math.min(10_080, Math.max(1, Number(cur?.deprovision_after_minutes ?? 30)));
    } catch {
      deprovisionMinutes = 30;
    }
  }

  await execute(
    `INSERT INTO general_settings
       (id, display_name, support_email, default_session_hours,
        session_absolute_hours, password_min_length, mfa_grace_period_days,
        audit_retention_days, allow_google_login, allow_local_login,
        skip_suspend_if_active_elsewhere, deprovision_after_minutes,
        maintenance_mode, maintenance_msg, updated_by, updated_at)
     VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP())
     ON DUPLICATE KEY UPDATE
       display_name = VALUES(display_name),
       support_email = VALUES(support_email),
       default_session_hours = VALUES(default_session_hours),
       session_absolute_hours = VALUES(session_absolute_hours),
       password_min_length = VALUES(password_min_length),
       mfa_grace_period_days = VALUES(mfa_grace_period_days),
       audit_retention_days = VALUES(audit_retention_days),
       allow_google_login = VALUES(allow_google_login),
       allow_local_login = VALUES(allow_local_login),
       skip_suspend_if_active_elsewhere = VALUES(skip_suspend_if_active_elsewhere),
       deprovision_after_minutes = VALUES(deprovision_after_minutes),
       maintenance_mode = VALUES(maintenance_mode),
       maintenance_msg = VALUES(maintenance_msg),
       updated_by = VALUES(updated_by),
       updated_at = UTC_TIMESTAMP()`,
    [display_name ?? 'Lenskart IdP', support_email ?? null,
     default_session_hours ?? 8, session_absolute_hours ?? 24,
     password_min_length ?? 10, mfa_grace_period_days ?? 14,
     audit_retention_days ?? 365,
     allow_google_login !== undefined ? (allow_google_login ? 1 : 0) : 1,
     allow_local_login !== undefined ? (allow_local_login ? 1 : 0) : 1,
     skipSuspendFlag,
     deprovisionMinutes,
     maintenance_mode ? 1 : 0, maintenance_msg ?? null, empId],
  );
  invalidateSessionPolicyCache();
  invalidateDeprovisionGraceCache();
  res.json({ success: true });
}));

export default router;
