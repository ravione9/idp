import {
  inferGrafanaStyleLaunchUrl,
  inferOmniauthStyleLaunchUrl,
  isLikelySpOAuthLaunchUrl,
  pickOidcSpLaunchUrl,
  storedLaunchMatchesRedirects,
} from './portal-launch.js';

describe('portal-launch', () => {
  it('detects Grafana/PMM generic_oauth URLs', () => {
    const url = 'https://pmm-eks.lenskart.com/graph/login/generic_oauth';
    expect(isLikelySpOAuthLaunchUrl(url)).toBe(true);
    expect(pickOidcSpLaunchUrl([url])).toBe(url);
  });

  it('derives generic_oauth from /graph/login redirect', () => {
    expect(inferGrafanaStyleLaunchUrl('https://pmm-eks.lenskart.com/graph/login')).toBe(
      'https://pmm-eks.lenskart.com/graph/login/generic_oauth',
    );
  });

  it('does not rewrite a root /login redirect (non-Grafana apps)', () => {
    expect(inferGrafanaStyleLaunchUrl('https://grafana.example.com/login')).toBeNull();
    expect(inferGrafanaStyleLaunchUrl('http://checkpoint.lenskart.internal/login')).toBeNull();
  });

  it('treats bare /login as a valid portal launch URL', () => {
    const launch = 'http://checkpoint.lenskart.internal/login';
    expect(isLikelySpOAuthLaunchUrl(launch)).toBe(true);
    expect(pickOidcSpLaunchUrl(['http://checkpoint.lenskart.internal/api/auth/oidc/callback'])).toBeNull();
  });

  it('does not treat bare callback URLs as launch URLs', () => {
    const callback = 'https://app.example.com/oauth/callback';
    expect(isLikelySpOAuthLaunchUrl(callback)).toBe(false);
    expect(pickOidcSpLaunchUrl([callback])).toBeNull();
  });

  it('prefers generic_oauth redirect over login page', () => {
    const launch = pickOidcSpLaunchUrl([
      'https://pmm-eks.lenskart.com/graph/login',
      'https://pmm-eks.lenskart.com/graph/login/generic_oauth',
    ]);
    expect(launch).toBe('https://pmm-eks.lenskart.com/graph/login/generic_oauth');
  });

  it('treats stored launch as stale when redirect host changes', () => {
    const stored = 'https://pmm-eks.lenskart.com/graph/login/generic_oauth';
    const redirects = [
      'http://pmm.lenskart.internal/graph',
      'http://pmm.lenskart.internal/graph/login/generic_oauth',
    ];
    expect(storedLaunchMatchesRedirects(stored, redirects)).toBe(false);
    expect(pickOidcSpLaunchUrl(redirects)).toBe(
      'http://pmm.lenskart.internal/graph/login/generic_oauth',
    );
  });

  it('keeps stored launch when redirect host matches', () => {
    const stored = 'http://pmm.lenskart.internal/graph/login/generic_oauth';
    const redirects = ['http://pmm.lenskart.internal/graph'];
    expect(storedLaunchMatchesRedirects(stored, redirects)).toBe(true);
  });

  it('derives the GitLab omniauth entrypoint from its callback redirect', () => {
    expect(
      inferOmniauthStyleLaunchUrl('https://gitlab-green.lenskart.com/users/auth/openid_connect/callback'),
    ).toBe('https://gitlab-green.lenskart.com/users/auth/openid_connect');
  });

  it('treats the GitLab omniauth entrypoint as a launch URL', () => {
    expect(isLikelySpOAuthLaunchUrl('https://gitlab-green.lenskart.com/users/auth/openid_connect')).toBe(true);
    expect(isLikelySpOAuthLaunchUrl('https://gitlab-green.lenskart.com/users/auth/openid_connect/callback')).toBe(false);
  });

  it('picks a launch URL for a GitLab client that only registers the callback', () => {
    expect(
      pickOidcSpLaunchUrl(['https://gitlab-green.lenskart.com/users/auth/openid_connect/callback']),
    ).toBe('https://gitlab-green.lenskart.com/users/auth/openid_connect');
  });
});