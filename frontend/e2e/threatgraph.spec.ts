import { test, expect } from '@playwright/test';

test('ThreatGraph full auth, IOC correlation, persistence, and case containment workflow', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'ThreatGraph' })).toBeVisible();

  await page.getByLabel('Username').fill('analyst');
  await page.getByLabel('Password').fill('AnalystPass#2026');
  await page.getByRole('button', { name: 'Sign In' }).click();

  await expect(page.getByText('Entity Centrality & Investigation Cases')).toBeVisible();

  const uniqueDomain = `e2e-${Date.now()}.example`;
  await page.getByLabel('Source Host').fill('web-dmz-09');
  await page.getByLabel('Indicator', { exact: true }).fill(uniqueDomain);
  await page.getByLabel('Indicator Type').selectOption('DOMAIN');
  await page.getByLabel('Severity').selectOption('CRITICAL');
  await page.getByRole('button', { name: 'Correlate IOC' }).click();

  await expect(page.getByText(`IOC ${uniqueDomain} correlated with web-dmz-09.`)).toBeVisible();
  await expect(page.getByText(`IOC: ${uniqueDomain}`)).toBeVisible();
  await expect(page.getByText(`web-dmz-09 ↔ ${uniqueDomain}`)).toBeVisible();

  await page.reload();
  await expect(page.getByText(`IOC: ${uniqueDomain}`)).toBeVisible();

  const caseCard = page.locator('div').filter({ hasText: `IOC: ${uniqueDomain}` }).filter({ hasText: 'Contain & Close' }).last();
  await caseCard.getByPlaceholder('Containment notes').fill('Blocked domain in DNS sinkhole');
  await caseCard.getByRole('button', { name: 'Contain & Close' }).click();
  await expect(page.getByText(/marked CONTAINED\./)).toBeVisible();
});
