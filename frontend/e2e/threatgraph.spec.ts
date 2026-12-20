import { test, expect } from '@playwright/test';

test('ThreatGraph correlates IOC event and updates entity graph', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'ThreatGraph' })).toBeVisible();
  await expect(page.getByText('Entity Centrality & Investigation Cases')).toBeVisible();

  await page.getByRole('button', { name: 'Correlate IOC' }).click();
  await expect(page.getByText('IOC 198.51.100.42 correlated with app-edge-03.')).toBeVisible();
});
